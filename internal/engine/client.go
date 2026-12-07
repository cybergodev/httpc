// Package engine implements the core HTTP client engine with request processing,
// response handling, connection pooling, retry logic, and middleware support.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/security"
	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

// Client is the internal HTTP client that manages requests, responses, retries,
// and connection pooling.
type Client struct {
	config *Config

	transport         transportManager
	requestProcessor  *requestProcessor
	responseProcessor *responseProcessor
	retryEngine       *retryEngine
	validator         *security.Validator

	connectionPool *connection.PoolManager

	// Request objects come from the single shared pool (sharedRequestPool):
	// per-client pools held byte-identical reset objects, fragmenting the
	// per-P pool caches across clients for no correctness benefit.

	// securityRequestPool reduces allocations for security.Request objects
	securityRequestPool sync.Pool

	closed atomic.Int32

	closeOnce sync.Once

	// inFlight counts requests between the Request entry check and the point
	// the request stops holding transport resources: the Request return for
	// buffered responses, ReleaseResponse for streaming ones (the slot moves
	// onto the Response as inFlightRelease — ownership transfer mirrors
	// transferCancelOwnership). Drain accounting for CloseWithDrain; Close
	// ignores it.
	inFlight atomic.Int64

	// drainMu guards drainCh: the wait side publishes the channel under the
	// lock, the decrement side closes it (broadcast) on the zero crossing.
	// A channel broadcast keeps the hot path lock-free — no mutex on the
	// request path, only on the (rare) drain wait and the final decrement.
	drainMu sync.Mutex
	drainCh chan struct{}
}

// NewClient creates a new engine Client with the given configuration and optional client options.
// Returns an error if config is nil or the connection pool/transport fails to initialize.
func NewClient(config *Config, opts ...clientOption) (*Client, error) {
	if config == nil {
		return nil, fmt.Errorf("config cannot be nil")
	}

	// Process options
	options := &clientOptions{}
	for _, opt := range opts {
		opt(options)
	}

	client := &Client{
		config: config,
		securityRequestPool: sync.Pool{
			New: func() any {
				return &security.Request{}
			},
		},
	}

	var err error

	// Use custom transport if provided, otherwise create default
	if options.customTransport != nil {
		client.transport = options.customTransport
		// Connection pool not needed for custom transport
	} else {
		client.connectionPool, err = connection.NewPoolManager(buildConnectionConfig(config))
		if err != nil {
			return nil, fmt.Errorf("failed to create connection pool: %w", err)
		}

		client.transport, err = newTransport(config, client.connectionPool)
		if err != nil {
			_ = client.connectionPool.Close() // best-effort cleanup on init failure
			return nil, fmt.Errorf("failed to create transport: %w", err)
		}
	}

	client.requestProcessor = newRequestProcessor(config)
	client.responseProcessor = newResponseProcessor(config)
	client.retryEngine = newRetryEngine(config)

	validatorConfig := &security.Config{
		ValidateURL:         config.ValidateURL,
		ValidateHeaders:     config.ValidateHeaders,
		MaxRequestBodySize:  config.MaxRequestBodySize,
		AllowPrivateIPs:     config.Connection.AllowPrivateIPs,
		ExemptNets:          config.Connection.ExemptNets,
		BlockBenchmarkRange: config.Connection.BlockBenchmarkRange,
	}
	client.validator = security.NewValidatorWithConfig(validatorConfig)

	return client, nil
}

// ErrClientClosed is returned when attempting to use a closed client.
var ErrClientClosed = errors.New("client is closed")

// Request executes an HTTP request with the given method, URL, and options.
// It acquires a pooled Request, applies the options,
// processes it through the transport layer with retry support, and returns the resulting Response.
// Returns ErrClientClosed if the client has been closed.
func (c *Client) Request(ctx context.Context, method, url string, options ...RequestOption) (*Response, error) {
	if c.closed.Load() == 1 {
		return nil, ErrClientClosed
	}
	c.inFlight.Add(1)
	// Re-check after counting: a request that raced CloseWithDrain's Store(1)
	// either releases its slot and fails here, or was already counted before
	// the drain's zero-read. This closes the check-then-use window between
	// the load above and the pool shutdown.
	if c.closed.Load() == 1 {
		c.inFlightDone()
		return nil, ErrClientClosed
	}
	var response *Response
	defer func() {
		// Streaming success moved the slot onto the Response (inFlightRelease,
		// fired by ReleaseResponse). Every other exit — error, panic, buffered
		// success — releases here, so a panic cannot leak a slot.
		if response == nil || response.inFlightRelease == nil {
			c.inFlightDone()
		}
	}()

	startTime := time.Now()

	// Get Request from pool (already zeroed by putRequest via resetRequest)
	req := c.getRequest()
	req.SetMethod(method)
	req.SetURL(url)
	req.SetContext(ctx)

	// Ensure request is returned to pool after processing
	defer c.putRequest(req)

	if err := ApplyOptions(req, options); err != nil {
		// Caller-side configuration error, not a transport failure.
		// Wrapped as *ClientError so the engine returns one error surface
		// (see NewValidationClientError) instead of a bare fmt.Errorf.
		return nil, NewValidationClientError("failed to apply request option", err, req.URL(), req.Method())
	}

	// Propagate a per-request AllowPrivateIPs override to the connection dialer
	// and the redirect-target validator via the request context. The pre-flight
	// validator reads the same override directly from secReq below.
	// A nil context must be tolerated here like everywhere else in the engine
	// (context.WithValue(nil, ...) panics).
	// DisablePerRequestSSRFOverride locks the posture: the override is then
	// ignored in both directions and the configured stance applies.
	if !c.config.DisablePerRequestSSRFOverride {
		if override := req.AllowPrivateIPs(); override != nil {
			reqCtx := req.Context()
			if reqCtx == nil {
				reqCtx = backgroundCtx
			}
			req.SetContext(connection.WithAllowPrivateIPsOverride(reqCtx, *override))
		}
	}

	// Use pooled security.Request for validation
	secReq := c.getSecurityRequest()
	secReq.URL = req.URL()
	secReq.Headers = req.Headers()
	secReq.Body = req.Body()
	if !c.config.DisablePerRequestSSRFOverride {
		secReq.AllowPrivateIPs = req.AllowPrivateIPs()
	}

	validationErr := c.validator.ValidateRequest(secReq)
	c.putSecurityRequest(secReq)

	if validationErr != nil {
		// Caller-side validation error, not a transport failure.
		// Wrapped as *ClientError so the engine returns one error surface
		// (see NewValidationClientError) instead of a bare fmt.Errorf.
		return nil, NewValidationClientError("request validation failed", validationErr, req.URL(), req.Method())
	}

	var err error
	response, err = c.executeWithRetry(req)
	duration := time.Since(startTime)

	if err != nil {
		return nil, err
	}

	// The drain slot MUST be armed here, at the Request top level — not inside
	// executeRequest: retryable streaming responses are released internally by
	// executeWithRetry (client_retry.go) and by the onResponse callback-failure
	// path while Request still owns the slot, so arming per attempt would
	// double-decrement. Mirrors the transferCancelOwnership placement.
	if response.RawBodyReader() != nil {
		response.inFlightRelease = c.inFlightDone
	}

	response.SetDuration(duration)
	return response, nil
}

// getRequest retrieves a Request object from the shared pool with safe type assertion
func (c *Client) getRequest() *Request {
	return AcquireRequest()
}

// putRequest returns a Request object to the shared pool
func (c *Client) putRequest(req *Request) {
	ReleaseRequest(req)
}

// getSecurityRequest retrieves a security.Request from the pool
func (c *Client) getSecurityRequest() *security.Request {
	req, ok := c.securityRequestPool.Get().(*security.Request)
	if !ok || req == nil {
		return &security.Request{}
	}
	return req
}

// putSecurityRequest returns a security.Request to the pool after clearing its fields
func (c *Client) putSecurityRequest(req *security.Request) {
	if req == nil {
		return
	}
	*req = security.Request{}
	c.securityRequestPool.Put(req)
}

// drainAndCloseBody drains a bounded prefix of an unwanted response body and
// closes it, letting net/http reuse the underlying connection. The drain cap
// (defaultMaxDrain, tightened to MaxResponseBodySize when smaller) prevents a
// huge body from stalling cleanup. Shared by the buffered-path cleanup defer
// and the streaming Content-Encoding guard.
func (c *Client) drainAndCloseBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	maxDrain := defaultMaxDrain
	if c.config.MaxResponseBodySize > 0 && c.config.MaxResponseBodySize < maxDrain {
		maxDrain = c.config.MaxResponseBodySize
	}
	// io.Discard implements io.ReaderFrom with its own internal pooled buffer,
	// so io.Copy(io.Discard, ...) already avoids per-call heap allocation.
	drainLr := getLimitReader(body, maxDrain)
	_, _ = io.Copy(io.Discard, drainLr) // best-effort drain for connection reuse
	putLimitReader(drainLr)
	_ = body.Close() // best-effort cleanup
}

// captureRequestHeaders builds a complete header map from an http.Request by
// taking ownership of httpReq.Header and enriching it with Content-Length
// (which net/http stores as a Request field, not in the Header map).
//
// Rather than cloning the pooled header map built by requestProcessor.Build, it
// transfers ownership to the caller (which retains it via the Result). This
// mirrors the response-header transfer pattern (Response.TransferHeaders) and
// removes the per-request CloneHeader copy — saving the clone's map allocation,
// its backing-array allocation, and the value-copy loop.
//
// httpReq.Header is set to nil so the caller's deferred putHTTPHeader observes
// nil at function-exit and skips recycling a map still referenced by the Result.
// On error paths where this function is never reached, httpReq.Header stays
// non-nil and is recycled by the deferred putHTTPHeader as before. Consuming one
// pooled map per success-path request is safe: sync.Pool simply allocates a fresh
// map on the next get when the pool is empty — no leak, no double-recycle.
//
// Uses direct map lookups with pre-canonicalized keys ("Content-Length" is
// already canonical) to avoid the textproto.CanonicalMIMEHeaderKey overhead of
// h.Get. Host is intentionally NOT captured: net/http writes the Host header
// from Request.Host (Host is in reqWriteExcludeHeader, never read from the
// Header map), so synthesizing a Host entry here would misrepresent the wire
// as a caller-supplied header while costing a backing-slice allocation on
// every request.
func captureRequestHeaders(httpReq *http.Request) http.Header {
	if httpReq == nil {
		return nil
	}
	h := httpReq.Header
	httpReq.Header = nil // transfer ownership; deferred putHTTPHeader reads nil and skips
	if h == nil {
		h = make(http.Header, 4)
	}
	// Synthesize Content-Length as a single-value entry built directly with
	// http.Header.Set's semantics (a one-element slice). It needs no batch
	// backing array: on the common GET path ContentLength is 0 and the
	// previous make([]string, 0, 2) was a pure per-request allocation.
	if httpReq.ContentLength > 0 && headerValueIsEmpty(h, hdrContentLength) {
		var numBuf [20]byte
		h[hdrContentLength] = []string{string(strconv.AppendInt(numBuf[:0], httpReq.ContentLength, 10))}
	}
	return h
}

const (
	defaultMaxDrain int64 = 10 * 1024 * 1024 // 10MB

	// defaultMaxRedirects is the fallback redirect cap for an unset
	// (non-positive) Config.MaxRedirects, applied before the per-request
	// override — see the settings computation in executeRequest.
	defaultMaxRedirects = 10
)

// backgroundCtx is a convenience alias for context.Background(), used as the
// default context when no context is provided. context.Background() is an
// immutable singleton, so this is purely stylistic — it does not violate
// the "do not store context in struct" guideline.
// Note: the public httpc package also defines its own backgroundCtx — this is
// intentional since unexported vars cannot be shared across packages.
var backgroundCtx = context.Background()

// executeRequest executes a single HTTP request with comprehensive error handling.
// When skipCopy is true, the request is used directly without deep copy (safe when
// the caller guarantees single-use, i.e., no retries).
func (c *Client) executeRequest(req *Request, skipCopy bool) (*Response, error) {
	// Context setup with timeout handling
	execCtx := req.Context()
	if execCtx == nil {
		execCtx = backgroundCtx
	}

	timeout := effectiveRequestTimeout(c, req)

	// Optimized: only create new context if absolutely necessary
	var streamCancel context.CancelFunc
	execCtx, streamCancel = wrapCtxIfFarther(execCtx, timeout)
	// Always defer cancel to prevent timer leaks on early error returns.
	// For streaming requests, cancelFunc is stored in the Response and the
	// defer becomes a no-op after setCancelFuncToNil is called.
	cancelCtx := streamCancel
	if cancelCtx != nil {
		defer func() {
			if cancelCtx != nil {
				cancelCtx()
			}
		}()
	}
	// setCancelFuncToNil is called after storing the cancel in the streaming
	// response, preventing the deferred cleanup from double-cancelling.
	setCancelFuncToNil := func() { cancelCtx = nil }

	// Fast pre-flight cancellation check. Err() instead of a select on
	// Done(): the select forces cancelCtx to materialize its done channel
	// eagerly (net/http allocates it later during the round trip anyway),
	// and the direct error read expresses the "already canceled or
	// expired" intent without the select machinery.
	if err := execCtx.Err(); err != nil {
		return nil, classifyErrorWithSanitizedURL(err, validation.SanitizeURL(req.URL()), req.Method(), 0)
	}

	// Get a pooled Request copy — deep copy reference types to prevent cross-retry mutation
	// Optimization: skip deep copy in no-retry fast path (skipCopy=true) to avoid
	// unnecessary map/slice allocations for headers, query params, and cookies.
	var reqCopy *Request
	if skipCopy {
		req.context = execCtx
		reqCopy = req
	} else {
		reqCopy = AcquireRequest()
		*reqCopy = *req
		reqCopy.context = execCtx
		if req.headers != nil {
			reqCopy.headers = getHeadersMap()
			maps.Copy(reqCopy.headers, req.headers)
		}
		if req.queryParams != nil {
			reqCopy.queryParams = getQueryParamsMap()
			maps.Copy(reqCopy.queryParams, req.queryParams)
		}
		if len(req.cookies) > 0 {
			reqCopy.cookies = make([]http.Cookie, len(req.cookies))
			copy(reqCopy.cookies, req.cookies)
		}
		defer ReleaseRequest(reqCopy)
	}

	followRedirects := effectiveFollowRedirects(c.config, req)
	// Engine-level 0 means "not configured": normalize it to the default cap
	// BEFORE the per-request override is applied. The override is a pointer,
	// so an explicit WithMaxRedirects(0) still reaches the transport as a
	// disable — zero in settings is unambiguously the explicit disable.
	maxRedirects := c.config.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}
	if req.MaxRedirects() != nil {
		maxRedirects = *req.MaxRedirects()
	}
	// Set redirect policy via context for thread-safety
	// SECURITY: settings must be returned to pool to prevent memory leak
	var redirectSettings *redirectSettings
	reqCopy.context, redirectSettings = c.transport.SetRedirectPolicy(execCtx, followRedirects, maxRedirects)
	if redirectSettings != nil {
		defer putRedirectSettings(redirectSettings)
	}

	// Lazy sanitized URL: only compute when an error occurs.
	// Most requests succeed, so this avoids the SanitizeURL allocation entirely
	// on the happy path.
	var sanitizedURL string
	sanitizeOnce := func() string {
		if sanitizedURL == "" {
			sanitizedURL = validation.SanitizeURL(req.URL())
		}
		return sanitizedURL
	}

	// Dynamic auth hook: runs before Build (its headers join the built
	// request) and before onRequest (an onRequest writing Authorization
	// intentionally wins). Re-fires on every retry attempt so time- or
	// nonce-based schemes refresh.
	if reqCopy.authFunc != nil {
		if err := reqCopy.authFunc(reqCopy); err != nil {
			return nil, callbackClientError("authFunc", err, sanitizeOnce(), req.Method())
		}
	}

	// Invoke OnRequest callback before building the HTTP request
	if reqCopy.onRequest != nil {
		if err := reqCopy.onRequest(reqCopy); err != nil {
			return nil, callbackClientError("onRequest", err, sanitizeOnce(), req.Method())
		}
	}

	httpReq, err := c.requestProcessor.Build(reqCopy)
	if err != nil {
		return nil, classifyErrorWithSanitizedURL(err, sanitizeOnce(), req.Method(), 0)
	}
	// Read httpReq.Header at defer-run time, not at registration: captureRequestHeaders
	// transfers header ownership to the Result on success and nils the field, so the
	// closure observes nil and skips recycling. On error paths captureRequestHeaders is
	// never reached, the field stays non-nil, and the header is recycled normally.
	defer func() { putHTTPHeader(httpReq.Header) }()

	httpResp, err := c.transport.RoundTrip(httpReq)

	if err != nil {
		return nil, classifyErrorWithSanitizedURL(err, sanitizeOnce(), req.Method(), 0)
	}
	if httpResp == nil {
		// Defensive: a caller-supplied RoundTripper may return (nil, nil).
		// The buffered-path defer and responseProcessor.Process both
		// dereference httpResp, so fail here instead of panicking. Converting
		// (nil, nil) to an error here is what makes executeWithRetry's own
		// (nil, nil) guards unreachable in practice.
		return nil, classifyErrorWithSanitizedURL(errors.New("no response from transport"), sanitizeOnce(), req.Method(), 0)
	}

	// Streaming mode: skip body buffering, hand raw reader to caller.
	// Caller is responsible for closing the body reader.
	if reqCopy.StreamBody() {
		// The streaming path hands raw bytes to the caller, bypassing the
		// decompression applied to buffered bodies. Build() requests
		// "Accept-Encoding: identity" for streaming requests, but a
		// non-conforming server may compress anyway — the caller would then
		// silently persist compressed bytes as the "downloaded" file (e.g. a
		// gzip archive with the original's name). Fail loudly instead. A
		// caller-supplied Accept-Encoding (anything other than the engine's
		// identity hint) means the encoding was explicitly requested, so the
		// raw bytes are passed through untouched.
		if enc := effectiveContentEncoding(httpResp.Header); enc != "" {
			if ae := httpReq.Header.Get("Accept-Encoding"); ae == "" || ae == "identity" {
				c.drainAndCloseBody(httpResp.Body)
				return nil, classifyErrorWithSanitizedURL(
					fmt.Errorf("streaming response has Content-Encoding %q: server ignored Accept-Encoding: identity; use a buffered (non-streaming) request so the client can decompress it", enc),
					sanitizeOnce(), req.Method(), 0)
			}
		}

		resp := getResponse()
		resp.SetStatusCode(httpResp.StatusCode)
		resp.SetStatus(httpResp.Status)
		resp.SetHeaders(httpResp.Header)
		resp.SetContentLength(httpResp.ContentLength)
		resp.SetProto(httpResp.Proto)
		// Parse cookies only when Set-Cookie is present, mirroring the buffered
		// path (readBody): httpResp.Cookies() scans and allocates per header
		// even when there is nothing to parse.
		if _, ok := httpResp.Header["Set-Cookie"]; ok {
			resp.SetCookies(httpResp.Cookies())
		}
		streamLimit := c.config.MaxResponseBodySize
		if streamLimit <= 0 {
			streamLimit = defaultMaxDecompressedSize
		}
		// Budget one byte beyond the limit so streamBodyReader can distinguish
		// an oversize body (error) from one ending exactly at the limit (clean
		// EOF) — see its Read implementation.
		lr := getLimitReader(httpResp.Body, streamLimit+1)
		// Write through the bodyMu-disciplined setter so the stream-field group
		// (rawBodyReader/cancelFunc) has one locking convention across the file.
		// cancelFunc has no setter; the write below is single-goroutine — the
		// Response has not escaped to the caller yet.
		resp.SetRawBodyReader(&streamBodyReader{reader: lr, source: httpResp.Body, limit: streamLimit})
		resp.cancelFunc = streamCancel
		setCancelFuncToNil() // Prevent deferred cancel; ReleaseResponse handles cleanup

		attachFinalRequestMetadata(resp, httpResp, redirectSettings)
		if err := invokeOnResponse(reqCopy, resp, sanitizeOnce); err != nil {
			return nil, err
		}

		return resp, nil
	}

	defer func() {
		if httpResp != nil && httpResp.Body != nil {
			c.drainAndCloseBody(httpResp.Body)
		}
	}()

	resp, err := c.responseProcessor.Process(httpResp)
	if err != nil {
		return nil, classifyErrorWithSanitizedURL(err, sanitizeOnce(), req.Method(), 0)
	}

	attachFinalRequestMetadata(resp, httpResp, redirectSettings)
	if err := invokeOnResponse(reqCopy, resp, sanitizeOnce); err != nil {
		return nil, err
	}

	return resp, nil
}

// attachFinalRequestMetadata copies the final (post-redirect) request
// identity and the redirect chain onto resp. It is the single shared
// implementation for the streaming and buffered response paths of
// executeRequest — the two previously carried verbatim copies of these
// blocks, and a new field sourced from httpResp.Request or redirectSettings
// added to only one of them would silently be missing on the other path.
func attachFinalRequestMetadata(resp *Response, httpResp *http.Response, redirectSettings *redirectSettings) {
	if httpResp.Request != nil {
		resp.SetRequestHeaders(captureRequestHeaders(httpResp.Request))
		// Set the actual final request URL and method (after redirects).
		if httpResp.Request.URL != nil {
			resp.SetRequestURL(httpResp.Request.URL.String())
		}
		resp.SetRequestMethod(httpResp.Request.Method)
	}
	// Read the chain straight off the settings object rather than walking the
	// request context: avoids a ctx.Value chain walk (the settings pointer is
	// already in scope from SetRedirectPolicy).
	if redirectSettings != nil {
		if redirectChain := redirectSettings.getChain(); len(redirectChain) > 0 {
			resp.SetRedirectChain(redirectChain)
			resp.SetRedirectCount(len(redirectChain))
		}
	}
}

// invokeOnResponse runs the per-request OnResponse callback, releasing resp
// and classifying the error when the callback fails. Shared by both response
// paths of executeRequest (see attachFinalRequestMetadata).
func invokeOnResponse(reqCopy *Request, resp *Response, sanitizeOnce func() string) error {
	if reqCopy.onResponse == nil {
		return nil
	}
	if err := reqCopy.onResponse(resp); err != nil {
		ReleaseResponse(resp)
		return callbackClientError("onResponse", err, sanitizeOnce(), reqCopy.Method())
	}
	return nil
}

// callbackClientError builds the error for a failed user callback directly
// instead of routing a "… callback failed: %w" wrapper through
// classifyErrorWithSanitizedURL: when the callback's error wraps an inner
// *ClientError (a callback making its own httpc call), the classifier's copy
// branch unwraps to the inner error, drops the wrapper text, and would let
// the inner request's Type/StatusCode read as this request's outcome.
func callbackClientError(kind string, err error, sanitizedURL, method string) *ClientError {
	ce := &ClientError{
		Type:    ErrorTypeUnknown,
		Message: kind + " callback failed",
		Cause:   err,
		URL:     sanitizedURL,
		Method:  method,
	}
	ce.urlSanitized = true
	ce.causeMsg = redactedCauseMessage(err)
	return ce
}

// IsClosed returns true if the client has been closed.
func (c *Client) IsClosed() bool {
	return c.closed.Load() == 1
}

// Close releases the client's resources, including the connection pool and transport.
// It is safe to call multiple times; subsequent calls are no-ops.
// Close does not wait for in-flight requests: a request already past the
// entry check may fail with pool errors once the transport shuts down.
// Use CloseWithDrain when in-flight requests must finish first.
// Returns any error encountered while closing sub-components.
func (c *Client) Close() error {
	var closeErr error

	c.closeOnce.Do(func() {
		c.closed.Store(1)

		if c.connectionPool != nil {
			if err := c.connectionPool.Close(); err != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("failed to close connection pool: %w", err))
			}
		}

		if c.transport != nil {
			if err := c.transport.Close(); err != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("failed to close transport: %w", err))
			}
		}
	})

	return closeErr
}

// CloseWithDrain marks the client closed and waits for in-flight requests to
// finish before releasing resources, then delegates to Close (its closeOnce
// semantics apply — CloseWithDrain is safe to interleave with Close, and
// whichever runs first performs the actual release, exactly once).
//
// "In-flight" spans a buffered request's execution and a streaming request's
// whole body lifetime: streaming responses (StreamBody, Download) transfer
// their slot onto the Response, so the drain blocks until every held
// connection is released via ReleaseResponse. New requests fail with
// ErrClientClosed immediately, starting at the moment CloseWithDrain is
// called (not when it returns).
//
// ctx bounds only the wait: if it is done first, resources are released
// without further waiting, and ctx.Err() is deliberately not returned —
// the caller already observes closure through the Close error contract.
// A nil ctx is treated as context.Background() (never blocks on drain).
// Calling CloseWithDrain from inside a callback of one of the client's own
// in-flight requests deadlocks until ctx expires.
func (c *Client) CloseWithDrain(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.closed.Store(1)
	c.awaitDrain(ctx)
	return c.Close()
}

// awaitDrain blocks until inFlight reaches zero or ctx is done.
// Lock discipline: the zero-check and the channel publication share drainMu,
// so a decrementer that wins the race publishes its close to this waiter
// instead of racing an unpublished channel.
func (c *Client) awaitDrain(ctx context.Context) {
	c.drainMu.Lock()
	if c.inFlight.Load() == 0 {
		c.drainMu.Unlock()
		return
	}
	if c.drainCh == nil {
		c.drainCh = make(chan struct{})
	}
	ch := c.drainCh
	c.drainMu.Unlock()

	select {
	case <-ch:
	case <-ctx.Done():
	}
}

// inFlightDone releases one in-flight slot; on the zero crossing it closes
// the current drain channel (broadcast) under drainMu. Slots pair 1:1 with
// Add(1), so the count cannot go negative.
func (c *Client) inFlightDone() {
	remaining := c.inFlight.Add(-1)
	if remaining > 0 {
		return
	}
	// Zero crossing: wake any drain waiter. The lock closes the race between
	// the waiter publishing the channel (awaitDrain) and this close.
	c.drainMu.Lock()
	if c.drainCh != nil {
		close(c.drainCh)
		c.drainCh = nil
	}
	c.drainMu.Unlock()
}

// RequestOption is a function that modifies a pooled *Request before it is sent.
// It takes types.RequestMutator (rather than the concrete *Request),
// so options compose through the same abstraction as middleware.
// The facade's public RequestOption is an interface;
// the facade adapts it to this func type at the boundary (see httpc.toEngineOptions),
// so the engine's option-application loop stays a plain function call.
// Built-in facade options that need engine-specific fields reach them via a type assertion on the concrete *Request.
type RequestOption func(types.RequestMutator) error

// ApplyOptions runs a list of options against a concrete *Request.
// The concrete type is what the engine pools and passes onward;
// RequestOption's interface parameter lets external options stay decoupled from it.
// Returns the first option error; nil options are skipped.
//
// Exported (rather than unexported) because the httpc facade applies options
// to its own pooled *Request before running the middleware chain — see clientImpl.executeRequest.
func ApplyOptions(req *Request, options []RequestOption) error {
	for _, option := range options {
		if option == nil {
			continue
		}
		if err := option(req); err != nil {
			return err
		}
	}
	return nil
}

// clientOption is a functional option for configuring the Client.
// It exists solely as a seam for tests to inject a custom transportManager;
// it is not instance configuration — new client settings belong on Config
// (the engine follows the same Config-struct convention as the public API).
type clientOption func(*clientOptions)

type clientOptions struct {
	customTransport transportManager
}
