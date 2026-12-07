package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cybergodev/httpc/internal/types"
)

// maxRetriesUnset is the sentinel value for "not configured — use default".
// Request.maxRetries is initialized to this value in pool New functions.
const maxRetriesUnset = -1

// headersMapPool reduces allocations for the per-request headers map (map[string]string).
// Pooled maps are cleared before reuse and must not exceed 32 entries to prevent bloat.
// Stores the map value directly: boxing a map into any is allocation-free, whereas
// storing &m would force the parameter to escape (see httpHeaderPool for details).
var headersMapPool = sync.Pool{
	New: func() any {
		return make(map[string]string, 4)
	},
}

// queryParamsPool reduces allocations for the per-request query params map (map[string]any).
// Pooled maps are cleared before reuse and must not exceed 32 entries to prevent bloat.
var queryParamsPool = sync.Pool{
	New: func() any {
		return make(map[string]any, 4)
	},
}

func getHeadersMap() map[string]string {
	m, ok := headersMapPool.Get().(map[string]string)
	if !ok || m == nil {
		return make(map[string]string, 4)
	}
	return m
}

func putHeadersMap(m map[string]string) {
	if m == nil || len(m) > 32 {
		return
	}
	clear(m)
	headersMapPool.Put(m)
}

func getQueryParamsMap() map[string]any {
	m, ok := queryParamsPool.Get().(map[string]any)
	if !ok || m == nil {
		return make(map[string]any, 4)
	}
	return m
}

func putQueryParamsMap(m map[string]any) {
	if m == nil || len(m) > 32 {
		return
	}
	clear(m)
	queryParamsPool.Put(m)
}

// resetRequest clears every field of a pooled Request and returns its pooled
// maps. ReleaseRequest — the single put path now that every acquirer shares
// sharedRequestPool — must go through here so a future Request field is reset
// in exactly one place.
func resetRequest(req *Request) {
	putHeadersMap(req.headers)
	putQueryParamsMap(req.queryParams)
	*req = Request{maxRetries: maxRetriesUnset}
}

// sharedRequestPool is a global pool for Request objects used by external packages
// (httpc middleware path, session capture). Consolidating into a single pool improves
// hit rates under concurrency compared to multiple separate pools.
// maxRetries defaults to maxRetriesUnset so middleware-path requests use config defaults.
var sharedRequestPool = sync.Pool{
	New: func() any { return &Request{maxRetries: maxRetriesUnset} },
}

// AcquireRequest retrieves a Request from the shared pool.
// The caller must call ReleaseRequest when done.
func AcquireRequest() *Request {
	req, ok := sharedRequestPool.Get().(*Request)
	if !ok || req == nil {
		return &Request{maxRetries: maxRetriesUnset}
	}
	return req
}

// ReleaseRequest returns a Request to the shared pool after clearing all fields.
// Resets maxRetries to maxRetriesUnset so recycled requests inherit the client's retry config.
func ReleaseRequest(req *Request) {
	if req == nil {
		return
	}
	resetRequest(req)
	sharedRequestPool.Put(req)
}

// requestCallback is a callback function invoked before a request is sent.
type requestCallback func(req *Request) error

// responseCallback is a callback function invoked after a response is received.
type responseCallback func(resp *Response) error

// Request represents an HTTP request with method, URL, headers, body, and options.
//
// The exported accessor and mutator methods below implement types.RequestMutator
// (which embeds both read and write methods).
// They are trivial field pass-throughs and intentionally lack per-method godoc;
// refer to the interface definition for their contract.
type Request struct {
	method      string
	url         string
	headers     map[string]string
	queryParams map[string]any
	body        any
	timeout     time.Duration
	maxRetries  int
	// context carries the request's cancellation/deadline. Storing it here is an
	// intentional, narrow exception to the "do not store context in a struct"
	// guideline: Request is a short-lived, pooled, request-scoped object whose
	// lifetime is bounded by a single request — mirroring net/http.Request. It is
	// reset to its zero value when returned to the pool (see ReleaseRequest)
	// and is never retained beyond the request. Long-lived structs
	// that outlive a request must continue to take context.Context as the first
	// parameter instead.
	context         context.Context
	cookies         []http.Cookie
	followRedirects *bool
	maxRedirects    *int
	onRequest       requestCallback
	onResponse      responseCallback
	authFunc        requestCallback // Per-attempt dynamic Authorization hook; runs before onRequest
	streamBody      bool            // When true, skip buffering response body; caller reads via RawBodyReader
	sanitizedURL    string          // Cached per-request sanitized URL, set by middleware on first access
	allowPrivateIPs *bool           // Per-request override of client-level AllowPrivateIPs (nil = use client policy)
	// retryNonIdempotent overrides client-level RetryNonIdempotent for this
	// request (nil = use client config).
	retryNonIdempotent *bool
	// noTimeout suppresses the client-level request timeout for this request.
	// An explicit per-request timeout (WithTimeout) still applies; a deadline
	// on the caller's context is always respected.
	noTimeout bool
	// bodyFromRawReader marks a body that arrived as a raw io.Reader and was
	// buffered to []byte for retry safety: Build keeps the raw-reader
	// Content-Type contract (no automatic Content-Type) instead of the
	// []byte branch's octet-stream, so the wire is identical with retries
	// enabled or disabled. Reset with the struct on pool return.
	bodyFromRawReader bool
}

// Compile-time interface check
var _ types.RequestMutator = (*Request)(nil)

// Compile-time checks that *Request satisfies the facade's narrow capability
// interfaces (see internal/types/interfaces.go for why they exist separately
// from RequestWriter).
var (
	_ types.PrivateIPSetter          = (*Request)(nil)
	_ types.RetryNonIdempotentSetter = (*Request)(nil)
	_ types.NoTimeoutSetter          = (*Request)(nil)
	_ types.QueryParamsEnsurer       = (*Request)(nil)
	_ types.RequestCallbackSetter    = (*Request)(nil)
	_ types.AuthFuncSetter           = (*Request)(nil)
)

// Method returns the request's HTTP method (accessor with URL; implements RequestMutator).
func (r *Request) Method() string { return r.method }
func (r *Request) URL() string    { return r.url }

// Headers returns the internal pooled headers map.
// Keys are stored in canonical (http.CanonicalHeaderKey) form — see SetHeader.
// The reference is valid only for the lifetime of this request:
// after the request is released the map is cleared and recycled for other requests.
// Callers that need to retain the data (async logging, audit) must copy it.
func (r *Request) Headers() map[string]string { return r.headers }

// QueryParams returns the internal pooled query-parameter map,
// subject to the same lifetime contract as Headers — copy before retaining.
func (r *Request) QueryParams() map[string]any { return r.queryParams }
func (r *Request) Body() any                   { return r.body }
func (r *Request) Timeout() time.Duration      { return r.timeout }
func (r *Request) MaxRetries() int             { return r.maxRetries }
func (r *Request) Context() context.Context    { return r.context }
func (r *Request) Cookies() []http.Cookie      { return r.cookies }
func (r *Request) FollowRedirects() *bool      { return r.followRedirects }
func (r *Request) MaxRedirects() *int          { return r.maxRedirects }
func (r *Request) AllowPrivateIPs() *bool      { return r.allowPrivateIPs }
func (r *Request) RetryNonIdempotent() *bool   { return r.retryNonIdempotent }
func (r *Request) NoTimeout() bool             { return r.noTimeout }
func (r *Request) SanitizedURL() string        { return r.sanitizedURL }
func (r *Request) SetSanitizedURL(v string)    { r.sanitizedURL = v }

// SetMethod sets the request's HTTP method (mutator group with SetURL).
func (r *Request) SetMethod(v string) { r.method = v }
func (r *Request) SetURL(v string)    { r.url = v }

// SetHeaders replaces all headers with a COPY of v held in a pooled map,
// canonicalizing each key (see SetHeader). Keys are visited in sorted order
// so that when v holds one header under multiple casings (e.g. "Cache-Control" and "cache-control"),
// the later key in sort order deterministically wins —
// not Go's randomized map iteration order.
//
// SECURITY (pool poisoning): Request objects are pooled, and resetRequest
// returns whatever map is stored here to the shared headersMapPool (after
// clearing it). Storing a caller-owned map by reference would hand that map
// to an unrelated future request — concurrent map writes, or request A's
// headers appearing in request B. User middleware reaches this method via the RequestMutator interface,
// so the setter must copy. Internal zero-copy moves of engine-owned pooled maps use moveHeaders (see Apply).
func (r *Request) SetHeaders(v map[string]string) {
	// Recycle the previously held pooled map: r.headers is always engine-owned
	// (every assignment site draws from getHeadersMap/moveHeaders), so a repeated
	// SetHeaders on the same request can return it instead of orphaning it to GC.
	if r.headers != nil {
		putHeadersMap(r.headers)
		r.headers = nil
	}
	if v == nil {
		return
	}
	h := getHeadersMap()
	for _, k := range slices.Sorted(maps.Keys(v)) {
		h[http.CanonicalHeaderKey(k)] = v[k]
	}
	r.headers = h
}

// moveHeaders transfers ownership of an engine-pooled headers map without
// copying. The caller MUST guarantee the map was produced by getHeadersMap
// (engine-owned) and that no other reference retains it. Used by Apply.
func (r *Request) moveHeaders(v map[string]string) { r.headers = v }

// SetHeader stores a single header, canonicalizing the key via http.CanonicalHeaderKey.
// The same header set under multiple casings ("Cache-Control" and "cache-control")
// therefore collapses onto one canonical entry with the last write winning deterministically,
// matching http.Header.Set semantics.
// CanonicalHeaderKey leaves keys it cannot canonicalize unchanged;
// such keys are set directly by middleware, which bypasses option validation.
func (r *Request) SetHeader(key, value string) {
	if r.headers == nil {
		r.headers = getHeadersMap()
	}
	r.headers[http.CanonicalHeaderKey(key)] = value
}

// SetQueryParams replaces all query parameters with a COPY of v held in a pooled map.
// See SetHeaders for why copying is mandatory (pool poisoning), and for the
// recycling of the previously held map.
func (r *Request) SetQueryParams(v map[string]any) {
	if r.queryParams != nil {
		putQueryParamsMap(r.queryParams)
		r.queryParams = nil
	}
	if v == nil {
		return
	}
	q := getQueryParamsMap()
	maps.Copy(q, v)
	r.queryParams = q
}

// moveQueryParams transfers ownership of an engine-pooled query-params map.
// See moveHeaders for the ownership contract. Used by Apply.
func (r *Request) moveQueryParams(v map[string]any) { r.queryParams = v }

func (r *Request) EnsureQueryParams() map[string]any {
	if r.queryParams == nil {
		r.queryParams = getQueryParamsMap()
	}
	return r.queryParams
}
func (r *Request) SetBody(v any)                 { r.body = v }
func (r *Request) SetTimeout(v time.Duration)    { r.timeout = v }
func (r *Request) SetMaxRetries(v int)           { r.maxRetries = v }
func (r *Request) SetContext(v context.Context)  { r.context = v }
func (r *Request) SetCookies(v []http.Cookie)    { r.cookies = v }
func (r *Request) SetFollowRedirects(v *bool)    { r.followRedirects = v }
func (r *Request) SetMaxRedirects(v *int)        { r.maxRedirects = v }
func (r *Request) SetAllowPrivateIPs(v *bool)    { r.allowPrivateIPs = v }
func (r *Request) SetRetryNonIdempotent(v *bool) { r.retryNonIdempotent = v }
func (r *Request) SetNoTimeout(v bool)           { r.noTimeout = v }
func (r *Request) StreamBody() bool              { return r.streamBody }
func (r *Request) SetStreamBody(v bool)          { r.streamBody = v }

// Apply transfers all per-request mutable state from src onto r.
// It exists so callers that forward a request through a fresh engine.Request call —
// e.g. the facade middleware chain's terminal handler —
// stay in sync with the Request type by construction instead of enumerating fields by hand.
//
// Ownership: the pooled headers and query-parameter maps are MOVED, not copied —
// src's references are cleared so a later release of src cannot return the same maps to the pool twice.
// The context is not transferred: it is owned by the engine.Client.Request call that created r.
// Optional fields (followRedirects, maxRedirects, allowPrivateIPs, callbacks)
// are copied only when set on src, preserving r's defaults otherwise.
func (r *Request) Apply(src *Request) {
	r.SetMethod(src.method)
	r.SetURL(src.url)
	// Zero-copy MOVE of engine-owned pooled maps (see moveHeaders for the
	// ownership contract). The public SetHeaders/SetQueryParams copy because
	// middleware can call them with caller-owned maps.
	// Recycle r's previously held maps first so a repeated Apply does not orphan them.
	if r.headers != nil {
		putHeadersMap(r.headers)
		r.headers = nil
	}
	if r.queryParams != nil {
		putQueryParamsMap(r.queryParams)
		r.queryParams = nil
	}
	r.moveHeaders(src.headers)
	r.moveQueryParams(src.queryParams)
	r.SetBody(src.body)
	// Internal lifecycle marker (executeWithRetry sets it when retry buffering
	// replaced a caller reader): forward it too so Apply keeps its "in sync by
	// construction" promise — it is always false on facade-side requests today,
	// but a future option surface would otherwise silently lose it here and
	// mislabel the replay body's Content-Type.
	r.bodyFromRawReader = src.bodyFromRawReader
	r.SetTimeout(src.timeout)
	r.SetMaxRetries(src.maxRetries)
	r.SetCookies(src.cookies)
	if src.followRedirects != nil {
		r.SetFollowRedirects(src.followRedirects)
	}
	if src.maxRedirects != nil {
		r.SetMaxRedirects(src.maxRedirects)
	}
	if src.allowPrivateIPs != nil {
		r.SetAllowPrivateIPs(src.allowPrivateIPs)
	}
	if src.retryNonIdempotent != nil {
		r.SetRetryNonIdempotent(src.retryNonIdempotent)
	}
	r.SetNoTimeout(src.noTimeout)
	r.SetStreamBody(src.streamBody)
	if src.onRequest != nil {
		r.SetOnRequest(src.onRequest)
	}
	if src.onResponse != nil {
		r.SetOnResponse(src.onResponse)
	}
	// Forwarded unconditionally (nil overwrites nil): Apply's "in sync by
	// construction" promise — a middleware forwarding the request would
	// otherwise silently drop the dynamic auth hook.
	r.SetAuthFunc(src.authFunc)
	if src.sanitizedURL != "" {
		r.SetSanitizedURL(src.sanitizedURL)
	}
	// Ownership transfer of pooled maps (see doc comment).
	src.headers = nil
	src.queryParams = nil
}

// OnRequest returns the pre-request callback; SetOnRequest/SetOnResponse are the mutators.
func (r *Request) OnRequest() requestCallback        { return r.onRequest }
func (r *Request) OnResponse() responseCallback      { return r.onResponse }
func (r *Request) SetOnRequest(cb requestCallback)   { r.onRequest = cb }
func (r *Request) SetOnResponse(cb responseCallback) { r.onResponse = cb }

// AuthFunc returns the per-attempt dynamic Authorization hook (nil when unset).
// See SetAuthFunc.
func (r *Request) AuthFunc() requestCallback { return r.authFunc }

// SetAuthFunc stores the per-attempt dynamic Authorization hook: the engine
// invokes it inside executeRequest before Build (so headers it writes
// participate in validation and wire serialization) and once per retry
// attempt, BEFORE onRequest — an onRequest that also writes Authorization
// wins, matching SetHeader's last-write semantics.
func (r *Request) SetAuthFunc(cb requestCallback) { r.authFunc = cb }

// AuthFuncMutator returns the auth hook as func(types.RequestMutator) error
// (see OnRequestMutator for the adaptation note).
func (r *Request) AuthFuncMutator() func(types.RequestMutator) error {
	if r.authFunc == nil {
		return nil
	}
	return func(req types.RequestMutator) error { return r.authFunc(req.(*Request)) }
}

// SetAuthFuncMutator stores the auth hook supplied as func(types.RequestMutator) error
// (see SetOnRequestMutator).
func (r *Request) SetAuthFuncMutator(cb func(types.RequestMutator) error) {
	if cb == nil {
		r.authFunc = nil
		return
	}
	r.authFunc = func(req *Request) error { return cb(req) }
}

// OnRequestMutator returns the pre-request callback as a func(types.RequestMutator) error.
// The field stores the concrete requestCallback type whose underlying representation is func(*Request) error;
// the two named func types differ, so the concrete callback is adapted by wrapping
// (a *Request is a types.RequestMutator) rather than converted.
func (r *Request) OnRequestMutator() func(types.RequestMutator) error {
	if r.onRequest == nil {
		return nil
	}
	return func(req types.RequestMutator) error { return r.onRequest(req.(*Request)) }
}

// OnResponseMutator returns the post-response callback as a func(types.ResponseMutator) error
// (see OnRequestMutator for the adaptation note).
func (r *Request) OnResponseMutator() func(types.ResponseMutator) error {
	if r.onResponse == nil {
		return nil
	}
	return func(resp types.ResponseMutator) error { return r.onResponse(resp.(*Response)) }
}

// SetOnRequestMutator stores a pre-request callback supplied as func(types.RequestMutator) error,
// adapting it to the concrete requestCallback type the field stores
// (which the engine invokes with a *Request).
// The type assertion narrows the interface parameter back to the concrete request the engine always passes.
// These two methods are the sole bridge the types.RequestCallbackSetter contract needs:
// the public facade installs callbacks through this interface-facing pair so it never names *engine.Request.
func (r *Request) SetOnRequestMutator(cb func(types.RequestMutator) error) {
	if cb == nil {
		r.onRequest = nil
		return
	}
	r.onRequest = func(req *Request) error { return cb(req) }
}

// SetOnResponseMutator stores a post-response callback supplied as func(types.ResponseMutator) error
// (see SetOnRequestMutator).
func (r *Request) SetOnResponseMutator(cb func(types.ResponseMutator) error) {
	if cb == nil {
		r.onResponse = nil
		return
	}
	r.onResponse = func(resp *Response) error { return cb(resp) }
}

// effectiveFollowRedirects is the single resolution definition
// for the requestProcessor.Build and Client.executeRequest call sites,
// which previously mirrored each other's inline resolution by hand —
// drift there would desync the replay-body decision (Build)
// from the actual redirect behavior (executeRequest).
func effectiveFollowRedirects(config *Config, req *Request) bool {
	if req.FollowRedirects() != nil {
		return *req.FollowRedirects()
	}
	return config.FollowRedirects
}

// httpRequestPool reduces allocations for the per-request *http.Request used
// as a template before WithContext. The template is returned to the pool
// immediately after WithContext creates the actual request.
var httpRequestPool = sync.Pool{
	New: func() any { return &http.Request{} },
}

// Pre-canonicalized forms of the header keys set on every request. Computing
// these once at init time avoids a per-request http.CanonicalHeaderKey
// allocation (which allocates even for already-canonical input) on the hot
// path. Keys are stored exactly as http.CanonicalHeaderKey would produce them.
var (
	hdrContentType    = http.CanonicalHeaderKey("Content-Type")
	hdrAcceptEncoding = http.CanonicalHeaderKey("Accept-Encoding")
	hdrUserAgent      = http.CanonicalHeaderKey("User-Agent")
	hdrAuthorization  = http.CanonicalHeaderKey("Authorization")
	hdrCookie         = http.CanonicalHeaderKey("Cookie")
	hdrContentLength  = http.CanonicalHeaderKey("Content-Length")

	// hdrContentEncoding is used by responseProcessor — defined here alongside
	// the other pre-canonicalized keys to keep them in one place.
	hdrContentEncoding = http.CanonicalHeaderKey("Content-Encoding")
)

type requestProcessor struct {
	config           *Config
	canonicalHeaders map[string]string // config.Headers with pre-canonicalized keys
}

func newRequestProcessor(config *Config) *requestProcessor {
	rp := &requestProcessor{config: config}
	// Pre-canonicalize config header keys once at construction time.
	// This eliminates per-request http.CanonicalHeaderKey calls for every
	// config header, plus the http.Header.Get overhead (which internally
	// re-canonicalizes on every lookup).
	if len(config.Headers) > 0 {
		rp.canonicalHeaders = make(map[string]string, len(config.Headers))
		for k, v := range config.Headers {
			rp.canonicalHeaders[http.CanonicalHeaderKey(k)] = v
		}
	}
	return rp
}

// headerValueIsEmpty reports whether key is absent from h or its first value
// is the empty string. It replaces http.Header.Get(key) == "" on the hot path:
// Get always calls textproto.CanonicalMIMEHeaderKey internally, even when the
// key is already canonical. A direct map read skips that entirely. The key
// MUST already be in canonical (http.CanonicalHeaderKey) form.
func headerValueIsEmpty(h http.Header, key string) bool {
	vals := h[key]
	return len(vals) == 0 || vals[0] == ""
}

func (p *requestProcessor) Build(req *Request) (*http.Request, error) {
	if req.Method() == "" {
		req.SetMethod("GET")
	}

	if req.Context() == nil {
		req.SetContext(backgroundCtx)
	}

	// Use cached URL parsing to avoid expensive url.Parse() calls.
	// Optimization: use read-only cache path when URL won't be modified,
	// avoiding a cloneURL allocation per request.
	var parsedURL *url.URL
	var urlErr error
	if len(req.QueryParams()) == 0 {
		parsedURL, urlErr = globalURLCache.GetReadOnly(req.URL())
		if urlErr == nil {
			// Defensive shallow copy (M17): the cached *url.URL is shared
			// process-wide across every client. Nothing in this package
			// mutates it, but the http.Request built below embeds the pointer
			// directly, and any downstream RoundTripper, redirect handler or
			// middleware assigning to req.URL's fields would otherwise poison
			// the cache for every other request to the same URL. One struct
			// copy turns GetReadOnly's "callers MUST NOT modify" contract into
			// a structural guarantee. (url.URL holds only strings, bools and
			// a *Userinfo pointer, so a shallow copy is safe to hand out.)
			urlCopy := *parsedURL
			parsedURL = &urlCopy
		}
	} else {
		parsedURL, urlErr = globalURLCache.Get(req.URL())
	}
	if urlErr != nil {
		// SECURITY (SEC-001 M-1): url.Parse errors quote the raw URL verbatim
		// (`parse "…?token=…": …`). This path only runs when pre-flight URL
		// validation is disabled (Security.ValidateURL=false), but redaction
		// must not depend on that setting.
		return nil, fmt.Errorf("invalid URL: %w", redactURLInError(urlErr, req.URL()))
	}

	if len(req.QueryParams()) > 0 {
		// parsedURL is already a clone from the cache, safe to modify directly.
		parsedURL.RawQuery = appendQueryParams(parsedURL.RawQuery, req.QueryParams())
	}

	// Redirect following decides whether a replayable body is worth capturing:
	// net/http only calls Request.GetBody to re-send a body when following a
	// 307/308 redirect. effectiveFollowRedirects is the same resolution the
	// SetRedirectPolicy call site in Client.executeRequest applies.
	followRedirects := effectiveFollowRedirects(p.config, req)

	body, contentType, replaySrc, rebuildBody, err := p.buildRequestBody(req, followRedirects)
	if err != nil {
		return nil, err
	}

	// Construct http.Request directly to avoid:
	//   1. parsedURL.String() allocation (URL to string)
	//   2. url.Parse re-parsing that string back to *url.URL
	//   3. io.NopCloser wrapper for body readers that implement io.ReadCloser
	var bodyRC io.ReadCloser
	if body != nil {
		if rc, ok := body.(io.ReadCloser); ok {
			bodyRC = rc
		} else {
			bodyRC = io.NopCloser(body)
		}
	}

	method := req.Method()
	ctx := req.Context()

	// Use a pooled template for the initial http.Request to avoid one heap
	// allocation. WithContext creates a shallow copy (new *http.Request) and
	// sets the unexported ctx field — the only public API to set context.
	// After WithContext returns, the template's fields are stale but harmless:
	// the copy owns its own field values (shallow-copied pointers), and the
	// template is zeroed on next use (*tmpl = http.Request{...}). The template
	// is returned to the pool immediately, keeping it warm for the next call.
	// Safe pool assertion (v, ok := ...) matching every other accessor in the
	// package — a poisoned pool must degrade to an allocation, not a panic.
	tmpl, ok := httpRequestPool.Get().(*http.Request)
	if !ok || tmpl == nil {
		tmpl = &http.Request{}
	}
	*tmpl = http.Request{
		Method:     method,
		URL:        parsedURL,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     getHTTPHeader(),
		Body:       bodyRC,
		Host:       parsedURL.Host,
	}
	httpReq := tmpl.WithContext(ctx)
	// SECURITY: WithContext is a shallow copy — tmpl.Header and the in-flight
	// httpReq.Header are the same (pooled) map. Reset the whole template
	// before the Put so no request-scoped state (sensitive header values,
	// the URL's query string, Host) is retained via the global pool — the
	// same release-clears-references discipline every other pool here
	// follows. Build re-populates every field on take.
	*tmpl = http.Request{}
	httpRequestPool.Put(tmpl)

	// Set Content-Length from known body types
	p.setContentLength(httpReq, body)

	// GetBody lets net/http replay the body on 307/308 redirects (method and
	// body are preserved for these codes). Without it, a bodied request that
	// receives 307/308 is returned the 3xx response unfollowed.
	setRequestGetBody(httpReq, followRedirects, replaySrc, rebuildBody)

	// Header values are stored in http.Header as []string. http.Header.Set
	// allocates a fresh []string{value} on every call; assigning len-1 windows
	// into one shared backing slice (headerVals) instead collapses N per-request
	// allocations down to one. Each entry is a cap-1 slice (headerVals[i:i+1:i+1])
	// so entries never alias each other, matching Set's single-value semantics.
	// The backing array is retained with the header map (transferred to the
	// Result via captureRequestHeaders), exactly as individual slices would be.
	// It therefore cannot be pooled: the Result outlives this request and keeps
	// the array alive, so a recycled array would overwrite the previous
	// request's headers.
	headerVals := make([]string, 0, 8)
	// setHeader stores a single-value header. canonKey must already be in
	// http.CanonicalHeaderKey form. The fixed keys set on every request
	// (Content-Type / Accept-Encoding / User-Agent) use the pre-canonicalized
	// package vars above, and config headers are pre-canonicalized at processor
	// construction time (canonicalHeaders). Per-request user headers
	// (req.Headers) are canonicalized at store time (SetHeader/SetHeaders),
	// so the CanonicalHeaderKey call in their loop below is an allocation-free
	// no-op scan, kept as defense-in-depth for the invariant.
	setHeader := func(canonKey, value string) {
		idx := len(headerVals)
		headerVals = append(headerVals, value)
		httpReq.Header[canonKey] = headerVals[idx : idx+1 : idx+1]
	}

	if contentType != "" && headerValueIsEmpty(httpReq.Header, hdrContentType) {
		setHeader(hdrContentType, contentType)
	}

	for canonKey, value := range p.canonicalHeaders {
		if headerValueIsEmpty(httpReq.Header, canonKey) {
			setHeader(canonKey, value)
		}
	}

	for key, value := range req.Headers() {
		setHeader(http.CanonicalHeaderKey(key), value)
	}

	// URL userinfo → Basic auth, matching net/http behavior. The URL cache
	// strips credentials when parsing (urlCache.getInternal sets
	// parsed.User = nil),
	// so without this the credentials would be silently dropped. An explicit
	// Authorization header (WithHeader/WithBasicAuth) always wins. The "@"
	// pre-filter keeps the common path at one string scan.
	if strings.Contains(req.URL(), "@") {
		if u, parseErr := url.Parse(req.URL()); parseErr == nil && u.User != nil {
			if headerValueIsEmpty(httpReq.Header, hdrAuthorization) {
				password, _ := u.User.Password()
				creds := u.User.Username() + ":" + password
				setHeader(hdrAuthorization, "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
			}
		}
	}

	// Add Accept-Encoding automatically since DisableCompression is true
	// and we handle decompression manually. Allows user override via WithHeader.
	// Streaming responses bypass the buffered decompression pipeline, so they
	// must request uncompressed bytes — otherwise servers honoring gzip would
	// deliver compressed bytes straight to the caller (e.g. Download writing
	// a gzip stream to disk).
	if headerValueIsEmpty(httpReq.Header, hdrAcceptEncoding) {
		if req.StreamBody() {
			setHeader(hdrAcceptEncoding, "identity")
		} else {
			setHeader(hdrAcceptEncoding, "gzip, deflate")
		}
	}

	if p.config.UserAgent != "" && headerValueIsEmpty(httpReq.Header, hdrUserAgent) {
		setHeader(hdrUserAgent, p.config.UserAgent)
	}

	// Add cookies to the request by building a single Cookie header string.
	// This replaces per-cookie http.Request.AddCookie calls, which each
	// allocate via fmt.Sprintf + Header.Get + Header.Set. For N cookies the
	// old path allocated ~3N objects; this path allocates 1 (the header string).
	// When the client carries a cookie jar, the transport parses this header
	// into a per-request overlay jar whose manual entries REPLACE jar entries
	// with the same name (transport.cookieOverlayJar): per-request cookies win
	// over jar cookies, the header itself is consumed per hop, and the overlay
	// supplies exactly one value per name — so no jar-based dedup happens here.
	// (An earlier version dropped jar-covered names at Build time, which
	// silently defeated the overlay's documented manual-wins contract.)
	cookies := req.Cookies()
	if len(cookies) > 0 {
		built := buildCookieHeader(cookies)
		// Merge with an explicit Cookie header (WithHeader/WithHeaderMap)
		// instead of overwriting it: the user header stays first, so a
		// same-name entry resolves to it. That holds on both paths: jar-less
		// clients send the header verbatim and servers read the first match
		// (like net/http's r.Cookie); jar-backed clients resolve it through
		// the overlay, whose first-manual-occurrence-wins rule keeps the
		// header entry ahead of a same-name WithCookies entry. The previous
		// unconditional overwrite silently dropped the user header.
		if existing := httpReq.Header[hdrCookie]; len(existing) > 0 && existing[0] != "" {
			built = existing[0] + "; " + built
		}
		setHeader(hdrCookie, built)
	}

	return httpReq, nil
}

// buildRequestBody marshals req's body into the wire reader and plans 307/308
// replay. It owns the body type switch — string/[]byte/io.Reader sources, XML,
// buffered and streamed multipart, JSON — and returns:
//   - body: the wire reader (a size-limit reader wraps streaming sources when
//     MaxRequestBodySize is set)
//   - contentType: the detected Content-Type ("" = none; a pre-set
//     Content-Type header on the request or config suppresses detection)
//   - replaySrc: a stable (non-pooled) snapshot source for GetBody —
//     string/[]byte sources are closed over as-is (immutable or caller-owned,
//     same exposure as net/http's own NewRequest); the three concrete reader
//     types net/http itself makes replayable (*strings.Reader, *bytes.Reader,
//     *bytes.Buffer) are snapshotted the same way net/http's NewRequest does;
//     every other io.Reader body is left nil (not replayable — a consumed
//     stream cannot be rewound), and the retry path has already buffered
//     those to []byte
//   - rebuildBody: a lazy re-derivation for pooled-body types — the
//     streamed-multipart preamble plus re-opened file handles, a re-serialized
//     buffered multipart form, or a re-encoded JSON body — always with the
//     SAME boundary/length the Content-Type and Content-Length headers already
//     carry (redirects preserve both). Deferring the derivation replaces the
//     eager full-body clone the snapshot approach required: the overwhelming
//     majority of requests never see a 307/308, so it was pure waste on them.
//
// Build assembles httpReq.GetBody from replaySrc/rebuildBody via
// setRequestGetBody when redirects are enabled.
func (p *requestProcessor) buildRequestBody(req *Request, followRedirects bool) (body io.Reader, contentType string, replaySrc any, rebuildBody func() (io.ReadCloser, error), err error) {
	if req.Body() == nil {
		return nil, "", nil, nil, nil
	}
	switch v := req.Body().(type) {
	case string:
		body = getPooledStringsReader(v)
		contentType = "text/plain"
		replaySrc = v
	case []byte:
		body = getPooledBytesReader(v)
		contentType = "application/octet-stream"
		if req.bodyFromRawReader {
			// Buffered from a raw io.Reader for retry safety: keep the
			// raw-reader contract — no automatic Content-Type (the
			// facade deliberately leaves raw readers to the caller) —
			// so enabling retries does not change the wire.
			contentType = ""
		}
		replaySrc = v
	case io.Reader:
		if isNilReader(v) {
			return nil, "", nil, nil, fmt.Errorf("request body is a nil io.Reader (%T)", v)
		}
		body = v
		// net/http-replayable concrete types keep 307/308 replay here too
		// (previously they fell into the generic non-replayable bucket,
		// so a bodied POST receiving 307/308 surfaced the 3xx unfollowed —
		// a silent divergence from plain net/http for exactly the reader
		// types the stdlib replays). The snapshot is taken BEFORE the
		// limit-reader wrap so GetBody reproduces the same bytes.
		switch v.(type) {
		case *strings.Reader, *bytes.Reader, *bytes.Buffer:
			replaySrc = v
		}
		// SECURITY: MaxRequestBodySize must not fail open for streaming
		// bodies — the pre-send validator can only size known types
		// (string/[]byte/url.Values/*types.FormData). Wrap in a counting
		// reader that aborts the transfer once the limit is crossed; a
		// body exactly at the limit still passes.
		if limit := p.config.MaxRequestBodySize; limit > 0 {
			body = newBodyLimitReader(v, limit)
		}
	default:
		// Header keys are stored canonicalized (SetHeader), so the map
		// already holds "Content-Type" under hdrContentType; read it
		// directly instead of re-canonicalizing on every lookup.
		existingContentType := req.Headers()[hdrContentType]
		// Client-level Config.Headers participate in the marshal
		// decision: auto-detection writes its Content-Type first and
		// config headers only fill empty slots in Build's header assembly,
		// so without this lookup a configured "application/xml"
		// would be silently overridden by the detected
		// "application/json" (both in the marshaling and on the wire).
		if existingContentType == "" {
			existingContentType = p.canonicalHeaders[hdrContentType]
		}

		if isXMLContentType(existingContentType) {
			xmlData, err := xml.Marshal(v)
			if err != nil {
				return nil, "", nil, nil, fmt.Errorf("marshal XML failed: %w", err)
			}
			body = getPooledBytesReader(xmlData)
			contentType = "application/xml"
			replaySrc = xmlData
		} else if fd, ok := v.(*types.FormData); ok {
			if fd == nil {
				// A typed-nil (*FormData)(nil) passes the assertion above;
				// the field accesses below would panic on it.
				return nil, "", nil, nil, fmt.Errorf("multipart body is a nil *FormData")
			}
			boundary, err := newMultipartBoundary()
			if err != nil {
				return nil, "", nil, nil, err
			}
			contentType = "multipart/form-data; boundary=" + boundary

			if len(fd.Streams) == 0 {
				// Fully-buffered path (see SECURITY note below — the sink
				// validation lives in writeBufferedMultipartParts).
				buf := getMultipartBuffer()
				first := true
				if err := writeBufferedMultipartParts(buf, fd, boundary, &first); err != nil {
					putMultipartBuffer(buf)
					return nil, "", nil, nil, err
				}
				// Closing delimiter — byte-identical to multipart.Writer.Close,
				// including the leading CRLF it emits even for an empty form.
				buf.WriteString("\r\n--")
				buf.WriteString(boundary)
				buf.WriteString("--\r\n")

				body = getPooledMultipartBufferWrapper(buf)
				if followRedirects {
					// Lazy 307/308 replay: re-serialize fd with the SAME
					// boundary only when a redirect actually occurs, instead
					// of cloning the whole body up front (see
					// rebuildBufferedMultipart for the length guard).
					wantLen := buf.Len()
					rebuildBody = func() (io.ReadCloser, error) {
						return rebuildBufferedMultipart(fd, boundary, wantLen)
					}
				}
			} else {
				// Streamed path: fields and buffered Files go into the
				// immutable preamble; each Stream source is opened lazily
				// at send time and never buffered. Token validation and
				// Path stat'ing happen in newMultipartStreamBody (the same
				// sink rules as the buffered path).
				sb, err := newMultipartStreamBody(fd, boundary)
				if err != nil {
					return nil, "", nil, nil, err
				}
				if sb.allSized() {
					body = sb
					if followRedirects {
						// 307/308 replay re-opens the Path sources and
						// MUST serialize with this same boundary: the
						// redirect preserves the Content-Type header
						// verbatim, so a regenerated boundary would no
						// longer match the body.
						rebuildBody = func() (io.ReadCloser, error) { return sb.cloneFresh(), nil }
					}
				} else {
					// Generic-reader sources: no exact Content-Length
					// (chunked), no 307/308 replay (unfollowed, matching
					// the raw io.Reader contract). MaxRequestBodySize
					// enforces via the counting reader — the wrap hides
					// the length, which is unknown here anyway.
					if limit := p.config.MaxRequestBodySize; limit > 0 {
						body = newBodyLimitReader(sb, limit)
					} else {
						body = sb
					}
				}
			}
		} else {
			// Use pooled buffer for JSON encoding to reduce allocations
			buf := getJSONBuffer()
			encoder := json.NewEncoder(buf)
			if err := encoder.Encode(v); err != nil {
				putJSONBuffer(buf)
				return nil, "", nil, nil, fmt.Errorf("marshal JSON failed: %w", err)
			}
			// Trim trailing newline added by json.Encoder.Encode
			// to maintain compatibility with json.Marshal behavior
			if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == '\n' {
				buf.Truncate(len(b) - 1)
			}
			body = getPooledJSONBufferWrapper(buf)
			contentType = "application/json"
			if followRedirects {
				// Lazy 307/308 replay: re-encode v only when a redirect
				// actually occurs, instead of cloning the pooled buffer up
				// front (see rebuildJSONBody for the determinism and
				// length guards).
				wantLen := buf.Len()
				rebuildBody = func() (io.ReadCloser, error) {
					return rebuildJSONBody(v, wantLen)
				}
			}
		}
	}
	return body, contentType, replaySrc, rebuildBody, nil
}

// setRequestGetBody installs httpReq.GetBody for 307/308 replay from the
// stable sources buildRequestBody produced. replaySrc covers the body types
// net/http itself replays — each call returns a fresh reader over the stable
// snapshot, and length always matches ContentLength because both derive from
// the same bytes. rebuildBody is the lazy re-derivation for pooled bodies
// (streamed multipart with all-Path sources, buffered multipart, JSON):
// ContentLength stays exact because the streamed open-time stat check rejects
// file drift and the buffered/JSON guards reject size drift.
func setRequestGetBody(httpReq *http.Request, followRedirects bool, replaySrc any, rebuildBody func() (io.ReadCloser, error)) {
	if followRedirects && replaySrc != nil {
		switch src := replaySrc.(type) {
		case string:
			httpReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(src)), nil
			}
		case []byte:
			httpReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(src)), nil
			}
		case *strings.Reader:
			// net/http's own snapshot semantics (http.NewRequest): a struct
			// copy of the reader carries its read position, and each GetBody
			// call replays from that snapshot via a fresh copy.
			snapshot := *src
			httpReq.GetBody = func() (io.ReadCloser, error) {
				r := snapshot
				return io.NopCloser(&r), nil
			}
		case *bytes.Reader:
			snapshot := *src
			httpReq.GetBody = func() (io.ReadCloser, error) {
				r := snapshot
				return io.NopCloser(&r), nil
			}
		case *bytes.Buffer:
			buf := src.Bytes()
			httpReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(buf)), nil
			}
		}
	}
	if rebuildBody != nil {
		httpReq.GetBody = rebuildBody
	}
}

// setContentLength sets Content-Length on the http.Request for known body types.
// This avoids the stdlib's reflection-based detection when constructing requests directly.
func (p *requestProcessor) setContentLength(req *http.Request, body io.Reader) {
	if v, ok := body.(*pooledBody); ok {
		req.ContentLength = int64(v.Len())
		return
	}
	// Streamed multipart bodies carry an exact stat-derived size as int64
	// (avoiding 32-bit int overflow for large multi-file uploads).
	if v, ok := body.(interface{ Len() int64 }); ok {
		req.ContentLength = v.Len()
		return
	}
	// net/http parity (http.NewRequest): the three concrete reader types
	// carry a knowable length, so send Content-Length instead of
	// Transfer-Encoding: chunked — servers, proxies, and request-signing
	// schemes that reject (or sign over) chunked uploads expect the stdlib's
	// wire shape. The bodyLimitReader wrap (MaxRequestBodySize) hides the
	// concrete type and with it the authoritative length; those requests
	// stay chunked.
	switch v := body.(type) {
	case *strings.Reader:
		req.ContentLength = int64(v.Len())
	case *bytes.Reader:
		req.ContentLength = int64(v.Len())
	case *bytes.Buffer:
		req.ContentLength = int64(v.Len())
	}
}

// FormatQueryParam converts a value to string for query parameters.
// Optimized to avoid fmt.Sprintf allocations for common types.
//
// MAINTENANCE: this type switch has two siblings that MUST stay in sync —
// writeQueryParamValue (pools.go, writes the wire format) and the facade's
// queryValueLength (public_options_header.go, measures length without allocating).
// Parity tests guard the drift; when adding a type, add it to all three.
// Slices ([]string, []any) render comma-joined here for inspection; the wire
// path expands them into repeated "key=value" pairs instead (writeQueryParamPairs).
func FormatQueryParam(v any) string {
	if v == nil {
		return ""
	}
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case int32:
		return strconv.FormatInt(int64(val), 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(val), 'f', -1, 32)
	case bool:
		return strconv.FormatBool(val)
	case []string:
		return strings.Join(val, ",")
	case []any:
		parts := make([]string, len(val))
		for i, e := range val {
			parts[i] = FormatQueryParam(e)
		}
		return strings.Join(parts, ",")
	case fmt.Stringer:
		return val.String()
	default:
		return fmt.Sprintf("%v", val)
	}
}

// isXMLContentType reports whether a Content-Type header value designates XML.
// Comparison ignores parameters ("; charset=...") and case, matching
// mime.ParseMediaType semantics without its allocation. Without this, a body
// declared as "application/xml; charset=utf-8" fell through to JSON encoding
// while the header still advertised XML.
func isXMLContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	if mediaType, _, ok := strings.Cut(contentType, ";"); ok {
		contentType = mediaType
	}
	contentType = strings.TrimSpace(contentType)
	return strings.EqualFold(contentType, "application/xml") ||
		strings.EqualFold(contentType, "text/xml")
}
