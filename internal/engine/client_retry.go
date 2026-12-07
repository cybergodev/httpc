package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

// httpcDebug caches the HTTPC_DEBUG environment-variable check to avoid a
// syscall on every retry attempt and proxy selection. Evaluated once at first
// use via sync.OnceValue; subsequent calls return the cached bool.
var httpcDebug = sync.OnceValue(func() bool {
	return os.Getenv("HTTPC_DEBUG") != ""
})

// closeBodyReader closes r when it is an io.Closer (best-effort). Used by the
// retry loop once a caller-supplied io.Reader body has been buffered (or the
// request is aborting): on the non-retry path the transports own and close the
// request body (the standard stack in net/http's send; the fingerprint
// adapter's fail path closes it on its early errors), so an *os.File passed
// via WithBody would otherwise leak one handle per request until the GC
// finalizer runs.
func closeBodyReader(r io.Reader) {
	if rc, ok := r.(io.Closer); ok {
		_ = rc.Close() // best-effort: fully buffered or the request is aborting
	}
}

// transferCancelOwnership moves overallCancel into resp.cancelFunc so the
// deferred overallCancel in executeWithRetry cannot fire: streaming responses
// need the cancel to stay alive until ReleaseResponse. It CHAINS onto any
// cancelFunc already stored by executeRequest (a per-attempt streamCancel)
// instead of overwriting it — overwriting would orphan that cancel func and
// pin its timer until the deadline. Both call sites (success path and the
// defensive (nil, nil) fallback) previously carried verbatim copies of this
// block; the single definition keeps them from drifting.
func transferCancelOwnership(resp *Response, overallCancel *context.CancelFunc) {
	// Read rawBodyReader through the bodyMu-disciplined getter (matching the
	// streaming write path and ReleaseResponse); cancelFunc has no accessor —
	// its direct reads/writes here and in the streaming path are safe because
	// the Response has not escaped to the caller yet (single goroutine).
	if *overallCancel == nil || resp.RawBodyReader() == nil {
		return
	}
	if prev := resp.cancelFunc; prev != nil {
		inner, outer := prev, *overallCancel
		resp.cancelFunc = func() { inner(); outer() }
	} else {
		resp.cancelFunc = *overallCancel
	}
	*overallCancel = nil
}

// attributeProxyURL stamps the proxy selected for the failed attempt onto a
// classified error, mirroring the success path's resp.SetProxyURL(proxyRec.Last())
// (see ClientError.ProxyURL). rec may be nil (direct connection, or no proxy
// configured) — Last() is nil-safe and leaves ProxyURL empty, which the field
// docs define as "no proxy was used or none was selected". Errors that are not
// *ClientError (defensive fallbacks) pass through untouched.
func attributeProxyURL(err error, rec *connection.ProxyRecorder) error {
	if clientErr, ok := err.(*ClientError); ok {
		clientErr.ProxyURL = rec.Last()
	}
	return err
}

// effectiveRequestTimeout resolves the per-request timeout budget: an explicit
// WithTimeout value always wins; without one, NoTimeout suppresses the
// client-level Config.Timeout; otherwise the client default applies. A
// non-positive result means "no budget".
//
// The explicit timeout is checked FIRST deliberately: both options' public
// docs promise that WithNoTimeout lifts only the client-level default while
// an explicit WithTimeout is "always honored" — so the documented combination
// WithNoTimeout()+WithTimeout(30s) must keep its 30s cap, never run
// unbounded. (NoTimeout alone still lifts the client default entirely.)
func effectiveRequestTimeout(c *Client, req *Request) time.Duration {
	if t := req.Timeout(); t > 0 {
		return t
	}
	if req.NoTimeout() {
		return 0
	}
	return c.config.Timeout
}

// wrapCtxIfFarther returns a context carrying a timeout deadline when timeout
// is positive AND the parent either has no deadline or a farther one; any
// nearer parent deadline wins untouched. Otherwise the parent is returned
// unchanged with a nil CancelFunc, and callers must defer the cancel only
// when non-nil. Both timeout application sites — the shared retry budget in
// executeWithRetry and the per-attempt budget in executeRequest — previously
// carried byte-identical copies of this judgment; keeping it in one place
// prevents the two paths from drifting apart on exactly the invariant
// timeout semantics depend on (a nearer caller deadline always wins).
func wrapCtxIfFarther(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, nil
	}
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline && time.Until(deadline) <= timeout {
		return ctx, nil
	}
	return context.WithTimeout(ctx, timeout)
}

func (c *Client) sleepWithContext(ctx context.Context, duration time.Duration) error {
	if ctx == nil {
		time.Sleep(duration)
		return nil
	}

	// Go 1.23+ made time.Timer garbage-collectable and no longer requires the
	// explicit channel drain after Stop; the pooled-timer micro-optimization
	// that predates that change is needless complexity for a backoff sleep that
	// runs a handful of times per request. A plain timer is simpler and correct.
	timer := time.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// proxyRotationSeed is the per-request rotation state resolved once before the
// attempts run: ok reports whether a base proxy index was reserved (false when
// no proxy is configured or the pool did not hand out an index), and baseIdx
// is that index — consumed inline by the fast path, or +attempt per retry by
// the slow path.
type proxyRotationSeed struct {
	baseIdx int
	ok      bool
}

// attachProxyContext installs the per-request proxy recorder on ctx — the
// single assembly point shared by the zero-retry fast path and the slow retry
// path, which previously hand-copied the same "HasProxy gate → recorder →
// NextProxyIndex → CloseIdleConnections" sequence. Only a configured proxy
// touches the request context: without one, ctx (possibly nil) passes through
// and no recorder is allocated, keeping the direct path allocation-free.
// rotate requests a rotation base index from the pool; when one is reserved
// and ProxyRotatePerRequest is set, idle connections are closed so the
// transport re-evaluates Proxy() instead of reusing the previous tunnel.
func (c *Client) attachProxyContext(ctx context.Context, rotate bool) (context.Context, *connection.ProxyRecorder, proxyRotationSeed) {
	if c.connectionPool == nil || !c.connectionPool.HasProxy() {
		return ctx, nil, proxyRotationSeed{}
	}
	if ctx == nil {
		ctx = backgroundCtx
	}
	rec := &connection.ProxyRecorder{}
	ctx = connection.WithProxyRecorder(ctx, rec)
	var seed proxyRotationSeed
	if rotate {
		idx, ok := c.connectionPool.NextProxyIndex()
		seed.baseIdx, seed.ok = idx, ok
		if ok && c.config.ProxyRotatePerRequest {
			c.connectionPool.CloseIdleConnections()
		}
	}
	return ctx, rec, seed
}

// defaultRetryBodySize caps the retry pre-buffer of io.Reader bodies when
// Config.MaxRetryBodySize is unset (<= 0). 8MB, not larger: the pre-buffer
// fully resident in memory BEFORE the first byte is sent, so the default
// bounds the worst-case footprint of a plain io.Reader upload.
const defaultRetryBodySize int64 = 8 * 1024 * 1024 // 8MB

// executeWithRetry executes a request with intelligent retry logic.
// Optimized for performance with minimal allocations and efficient error handling.
func (c *Client) executeWithRetry(req *Request) (*Response, error) {
	// Determine max retries: maxRetriesUnset = not configured (use config default), 0 = explicitly disabled
	maxRetries := req.MaxRetries()
	if maxRetries < 0 {
		if c.config.CustomRetryPolicy != nil {
			maxRetries = c.config.CustomRetryPolicy.MaxRetries()
		} else {
			maxRetries = c.retryEngine.MaxRetries()
		}
	}
	// A custom policy returning a negative MaxRetries violates the RetryPolicy
	// contract. Clamp to 0 so the request still executes once via the fast
	// path below — without this it fell into a never-entered retry loop and
	// returned "request failed after N attempts" without ever sending.
	if maxRetries < 0 {
		maxRetries = 0
	}

	// SAFETY: non-idempotent methods (POST, PATCH, custom methods) are not
	// retried by default. A timeout or retryable 5xx may arrive after the
	// server already committed the operation, and replaying the buffered body
	// would duplicate it (duplicate payment, double insert, ...). Opt in via
	// Config.RetryNonIdempotent or the WithRetryNonIdempotent per-request
	// option. Zeroing the budget here also takes the fast path below, which
	// skips the 100MB retry body buffering — large POST bodies stream instead
	// of being buffered solely for replay.
	if maxRetries > 0 && !isIdempotentMethod(req.Method()) {
		allowNonIdempotent := c.config.RetryNonIdempotent
		if override := req.RetryNonIdempotent(); override != nil {
			allowNonIdempotent = *override
		}
		if !allowNonIdempotent {
			maxRetries = 0
		}
	}

	// SAFETY: a streamed multipart body with generic io.Reader sources is
	// single-shot — Build runs per attempt and the shared *FormData would
	// re-wrap an exhausted reader, silently uploading an empty part on every
	// retry. Fail fast with an actionable error instead; WithFileFromPath
	// sources re-open per attempt and are unaffected.
	if maxRetries > 0 && formDataHasGenericStreams(req.body) {
		return nil, classifyError(fmt.Errorf(
			"streamed multipart body with io.Reader sources cannot be retried (the reader is exhausted after the first attempt); use WithFileFromPath for retryable uploads or set MaxRetries to 0"),
			req.URL(), req.Method(), 0)
	}

	// Fast path: no retries configured (most common case)
	// Skip deep copy since request is only executed once — original req
	// is returned to pool by caller's defer putRequest regardless.
	if maxRetries == 0 {
		// Attach a per-request proxy recorder so the transport's Proxy
		// callback can report which proxy it selected. Only when a proxy is
		// actually configured — keeps the direct-connection path allocation-free.
		// Per-request proxy rotation: even without retries, reserve a unique
		// proxy index and close idle connections so the transport calls Proxy()
		// instead of reusing the previous request's tunnel (see attachProxyContext).
		reqCtx, proxyRec, seed := c.attachProxyContext(req.Context(), c.config.ProxyRotatePerRequest)
		if seed.ok {
			reqCtx = connection.WithProxyAttempt(reqCtx, seed.baseIdx)
		}
		if proxyRec != nil {
			req.SetContext(reqCtx)
		}
		resp, err := c.executeRequest(req, true)
		if err != nil {
			return nil, attributeProxyURL(classifyError(err, req.URL(), req.Method(), 1), proxyRec)
		}
		if resp == nil {
			// Defensive: executeRequest must not return (nil, nil); the slow
			// path guards the same contract (see its fallback below), and
			// SetAttempts on a nil resp would panic here.
			return nil, attributeProxyURL(classifyError(errors.New("no response from transport"), req.URL(), req.Method(), 1), proxyRec)
		}
		resp.SetAttempts(1)
		resp.SetProxyURL(proxyRec.Last())
		return resp, nil
	}

	// Slow path: retry loop
	policy := types.RetryPolicy(c.retryEngine)
	if c.config.CustomRetryPolicy != nil {
		policy = c.config.CustomRetryPolicy
	}

	// Shared timeout context for all retry attempts: WithTimeout is a total
	// budget across retries, not per-attempt. Without this, each retry gets a
	// fresh full timeout, allowing WithTimeout(900s)+3 retries to take ~3600s
	// instead of 900s.
	retryCtx := req.Context()
	if retryCtx == nil {
		retryCtx = backgroundCtx
	}
	retryTimeout := effectiveRequestTimeout(c, req)
	var overallCancel context.CancelFunc
	retryCtx, overallCancel = wrapCtxIfFarther(retryCtx, retryTimeout)
	req.SetContext(retryCtx)
	// Ensure overallCancel is called on all non-success exit paths.
	// For streaming success, overallCancel is transferred to the response
	// and set to nil before this defer runs.
	if overallCancel != nil {
		defer func() {
			if overallCancel != nil {
				overallCancel()
			}
		}()
	}

	// Cache sanitized URL once — URL doesn't change across retry attempts
	sanitizedURL := validation.SanitizeURL(req.URL())
	reqMethod := req.Method()

	var lastErr error
	var lastResp *Response

	// Buffer io.Reader body for retry safety. io.Reader is consumed on
	// first use, so subsequent retry attempts would send an empty body.
	// Converting to []byte allows Build() to create a fresh reader per attempt.
	// SECURITY: Cap the pre-buffer (Config.MaxRetryBodySize, default 100MB)
	// to prevent OOM from large streams.
	if req.body != nil {
		if r, ok := req.body.(io.Reader); ok {
			// A typed-nil reader ((*bytes.Reader)(nil)) would panic in
			// io.ReadAll below; Build rejects it on the fast path — reject
			// here too so both paths fail as a request error (see isNilReader).
			if isNilReader(r) {
				return nil, classifyError(fmt.Errorf("request body is a nil io.Reader (%T)", req.body), req.URL(), req.Method(), 0)
			}
			// Fail fast on an already-cancelled context BEFORE buffering up to
			// 100MB: ctx cancellation does not interrupt reading a caller
			// supplied source (e.g. a file), and the request can only fail
			// with the same error class after the read.
			// retryCtx is always non-nil here (nil fell back to backgroundCtx
			// above), so no nil guard precedes the check.
			if err := retryCtx.Err(); err != nil {
				if overallCancel != nil {
					overallCancel()
				}
				return nil, classifyError(err, req.URL(), req.Method(), 0)
			}

			retryCap := c.config.MaxRetryBodySize
			retryCapName := "Retry.MaxRetryBodySize"
			if retryCap <= 0 {
				retryCap = defaultRetryBodySize
			}
			// Respect the request-body cap too: a stream exceeding
			// MaxRequestBodySize is rejected at send time, so buffering it fully
			// for retry would spike memory for a request that is doomed anyway —
			// cap the pre-buffer at the smaller of the two limits and fail fast.
			if bodyCap := c.config.MaxRequestBodySize; bodyCap > 0 && bodyCap < retryCap {
				retryCap = bodyCap
				retryCapName = "Security.MaxRequestBodySize"
			}
			limited := io.LimitReader(r, retryCap+1)
			buf, readErr := io.ReadAll(limited)
			if readErr != nil {
				closeBodyReader(r) // aborting: the caller's reader is not reused
				if overallCancel != nil {
					overallCancel()
				}
				return nil, classifyError(fmt.Errorf("buffer request body failed: %w", readErr), req.URL(), req.Method(), 0)
			}
			if int64(len(buf)) > retryCap {
				closeBodyReader(r) // aborting (body too large to retry)
				if overallCancel != nil {
					overallCancel()
				}
				// A request-shape failure rejected before any dispatch — surfaced
				// through the unified validation error, not a transport class.
				return nil, NewValidationClientError(
					fmt.Sprintf("retry not supported for streaming bodies exceeding %d bytes (%s cap)", retryCap, retryCapName),
					nil, req.URL(), req.Method(),
				)
			}
			// The buffered copy replaces the caller's reader from here on —
			// close the original so it cannot leak (see closeBodyReader).
			closeBodyReader(r)
			req.body = buf
			req.bodyFromRawReader = true
		}
	}

	// Deterministic proxy rotation: when a proxy pool is configured with
	// status-based rotation (ExtraRetryableStatusCodes), reserve a unique base
	// proxy index per request via NextProxyIndex. Each retry attempt then uses
	// baseProxyIdx + attempt as the SelectIndex argument, guaranteeing:
	//   - Inter-request rotation: different requests get different base indices.
	//   - Intra-request rotation: retry N lands on a different proxy than N-1.
	//   - Redirect-safe: all Proxy calls within one attempt share the same index,
	//     so redirect-following cannot desynchronize the rotation.
	// Attach the proxy recorder before the loop so every attempt (and each
	// redirect hop within an attempt) records its selected proxy; Last()
	// after the final attempt yields the proxy that produced the response.
	// As in the fast path, only when a proxy is actually configured — the
	// recorder injection and the index reservation share attachProxyContext.
	// Rotation requires an actual proxy pool: with a custom transport
	// (connectionPool == nil) the flag must zero out, or every retry would
	// attach a WithProxyAttempt value no consumer reads while debug logs
	// printed phantom proxy indexes.
	retryBaseCtx, proxyRec, seed := c.attachProxyContext(
		req.Context(),
		len(c.config.ExtraRetryableStatusCodes) > 0 || c.config.ProxyRotatePerRequest,
	)
	baseProxyIdx := seed.baseIdx
	useProxyRotation := seed.ok // false if pool wasn't actually created

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if useProxyRotation {
			req.SetContext(connection.WithProxyAttempt(retryBaseCtx, baseProxyIdx+attempt))
		} else {
			req.SetContext(retryBaseCtx)
		}

		resp, err := c.executeRequest(req, false)

		// Computed once and reused by the debug log and the retry decision
		// below: RetryPolicy implementations are caller-supplied and may carry
		// side effects (counters, circuit breakers), so HTTPC_DEBUG must not
		// cause a second ShouldRetry call per attempt.
		respShouldRetry := false
		if resp != nil {
			respShouldRetry = policy.ShouldRetry(resp, nil, attempt)
		}

		if httpcDebug() && err == nil && resp != nil {
			fmt.Fprintf(os.Stderr, "[httpc] attempt=%d status=%d shouldRetry=%v attemptLtMax=%v proxyIdx=%d\n",
				attempt, resp.StatusCode(), respShouldRetry, attempt < maxRetries,
				func() int {
					if useProxyRotation {
						return baseProxyIdx + attempt
					}
					return -1
				}())
		}

		if err != nil {
			clientErr := classifyErrorWithSanitizedURL(err, sanitizedURL, reqMethod, attempt+1)

			if httpcDebug() {
				// SECURITY (SEC-001 M-1): print the sanitized classification,
				// not the raw error — net/http *url.Error embeds the full
				// request URL (query string included) in its message.
				// Reuses the classification above: the debug print previously
				// ran a second identical classifyErrorWithSanitizedURL call.
				fmt.Fprintf(os.Stderr, "[httpc] attempt=%d ERROR: %s (retryable=%v)\n",
					attempt, clientErr.Error(), clientErr.IsRetryable())
			}

			// Attribute the selected proxy before storing to lastErr: the
			// retry-budget/policy-veto returns below and the retry-exhausted
			// fallback at loop exit all surface this object (classifyError's
			// already-classified copy branch preserves the field), so a single
			// assignment covers every error return of the loop.
			clientErr.ProxyURL = proxyRec.Last()
			lastErr = clientErr

			// When proxy rotation is active, proxy connection failures are
			// always retryable regardless of the normal retryability
			// classification — the next attempt uses SelectIndex to pick a
			// different proxy. This handles permanently broken proxies (invalid
			// port, unreachable host) without manual pre-filtering.
			proxyConnFailed := useProxyRotation && attempt < maxRetries &&
				errors.Is(err, connection.ErrProxyConnectionFailed)

			// Budget exhausted: the terminal error carries ErrorTypeRetryExhausted
			// (the primary detection surface) and wraps the LAST attempt's
			// classified error as Cause, so errors.Is/As still reach the
			// specific failure mode (Timeout, Network, …).
			if attempt >= maxRetries {
				releaseLastResp(&lastResp)
				clientErr.Attempts = attempt + 1
				return nil, newRetryExhaustedError(clientErr, attempt+1)
			}

			// The retry policy decides. A custom RetryPolicy overrides the
			// built-in classification (Config docs: "If set, it overrides the
			// built-in retry logic") — previously the built-in IsRetryable()
			// veto ran first, so a custom policy was never even consulted for
			// an error the classifier had marked non-retryable. For the
			// built-in engine policy this is behavior-preserving:
			// retryEngine.ShouldRetry(nil, err, ·) delegates to
			// classifyError(err).IsRetryable() — the same verdict the loop
			// already computed into clientErr — so consult clientErr directly
			// instead of re-classifying the raw error a second time.
			shouldRetry := proxyConnFailed
			if !shouldRetry {
				if policy == types.RetryPolicy(c.retryEngine) {
					shouldRetry = clientErr.IsRetryable()
				} else {
					shouldRetry = policy.ShouldRetry(nil, err, attempt)
				}
			}
			if !shouldRetry {
				releaseLastResp(&lastResp)
				clientErr.Attempts = attempt + 1
				return nil, clientErr
			}

			// Calculate delay and sleep
			delay := policy.GetDelay(attempt)

			// Close idle connections to force Proxy() re-evaluation on retry
			// (see comment in the response-path retry block below).
			if useProxyRotation && c.connectionPool != nil {
				c.connectionPool.CloseIdleConnections()
			}

			if sleepErr := c.sleepWithContext(req.Context(), delay); sleepErr != nil {
				releaseLastResp(&lastResp)
				return nil, attributeProxyURL(classifyErrorWithSanitizedURL(sleepErr, sanitizedURL, reqMethod, attempt+1), proxyRec)
			}
			continue
		}

		if resp != nil {
			// Release previous intermediate response to prevent pool leak.
			// Defensive: per-attempt flow (return on success, release-and-nil
			// in the retry branch) leaves lastResp nil here in practice —
			// kept as a guard, not a live path.
			if lastResp != nil && lastResp != resp {
				ReleaseResponse(lastResp)
			}
			lastResp = resp

			// Check if response status is retryable, reusing the decision
			// computed above the debug block (single policy call per attempt).
			if respShouldRetry && attempt < maxRetries {
				// Compute the delay while resp is still valid — policies
				// implementing responseDelayPolicy (e.g. the built-in engine
				// policy's Retry-After support) may read headers from it.
				var delay time.Duration
				if dp, ok := policy.(responseDelayPolicy); ok {
					delay = dp.GetDelayWithResponse(attempt, resp)
				} else {
					delay = policy.GetDelay(attempt)
				}

				if httpcDebug() {
					fmt.Fprintf(os.Stderr, "[httpc] attempt=%d retrying after %v delay\n", attempt, delay)
				}

				// Release this discarded response now rather than carrying it as
				// lastResp across the backoff sleep and the next attempt. For a
				// streaming response the body reader pins a connection until
				// ReleaseResponse closes it, so releasing before the sleep frees
				// that slot for the full delay instead of holding it idle.
				ReleaseResponse(resp)
				lastResp = nil

				// Close idle connections so the next attempt's transport
				// MUST call Proxy() again to select a (different) proxy.
				// Without this, HTTP/2 connection reuse through a CONNECT
				// tunnel silently reuses the failed attempt's tunnel,
				// bypassing Proxy() and defeating proxy rotation.
				if useProxyRotation && c.connectionPool != nil {
					c.connectionPool.CloseIdleConnections()
				}

				if sleepErr := c.sleepWithContext(req.Context(), delay); sleepErr != nil {
					return nil, attributeProxyURL(classifyErrorWithSanitizedURL(sleepErr, sanitizedURL, reqMethod, attempt+1), proxyRec)
				}
				continue
			}

			// Success - set attempt count and return
			resp.SetAttempts(attempt + 1)
			resp.SetProxyURL(proxyRec.Last())
			// Streaming responses need the cancel to stay alive until
			// ReleaseResponse; currently defensive (the retry deadline makes
			// the per-attempt streamCancel unreachable), but chaining is cheap.
			transferCancelOwnership(resp, &overallCancel)
			return resp, nil
		}
	}

	// Defensive fallback: loop exited without early return.
	// This can only happen if executeRequest returns (nil, nil), which should
	// never occur with the current implementation. Included for robustness.
	if lastResp != nil {
		lastResp.SetAttempts(maxRetries + 1)
		lastResp.SetProxyURL(proxyRec.Last())
		// Same cancel ownership transfer as the success path above.
		transferCancelOwnership(lastResp, &overallCancel)
		return lastResp, nil
	}

	if lastErr != nil {
		if clientErr, ok := lastErr.(*ClientError); ok {
			clientErr.Attempts = maxRetries + 1
			// Same wrapper shape as the budget-exhausted branch above; this
			// path is unreachable with the current loop (every iteration
			// returns) and exists only for robustness.
			return nil, newRetryExhaustedError(clientErr, maxRetries+1)
		}
		return nil, fmt.Errorf("request failed after %d attempts: %w", maxRetries+1, lastErr)
	}

	return nil, fmt.Errorf("request failed after %d attempts", maxRetries+1)
}

// releaseLastResp releases the intermediate response object back to the pool.
// Takes a pointer to the caller's lastResp so it can nil the reference after release,
// preventing double-release in deferred cleanup paths.
func releaseLastResp(lastResp **Response) {
	if *lastResp != nil {
		ReleaseResponse(*lastResp)
		*lastResp = nil
	}
}
