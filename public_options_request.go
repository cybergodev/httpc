package httpc

import (
	"context"
	"fmt"
	"time"

	"github.com/cybergodev/httpc/internal/types"
)

// WithProxy sets a proxy for a package-level request. It is a routing option:
// the package-level functions (Get, Post, Request, Download, ...) extract it,
// routing the call through a dedicated proxy client,
// and leaving the shared default client (and any other in-flight requests) untouched.
//
// On an explicit client instance it returns an error — use Config.Connection.ProxyURL there instead.
//
// The proxy URL accepts http, https, socks5, and socks5h schemes,
// the same set ValidateProxyURL accepts for Config.Connection.ProxyURL.
// This option takes precedence over the default client's own proxy configuration.
//
//	// Route this one request through a proxy, leaving the default client as-is
//	result, err := httpc.Get("https://example.com",
//	    httpc.WithProxy("http://127.0.0.1:7890"),
//	)
//
// SECURITY: like Connection.ProxyURL, the proxy URL may carry credentials (user:pass@host).
// httpc never logs them, but do not embed secrets in source.
func WithProxy(proxyURL string) RequestOption {
	return &proxyOption{url: proxyURL}
}

// WithTLSFingerprint sets a browser TLS fingerprint preset for a package-level request.
// It is a routing option (see WithProxy): the package-level functions (Get, Post, Request,
// Download, ...) extract it and route the call through a dedicated fingerprinted client,
// leaving the shared default client untouched.
//
// On an explicit client instance it returns an error — use Config.Security.TLSFingerprint there instead.
//
// The value must be a known preset (case-insensitive, whitespace-trimmed):
// "chrome", "firefox", and their OS/version aliases.
// See SecurityConfig.TLSFingerprint for the full list.
// An unknown preset fails the request with ErrInvalidSecurity, mirroring ValidateConfig.
//
//	// Impersonate Chrome on this one call, leaving the default client as-is
//	result, err := httpc.Get("https://example.com",
//	    httpc.WithTLSFingerprint("chrome-windows"),
//	)
func WithTLSFingerprint(preset string) RequestOption {
	return &fingerprintOption{preset: preset}
}

// WithSystemProxy routes a package-level request through automatic system proxy detection —
// on a dedicated client (a routing option — see WithProxy).
// On an explicit client instance it returns an error — use Config.Connection.EnableSystemProxy there instead.
//
// Detection reads environment variables (HTTP_PROXY/HTTPS_PROXY/NO_PROXY),
// plus platform settings (Windows registry, macOS system configuration).
// Requests to localhost/loopback and NO_PROXY-exempt hosts bypass the proxy,
// matching net/http behavior. When no system proxy is configured the request connects directly.
// Only a STATIC proxy is detected:
// PAC scripts (AutoConfigURL) and WPAD auto-detection are not evaluated —
// on a PAC-only network set the proxy explicitly via WithProxy or the environment variables.
//
// It composes with WithProxy and WithTLSFingerprint, but WithProxy takes precedence:
// a call carrying both WithProxy and WithSystemProxy routes through the explicit proxy,
// matching Config's priority (ProxyURL > EnableSystemProxy).
//
//	// Route this one call through the system-configured proxy, if any
//	result, err := httpc.Get("https://example.com",
//	    httpc.WithSystemProxy(),
//	)
func WithSystemProxy() RequestOption {
	return &systemProxyOption{}
}

// WithTimeout sets a per-request timeout that overrides the client's default timeout.
// Returns ErrInvalidTimeout if timeout is zero, negative, or exceeds 30 minutes.
// Zero is rejected because the engine reads it as "not set" —
// the request would silently fall back to the client's default timeout;
// use WithNoTimeout to disable the timeout for a request.
func WithTimeout(timeout time.Duration) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if timeout < 0 {
			return fmt.Errorf("%w: cannot be negative", ErrInvalidTimeout)
		}
		if timeout == 0 {
			return fmt.Errorf("%w: zero is not a valid timeout (it would silently fall back to the client default); use WithNoTimeout", ErrInvalidTimeout)
		}
		if timeout > maxTimeout {
			return fmt.Errorf("%w: exceeds %v", ErrInvalidTimeout, maxTimeout)
		}
		r.SetTimeout(timeout)
		return nil
	})
}

// WithContext sets the context for the request, enabling timeout and cancellation control.
// A context deadline NARROWS the client's default request timeout:
// the shorter of the two applies (a context deadline farther out leaves the client default in force,
// and a deadline-free context never lifts it —
// combine with WithNoTimeout for that). Use WithTimeout to override the budget explicitly.
// When the call also passes a ctx parameter (Request(ctx, url, opts...)),
// the context set by this option replaces it — options apply after the parameter,
// last write wins.
// Returns an error if ctx is nil.
func WithContext(ctx context.Context) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if ctx == nil {
			return fmt.Errorf("context cannot be nil")
		}
		r.SetContext(ctx)
		return nil
	})
}

// WithMaxRetries sets the maximum number of retry attempts for this request.
// A request with retries enabled buffers its io.Reader body once —
// (capped by Retry.MaxRetryBodySize, default 100MB) so retries can replay it.
// Returns ErrInvalidRetry if maxRetries is negative or exceeds 10.
//
// Zero-value semantics across the numeric options differ by design:
// 0 here DISABLES retries for the request (overriding the client default),
// WithMaxRedirects(0) disables redirect following for the request,
// and WithTimeout(0) is an error — check each option's doc before relying on 0.
//
// Note: retrying follows the client's idempotency policy —
// non-idempotent methods (POST, PATCH, custom) are not retried;
// the client must set Retry.RetryNonIdempotent,
// or this request must pass WithRetryNonIdempotent(true);
// without either of those, MaxRetries only bounds idempotent requests.
func WithMaxRetries(maxRetries int) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if maxRetries < 0 || maxRetries > maxRetryAttempts {
			return fmt.Errorf("%w: must be 0-%d, got %d", ErrInvalidRetry, maxRetryAttempts, maxRetries)
		}
		r.SetMaxRetries(maxRetries)
		return nil
	})
}

// WithRetryNonIdempotent overrides, for this single request,
// whether non-idempotent methods (POST, PATCH, custom methods) may be retried.
// It takes precedence over the client-level Retry.RetryNonIdempotent setting in both directions:
// WithRetryNonIdempotent(true) retries a POST on a client that otherwise forbids it,
// and WithRetryNonIdempotent(false) pins a single attempt on a client that allows it.
//
// SAFETY: enabling retries for a non-idempotent request is unsafe:
// a timeout or retryable 5xx may cause the body to be sent more than once.
// Only use it against endpoints that tolerate replay (or protect them with an idempotency key).
// See RetryConfig.RetryNonIdempotent for the default policy.
func WithRetryNonIdempotent(allow bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		// No-op on a RequestMutator that does not expose the override:
		// the per-request override is optional,
		// and only the engine request carries the field (see internal/types/interfaces.go).
		if s, ok := r.(types.RetryNonIdempotentSetter); ok {
			s.SetRetryNonIdempotent(&allow)
		}
		return nil
	})
}

// WithNoTimeout disables the client-level request timeout (Config.Timeouts.Request) for this single request,
// allowing it to run as long as the server takes.
// It does not affect dial/TLS/response-header timeouts, and two limits still apply:
// an explicit WithTimeout on the same request, and any deadline on the caller-provided context —
// via WithContext or the ctx parameter — are always honored.
//
// Use for long-running calls (large uploads/downloads,
// slow reports) on a client whose default timeout would otherwise cut them off.
func WithNoTimeout() RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		// No-op on a RequestMutator without the override (see WithRetryNonIdempotent).
		if s, ok := r.(types.NoTimeoutSetter); ok {
			s.SetNoTimeout(true)
		}
		return nil
	})
}

// WithFollowRedirects controls whether HTTP redirects are followed for this request.
// With follow=false the first redirect response is returned to the caller without an error;
// WithMaxRedirects(0) is the failing variant (see WithMaxRedirects).
func WithFollowRedirects(follow bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		r.SetFollowRedirects(&follow)
		return nil
	})
}

// WithAllowPrivateIPs overrides the client's SSRF policy for this request:
// allow=true permits localhost and private/reserved ranges (127.0.0.0/8,
// 10.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16, etc.),
// including redirects to them;
// allow=false enforces SSRF protection even when the client sets Security.AllowPrivateIPs=true.
//
// SECURITY: enable only for trusted, non-user-derived URLs;
// for whole-client internal access prefer Security.AllowPrivateIPs=true.
// Clients built with Security.DisablePerRequestSSRFOverride=true ignore this option in both directions.
//
//	result, err := httpc.Get("http://localhost:8080/health", httpc.WithAllowPrivateIPs(true))
func WithAllowPrivateIPs(allow bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		// No-op on a RequestMutator without the override (see WithRetryNonIdempotent).
		if s, ok := r.(types.PrivateIPSetter); ok {
			s.SetAllowPrivateIPs(&allow)
		}
		return nil
	})
}

// WithStreamBody enables streaming mode where the response body is not buffered into memory;
// the body is read directly via the engine Response's RawBodyReader.
//
// IMPORTANT: streaming is only effective through Download —
// and any other path that consumes the engine Response directly.
// When used with the standard request methods — Get, Post, Put, Patch, Delete, Head,
// Options, or Request — the request fails with ErrStreamBodyRequiresDownload:
// those methods buffer the body into a Result and cannot hand the stream to the caller,
// so an empty body would be returned silently. To stream a large body without buffering,
// use Download.
func WithStreamBody(stream bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		r.SetStreamBody(stream)
		return nil
	})
}

// WithMaxRedirects sets the maximum number of redirects to follow for this request.
// Returns ErrInvalidMaxRedirects if maxRedirects is negative or exceeds 50.
//
// A value of 0 disables redirect following for this request:
// the first redirect is not followed and the call fails with a "stopped after 0 redirects" error —
// the *Result is nil, and the redirect response itself is not handed back to the caller —
// (the same error shape as exceeding any other limit).
// For a variant that hands back the redirect response without an error, use WithFollowRedirects(false).
// This per-request zero differs from the config-level Security.MaxRedirects,
// where 0 means "not configured" and maps to the default limit of 10.
//
// Counting matches net/http: the limit includes the initial request,
// so WithMaxRedirects(n) follows at most n-1 redirects (the default 10 follows 9).
func WithMaxRedirects(maxRedirects int) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if maxRedirects < 0 {
			return fmt.Errorf("%w: cannot be negative, got %d", ErrInvalidMaxRedirects, maxRedirects)
		}
		if maxRedirects > maxRedirectLimit {
			return fmt.Errorf("%w: exceeds maximum %d", ErrInvalidMaxRedirects, maxRedirectLimit)
		}
		r.SetMaxRedirects(&maxRedirects)
		return nil
	})
}

// WithOnRequest registers a callback invoked before the request is sent.
// The callback receives the request mutator,
// allowing inspection or modification of the request before it's transmitted.
//
// Multiple callbacks can be chained - they are executed in the order added.
// If any callback returns an error, the request is aborted.
//
// Example:
//
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithOnRequest(func(req httpc.RequestMutator) error {
//	        log.Printf("Sending %s request to %s", req.Method(), req.URL())
//	        return nil
//	    }),
//	)
//
// Returns an error if callback is nil.
func WithOnRequest(callback func(req RequestMutator) error) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if callback == nil {
			return fmt.Errorf("onRequest callback cannot be nil")
		}

		// The engine request satisfies RequestCallbackSetter;
		// other RequestMutator implementations do not carry callbacks,
		// so the option is a no-op for them (see internal/types/interfaces.go).
		setter, ok := r.(types.RequestCallbackSetter)
		if !ok {
			return nil
		}

		existing := setter.OnRequestMutator()
		setter.SetOnRequestMutator(func(req RequestMutator) error {
			if existing != nil {
				if err := existing(req); err != nil {
					return err
				}
			}
			return callback(req)
		})
		return nil
	})
}

// WithOnResponse registers a callback invoked after the response is received.
// The callback receives the response mutator,
// allowing inspection or modification of the response before it's returned to the caller.
//
// Multiple callbacks can be chained - they are executed in the order added.
// If any callback returns an error, the request fails with that error.
//
// Example:
//
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithOnResponse(func(resp httpc.ResponseMutator) error {
//	        log.Printf("Received response: %d %s", resp.StatusCode(), resp.Status())
//	        return nil
//	    }),
//	)
//
// Returns an error if callback is nil.
func WithOnResponse(callback func(resp ResponseMutator) error) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if callback == nil {
			return fmt.Errorf("onResponse callback cannot be nil")
		}

		// See WithOnRequest: no-op for RequestMutator implementations without callbacks.
		setter, ok := r.(types.RequestCallbackSetter)
		if !ok {
			return nil
		}

		existing := setter.OnResponseMutator()
		setter.SetOnResponseMutator(func(resp ResponseMutator) error {
			if existing != nil {
				if err := existing(resp); err != nil {
					return err
				}
			}
			return callback(resp)
		})
		return nil
	})
}
