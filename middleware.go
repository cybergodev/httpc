package httpc

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/cybergodev/httpc/internal/validation"
)

// sanitizedURLer is an unexported interface for per-request sanitized URL caching.
// engine.Request implements this to deduplicate SanitizeURL across middleware.
type sanitizedURLer interface {
	SanitizedURL() string
	SetSanitizedURL(string)
}

// getOrComputeSanitizedURL returns a cached sanitized URL if available,
// otherwise computes and caches it on the request for subsequent middleware.
func getOrComputeSanitizedURL(req RequestMutator) string {
	if r, ok := req.(sanitizedURLer); ok {
		if u := r.SanitizedURL(); u != "" {
			return u
		}
		u := validation.SanitizeURL(req.URL())
		r.SetSanitizedURL(u)
		return u
	}
	return validation.SanitizeURL(req.URL())
}

// AuditEvent represents a security audit event for one completed request/response cycle,
// delivered via AuditConfig.OnAudit.
// The captured request/response details support compliance logging.
type AuditEvent struct {
	// Timestamp is when the request started; add Duration for the end time.
	Timestamp time.Time `json:"timestamp"`
	// Method is the HTTP method of the request.
	Method string `json:"method"`
	// URL is the request URL, sanitized (credentials removed).
	URL string `json:"url"`
	// StatusCode is the final HTTP status code (0 when the request errored).
	StatusCode int `json:"statusCode"`
	// Duration covers all attempts, including retry delays;
	// serialized as durationMs by MarshalJSON.
	Duration time.Duration `json:"-"`
	// Attempts is the number of requests sent (1 when no retry occurred;
	// 0 when the request errored before a response arrived).
	Attempts int `json:"attempts"`
	// Error is the request error, if any.
	// When AuditConfig.SanitizeError is true (the default),
	// the stored error is sanitized before the event is delivered;
	// when false (an explicit opt-out), the raw text is carried verbatim;
	// it may embed the full request URL, credentials and sensitive query values included,
	// as net/http renders them. Either way, MarshalJSON serializes it as a string,
	// never as a structure. Sanitize-sensitive consumers must keep SanitizeError true.
	Error error `json:"-"`
	// SourceIP is an application-supplied caller identifier, if known.
	SourceIP string `json:"sourceIP,omitempty"`
	// UserID is an application-supplied user identifier, if known.
	UserID string `json:"userID,omitempty"`
	// RedirectChain lists the URLs followed before the final response.
	RedirectChain []string `json:"redirectChain,omitempty"`
	// ReqHeaders contains the final request headers as actually sent
	// (read from the response, so engine-added defaults are included);
	// nil for early failures.
	ReqHeaders map[string][]string `json:"reqHeaders,omitempty"`
	// RespHeaders contains the final response headers;
	// nil when the request errored before a response arrived.
	RespHeaders map[string][]string `json:"respHeaders,omitempty"`
}

// MarshalJSON implements custom JSON marshaling for AuditEvent:
// the error field serializes as its message string (never as a structure),
// so a wrapped error graph cannot leak raw URLs into compliance JSON.
// The error return cannot occur in practice (fixed field set).
func (e AuditEvent) MarshalJSON() ([]byte, error) {
	type Alias AuditEvent
	// The json:"-" tag on Error keeps the error VALUE out of every marshal path:
	// a structurally serialized error graph (engine.ClientError wraps *url.Error;
	// both have exported fields) would embed the raw request URL in compliance JSON.
	// The string form is emitted through ErrorStr's json:"error" tag instead.
	aux := &struct {
		Alias
		DurationMs int64  `json:"durationMs"`
		ErrorStr   string `json:"error,omitempty"`
	}{
		Alias:      (Alias)(e),
		DurationMs: e.Duration.Milliseconds(),
	}
	if e.Error != nil {
		aux.ErrorStr = e.Error.Error()
	}
	return json.Marshal(aux)
}

// AuditConfig configures the audit middleware.
// Use DefaultAuditConfig() as the starting point.
type AuditConfig struct {
	// OnAudit receives an AuditEvent for each completed request/response cycle.
	// If nil, the middleware is a no-op.
	OnAudit func(event AuditEvent)

	// Format is reserved and has no effect: audit events are delivered via OnAudit,
	// and rendering is the callback's choice (json.Marshal an AuditEvent for JSON lines).
	// Deliberately not initialized by DefaultAuditConfig.
	Format string

	// IncludeHeaders includes request/response headers in the audit log
	IncludeHeaders bool

	// MaskHeaders is a list of header names to mask (e.g., "Authorization", "Cookie")
	MaskHeaders []string

	// SanitizeError removes sensitive information from error messages
	SanitizeError bool
}

// DefaultAuditConfig returns an AuditConfig with default settings.
//
//	IncludeHeaders: false
//	MaskHeaders:    sensitive header names (Authorization, Cookie, etc.)
//	SanitizeError:  true
//
// The mask covers the built-in credential names only. To also mask custom
// names (Security.SensitiveHeaders), append them to MaskHeaders after —
// this package-level constructor cannot see any client's configuration.
func DefaultAuditConfig() *AuditConfig {
	return &AuditConfig{
		IncludeHeaders: false,
		// Clone the shared default list:
		// handing out the package-level slice would let one caller mutate it in place,
		// changing every subsequently created default config.
		MaskHeaders:   slices.Clone(cachedSensitiveHeaderNames),
		SanitizeError: true,
	}
}

// LoggingConfig configures the logging middleware.
// Use DefaultLoggingConfig() as the starting point.
type LoggingConfig struct {
	// LogFunc receives formatted log messages (similar to log.Printf).
	// If nil, logging is disabled.
	LogFunc func(format string, args ...any)
}

// DefaultLoggingConfig returns a LoggingConfig with logging disabled.
// Set LogFunc to enable logging.
func DefaultLoggingConfig() *LoggingConfig {
	return &LoggingConfig{}
}

// MetricsConfig configures the metrics middleware.
// Use DefaultMetricsConfig() as the starting point.
type MetricsConfig struct {
	// OnMetrics is invoked with request metrics after each request completes.
	// If nil, metrics collection is disabled.
	OnMetrics func(method, url string, statusCode int, duration time.Duration, err error)
}

// DefaultMetricsConfig returns a MetricsConfig with metrics disabled.
// Set OnMetrics to enable metrics collection.
func DefaultMetricsConfig() *MetricsConfig {
	return &MetricsConfig{}
}

// RequestIDConfig configures the request ID middleware.
// Use DefaultRequestIDConfig() as the starting point.
type RequestIDConfig struct {
	// HeaderName is the HTTP header name for the request ID.
	// Default: "X-Request-ID".
	HeaderName string

	// Generator produces the request ID string.
	// If nil, a crypto/rand generator is used (16 bytes, hex-encoded).
	Generator func() string
}

// DefaultRequestIDConfig returns a RequestIDConfig with sensible defaults.
// HeaderName defaults to "X-Request-ID"; Generator defaults to crypto/rand.
func DefaultRequestIDConfig() *RequestIDConfig {
	return &RequestIDConfig{
		HeaderName: "X-Request-ID",
	}
}

// auditContextKey is the type for context keys used in audit middleware.
type auditContextKey string

const (
	// SourceIPKey is the context key for source IP address in audit events.
	SourceIPKey auditContextKey = "source_ip"
	// UserIDKey is the context key for user identifier in audit events.
	UserIDKey auditContextKey = "user_id"
)

// Chain combines multiple middlewares into a single middleware.
// Middlewares are executed in the order they are provided (first to last).
// The final handler is executed after all middlewares have processed the request.
//
// Nil entries are skipped:
// a nil MiddlewareFunc degrades to a no-op rather than failing the constructor,
// both when New builds the chain from Config.Middleware.Middlewares and for direct Chain users.
//
// Middlewares that wrap the returned ResponseMutator in their own type:
// embed or delegate to the underlying *engine.Response;
// Result.Meta.ProxyURL (proxy attribution) is recovered from a wrapper,
// but only when it forwards a ProxyURL() method, which embedding provides for free.
// A wrapper that hides the underlying response loses that attribution;
// every other metadata field flows through the ResponseMutator interface and survives wrappers.
func Chain(middlewares ...MiddlewareFunc) MiddlewareFunc {
	return func(final Handler) Handler {
		for _, mw := range slices.Backward(middlewares) {
			if mw == nil {
				continue
			}
			final = mw(final)
		}
		return final
	}
}

// LoggingMiddleware creates a logging middleware with the given configuration.
// A nil config selects DefaultLoggingConfig() (logging disabled).
// SECURITY: URLs are sanitized to remove credentials before logging.
func LoggingMiddleware(config *LoggingConfig) MiddlewareFunc {
	if config == nil {
		config = DefaultLoggingConfig()
	}
	log := config.LogFunc
	if log == nil {
		// Logging disabled (DefaultLoggingConfig's state): return the identity middleware,
		// exactly like AuditMiddleware does for a nil callback —
		// instead of installing a no-op logger,
		// still paying per-request URL sanitization (getOrComputeSanitizedURL),
		// and error redaction for output nobody consumes.
		// MetricsMiddleware guards the same way inside its per-request body.
		return func(next Handler) Handler { return next }
	}
	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			start := time.Now()
			resp, err := next(ctx, req)
			duration := time.Since(start)

			status := 0
			if resp != nil {
				status = resp.StatusCode()
			}

			sanitizedURL := getOrComputeSanitizedURL(req)

			if err != nil {
				// Sanitize like MetricsMiddleware does:
				// non-ClientError types (e.g. *url.Error) embed the raw URL — credentials included.
				sanitizedErr := sanitizeCallbackError(err, req.URL(), sanitizedURL)
				log("%s %s -> error: %v (%v)", req.Method(), sanitizedURL, sanitizedErr, duration)
			} else {
				log("%s %s -> %d (%v)", req.Method(), sanitizedURL, status, duration)
			}

			return resp, err
		}
	}
}

// panicToError converts a recovered panic value into a descriptive error with stack trace.
// It is shared by the default recover safety net (clientImpl.Request / downloadFile),
// and by RecoveryMiddleware, so the public API never propagates a panic to the caller.
//
// The recovered value is inspected only to format the message; it is never re-panicked.
// Fatal runtime conditions (concurrent map access, stack overflow) bypass recover entirely.
func panicToError(r any) error {
	stack := debug.Stack()
	if e, ok := r.(error); ok {
		return fmt.Errorf("panic recovered: %w\n%s", e, stack)
	}
	return fmt.Errorf("panic recovered: %v\n%s", r, stack)
}

// RecoveryMiddleware creates a middleware that recovers from panics in the request handler.
// If a panic occurs, it is converted to an error and returned.
func RecoveryMiddleware() MiddlewareFunc {
	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (resp ResponseMutator, err error) {
			defer func() {
				if r := recover(); r != nil {
					err = panicToError(r)
				}
			}()
			return next(ctx, req)
		}
	}
}

// RequestIDMiddleware creates a middleware that adds a unique request ID to each request,
// configured via RequestIDConfig. A nil config selects DefaultRequestIDConfig()
// ("X-Request-ID" header, crypto/rand generator).
//
// SECURITY: when Generator is nil, the default uses crypto/rand;
// the unpredictable IDs it produces prevent request ID guessing attacks.
func RequestIDMiddleware(config *RequestIDConfig) MiddlewareFunc {
	if config == nil {
		config = DefaultRequestIDConfig()
	}
	headerName := config.HeaderName
	if headerName == "" {
		headerName = "X-Request-ID"
	}
	// Validate the name at creation, matching HeaderMiddleware:
	// engine Request.SetHeader performs no validation (middleware is trusted),
	// so a malformed name from a config file would otherwise ride every request
	// whenever Security.ValidateHeaders is off. Empty value passes: only the key is checked.
	if err := validation.ValidateHeaderKeyValue(headerName, ""); err != nil {
		return func(next Handler) Handler {
			return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				// Same ErrInvalidHeader sentinel as the option path; the
				// rendered text keeps the "invalid request ID header name"
				// phrase (tests match it via strings.Contains).
				return nil, fmt.Errorf("%w: invalid request ID header name: %w", ErrInvalidHeader, err)
			}
		}
	}
	generator := config.Generator
	if generator == nil {
		generator = func() string {
			// SECURITY: Use cryptographically secure random for unpredictable request IDs
			var b [16]byte
			// crypto/rand.Read never fails on any supported Go platform:
			// Linux getrandom, Windows ProcessPrng, macOS getentropy, etc.
			_, _ = cryptorand.Read(b[:])
			return hex.EncodeToString(b[:])
		}
	}

	// Header keys are stored canonicalized (engine Request.SetHeader);
	// the canonical form of the configured name is fixed at construction,
	// so the per-request handler reads it without recomputing.
	canonicalName := http.CanonicalHeaderKey(headerName)

	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			// A caller-supplied header in any casing, e.g. "x-request-id",
			// is stored under the same canonical key and is still respected.
			if _, exists := req.Headers()[canonicalName]; !exists {
				req.SetHeader(headerName, generator())
			}

			return next(ctx, req)
		}
	}
}

// TimeoutMiddlewareConfig configures the timeout middleware.
// The name distinguishes it from the client-level TimeoutConfig in types.go.
// Use DefaultTimeoutMiddlewareConfig() as the starting point.
type TimeoutMiddlewareConfig struct {
	// Duration is the maximum time allowed for the request.
	// Zero or negative disables the timeout (the request passes through unchanged).
	// Default: 0 (disabled).
	Duration time.Duration
}

// DefaultTimeoutMiddlewareConfig returns a TimeoutMiddlewareConfig with the timeout disabled.
// Set Duration to a positive value to enable it.
func DefaultTimeoutMiddlewareConfig() *TimeoutMiddlewareConfig {
	return &TimeoutMiddlewareConfig{}
}

// TimeoutMiddleware creates a middleware that enforces a maximum duration for requests,
// configured via TimeoutMiddlewareConfig.
// A nil config selects DefaultTimeoutMiddlewareConfig()
// (timeout disabled — the middleware is a pass-through).
// If the request exceeds the timeout, its context is canceled and an error is returned.
// This timeout applies at the middleware level, before the client's built-in timeout.
//
// Streaming/Download caveat:
// the middleware's derived context is canceled as soon as the handler returns (defer cancel());
// for Download, that lands after the response headers arrive but before the body is consumed.
// It therefore rejects WithStreamBody requests (Download included) up front,
// returning an error instead of a misleading mid-body "context canceled" failure;
// use WithTimeout instead; its deadline lives on the engine's context and survives the body read.
func TimeoutMiddleware(config *TimeoutMiddlewareConfig) MiddlewareFunc {
	if config == nil {
		config = DefaultTimeoutMiddlewareConfig()
	}
	timeout := config.Duration
	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			if timeout <= 0 {
				return next(ctx, req)
			}

			// Streaming responses outlive this middleware's handler call:
			// defer cancel() fires as soon as headers arrive,
			// aborting the body stream mid-read.
			// StreamBody is a per-request property the factory cannot see,
			// so the rejection runs here, on every WithStreamBody/Download request,
			// instead of a misleading mid-body "context canceled" failure.
			if req.StreamBody() {
				return nil, fmt.Errorf("TimeoutMiddleware is incompatible with streaming responses (WithStreamBody/Download): its context is canceled before the body stream is consumed; use WithTimeout instead")
			}

			// Derive from the request's own context,
			// which may carry a user-supplied deadline or cancellation,
			// rather than the middleware chain's ctx,
			// so a pre-cancelled WithContext is not silently overwritten.
			baseCtx := req.Context()
			if baseCtx == nil {
				baseCtx = ctx
			}
			// The engine tolerates a nil ctx, but context.WithTimeout(nil, ...) panics —
			// fall back to Background so the deadline still applies.
			if baseCtx == nil {
				baseCtx = context.Background()
			}

			timeoutCtx, cancel := context.WithTimeout(baseCtx, timeout)
			defer cancel()

			// Propagate the middleware context deadline to the engine,
			// via the request's context field.
			// The finalHandler in clientImpl reads req.Context(),
			// rather than the middleware chain's ctx parameter,
			// so the deadline must be set on the RequestMutator itself.
			req.SetContext(timeoutCtx)

			return next(timeoutCtx, req)
		}
	}
}

// HeaderConfig configures the header middleware.
// Use DefaultHeaderConfig() as the starting point.
type HeaderConfig struct {
	// Headers contains static headers added to every request.
	// Existing headers with the same keys are overwritten.
	// Validated for security (CRLF injection prevention) at middleware creation time.
	// Default: empty (no headers added; the middleware is a pass-through).
	Headers map[string]string
}

// DefaultHeaderConfig returns a HeaderConfig with no headers.
func DefaultHeaderConfig() *HeaderConfig {
	return &HeaderConfig{}
}

// HeaderMiddleware creates a middleware that adds static headers to every request,
// configured via HeaderConfig. A nil config selects DefaultHeaderConfig()
// (no headers; the middleware is a pass-through).
// Overwrite and validation semantics are documented on HeaderConfig.Headers.
func HeaderMiddleware(config *HeaderConfig) MiddlewareFunc {
	if config == nil {
		config = DefaultHeaderConfig()
	}
	headers := config.Headers

	// Defensive copy to prevent concurrent mutation by caller
	copied := make(map[string]string, len(headers))
	maps.Copy(copied, headers)

	// Sort the keys once at construction: the config map is immutable from
	// this point on (copied is never mutated), so the validation pass and
	// the apply loop share the same ordered slice without re-sorting.
	orderedKeys := sortedKeys(copied)

	// Pre-validate all headers at middleware creation time, in sorted key order,
	// so the reported offending key is deterministic (see WithHeaderMap).
	for _, key := range orderedKeys {
		if err := validation.ValidateHeaderKeyValue(key, copied[key]); err != nil {
			// Return a middleware that always returns the validation error.
			// The ErrInvalidHeader sentinel matches the option path
			// (WithHeader/WithHeaderMap); the rendered text is unchanged.
			return func(next Handler) Handler {
				return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
					return nil, fmt.Errorf("%w %s: %w", ErrInvalidHeader, key, err)
				}
			}
		}
	}

	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			// Sorted order keeps the apply loop deterministic:
			// when the config map holds one header under multiple casings,
			// the later key in sort order wins, instead of Go's random map iteration order.
			for _, key := range orderedKeys {
				req.SetHeader(key, copied[key])
			}

			return next(ctx, req)
		}
	}
}

// MetricsMiddleware creates a metrics middleware with the given configuration.
// A nil config selects DefaultMetricsConfig() (metrics disabled).
func MetricsMiddleware(config *MetricsConfig) MiddlewareFunc {
	if config == nil {
		config = DefaultMetricsConfig()
	}
	onMetrics := config.OnMetrics
	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			start := time.Now()
			resp, err := next(ctx, req)
			duration := time.Since(start)

			if onMetrics != nil {
				statusCode := 0
				if resp != nil {
					statusCode = resp.StatusCode()
				}
				sanitizedURL := getOrComputeSanitizedURL(req)
				sanitizedErr := sanitizeCallbackError(err, req.URL(), sanitizedURL)
				onMetrics(req.Method(), sanitizedURL, statusCode, duration, sanitizedErr)
			}

			return resp, err
		}
	}
}

// sanitizedCallbackError carries a redacted error message,
// preserving the original error for errors.Is/errors.As via Unwrap.
type sanitizedCallbackError struct {
	msg     string
	origErr error
}

// contextStringValue looks up a string context value on the middleware chain's ctx first,
// then on the request's own context (set via WithContext).
// See the AuditMiddleware call site for why both must be consulted.
func contextStringValue(ctx context.Context, req RequestMutator, key auditContextKey) (string, bool) {
	// The engine tolerates a nil chain ctx (callers may pass nil to Request),
	// but Context.Value on a nil interface panics — fall back to Background.
	if ctx == nil {
		ctx = context.Background()
	}
	if v, ok := ctx.Value(key).(string); ok {
		return v, true
	}
	if reqCtx := req.Context(); reqCtx != nil {
		if v, ok := reqCtx.Value(key).(string); ok {
			return v, true
		}
	}
	return "", false
}

// Error returns the sanitized message.
func (e *sanitizedCallbackError) Error() string { return e.msg }

// Unwrap returns the original error so errors.Is and errors.As keep working.
func (e *sanitizedCallbackError) Unwrap() error { return e.origErr }

// sanitizeCallbackError prevents credential leakage in callback errors.
// ClientError already sanitizes URLs; for other error types,
// the raw URL in the message is replaced with the sanitized form.
// The returned error still unwraps to the original, so errors.Is/As keep working.
func sanitizeCallbackError(err error, rawURL, sanitizedURL string) error {
	if err == nil || rawURL == "" || rawURL == sanitizedURL {
		return err
	}
	errStr := err.Error()
	if strings.Contains(errStr, rawURL) {
		return &sanitizedCallbackError{
			msg:     strings.ReplaceAll(errStr, rawURL, sanitizedURL),
			origErr: err,
		}
	}
	return err
}

// AuditMiddleware emits an AuditEvent for each completed request/response cycle,
// delivered via config.OnAudit; if the callback or the whole config is nil,
// the middleware is a no-op. A nil config selects DefaultAuditConfig().
//
// Intended for compliance logging.
// SourceIP and UserID come from the context passed to Client.Request,
// looked up via SourceIPKey and UserIDKey;
// the request's own WithContext context is consulted as a fallback.
//
// Example:
//
//	cfg := httpc.DefaultAuditConfig()
//	cfg.OnAudit = func(event httpc.AuditEvent) {
//	    // JSON-lines sink: the callback owns the rendering;
//	    // AuditConfig.Format is reserved and has no effect.
//	    data, err := json.Marshal(event)
//	    if err == nil {
//	        log.Printf("[AUDIT] %s", data)
//	    }
//	}
//	cfg.IncludeHeaders = true
//	auditMiddleware := httpc.AuditMiddleware(cfg)
func AuditMiddleware(config *AuditConfig) MiddlewareFunc {
	if config == nil {
		config = DefaultAuditConfig()
	}
	cb := config.OnAudit
	if cb == nil {
		return func(next Handler) Handler { return next }
	}

	// Pre-compute mask set once at middleware creation time instead of per-request.
	precomputedMaskSet := buildMaskSet(config.MaskHeaders)

	// Snapshot the config flags alongside the callback and mask set:
	// the live *AuditConfig pointer must not be kept,
	// because a caller mutating these fields while requests are in flight would race with it.
	includeHeaders := config.IncludeHeaders
	sanitizeError := config.SanitizeError

	return func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			start := time.Now()
			resp, err := next(ctx, req)
			duration := time.Since(start)

			// rawURL feeds error sanitization below:
			// an error message that embeds the RAW URL must be redacted with the same SanitizeURL pass;
			// sanitizedURL is the redacted form reported on the event.
			rawURL := req.URL()
			sanitizedURL := getOrComputeSanitizedURL(req)

			// Build audit event with sanitized URL
			event := AuditEvent{
				Timestamp: start,
				Method:    req.Method(),
				URL:       sanitizedURL,
				Duration:  duration,
				Error:     err,
			}

			// Extract context values.
			// Audit values may arrive on either context:
			// the one passed to Client.Request (the middleware chain's ctx),
			// or the request's own context set via WithContext — the engine reads the latter.
			// Without this fallback,
			// audit events would silently drop values supplied through WithContext.
			// When both contexts carry a value, the chain context wins.
			if sourceIP, ok := contextStringValue(ctx, req, SourceIPKey); ok {
				event.SourceIP = sourceIP
			}
			if userID, ok := contextStringValue(ctx, req, UserIDKey); ok {
				event.UserID = userID
			}

			// Extract response data if available
			if resp != nil {
				event.StatusCode = resp.StatusCode()
				event.Attempts = resp.Attempts()
				event.RedirectChain = sanitizeRedirectChain(resp.RedirectChain())
			}

			// Include headers if configured.
			// ReqHeaders comes from the response, not req: on the installed-
			// middleware path the terminal handler's Apply transfers (and nils)
			// the request's pooled header map into the engine request, so
			// req.Headers() is empty here; the response carries the headers
			// actually sent, including engine-added defaults such as User-Agent.
			if includeHeaders && resp != nil {
				event.ReqHeaders = maskHTTPHeaders(resp.RequestHeaders(), precomputedMaskSet)
				event.RespHeaders = maskHTTPHeaders(resp.Headers(), precomputedMaskSet)
			}

			// Sanitize error if configured:
			// sanitizeCallbackError redacts the embedded raw URL (if any),
			// while keeping the error identity via Unwrap,
			// so compliance logs still classify failures (errors.Is/As) —
			// the same rule LoggingMiddleware and MetricsMiddleware apply.
			if sanitizeError && event.Error != nil {
				event.Error = sanitizeCallbackError(event.Error, rawURL, sanitizedURL)
			}

			cb(event)

			return resp, err
		}
	}
}

// sanitizeRedirectChain maps validation.SanitizeURL over a redirect chain,
// before it enters an AuditEvent.
// The chain is captured as raw URL.String() values — query strings included —
// and OAuth/OIDC flows routinely carry code=/token=/session_id= in redirect URLs;
// those names are on the library's own sensitive-query list,
// so an unsanitized chain would record secrets in a compliance log,
// even though every other field of the same event is redacted.
// The engine's circular-redirect error already applies the same sanitization to its message;
// this keeps the audit trail consistent with it.
// Returns nil unchanged (an empty chain must not become an empty, non-nil slice in the event).
func sanitizeRedirectChain(chain []string) []string {
	if len(chain) == 0 {
		return nil
	}
	out := make([]string, len(chain))
	for i, u := range chain {
		out[i] = validation.SanitizeURL(u)
	}
	return out
}

// buildMaskSet creates a set of canonical header names for masking.
func buildMaskSet(maskList []string) map[string]bool {
	maskSet := make(map[string]bool, len(maskList))
	for _, h := range maskList {
		maskSet[http.CanonicalHeaderKey(h)] = true
	}
	return maskSet
}

// maskHTTPHeaders masks sensitive values in an http.Header.
// Accepts a pre-computed mask set for zero per-request overhead.
func maskHTTPHeaders(headers http.Header, maskSet map[string]bool) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	result := make(map[string][]string, len(headers))
	for k, vv := range headers {
		if maskSet[http.CanonicalHeaderKey(k)] {
			result[k] = []string{"[REDACTED]"}
		} else {
			// Copy the slice: the source headers may belong to a pooled response,
			// which gets reset and reused once the audit event's synchronous callback returns.
			result[k] = append([]string(nil), vv...)
		}
	}
	return result
}
