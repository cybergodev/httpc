package httpc

import (
	"errors"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/engine"
)

// ClientError represents a classified HTTP client error with context.
// It provides detailed error information including error type, retryability,
// and request context.
//
// When a proxy is configured (Connection.ProxyURL or a proxy pool),
// the ProxyURL field reports the proxy selected for the final attempt,
// the same source as Result.Meta.ProxyURL on success, redacted (password masked),
// and populated even for proxy dial failures.
// It is empty for direct connections and pre-dispatch errors (validation, callback failures),
// and under Connection.EnableSystemProxy (dynamic detection is not recorded).
//
// Use errors.As to check for ClientError:
//
//	var clientErr *httpc.ClientError
//	if errors.As(err, &clientErr) {
//	    fmt.Println(clientErr.Code())
//	    fmt.Println(clientErr.IsRetryable())
//	}
type ClientError = engine.ClientError

// ErrorType represents the classification of an error.
type ErrorType = engine.ErrorType

// Error type constants for error classification.
const (
	// ErrorTypeUnknown indicates an unknown or unclassified error.
	ErrorTypeUnknown ErrorType = engine.ErrorTypeUnknown
	// ErrorTypeNetwork indicates a network-level error (connection refused, DNS failure, etc.).
	ErrorTypeNetwork ErrorType = engine.ErrorTypeNetwork
	// ErrorTypeTimeout indicates a timeout occurred during the request.
	ErrorTypeTimeout ErrorType = engine.ErrorTypeTimeout
	// ErrorTypeContextCanceled indicates the request context was canceled.
	ErrorTypeContextCanceled ErrorType = engine.ErrorTypeContextCanceled
	// ErrorTypeResponseRead indicates an error reading the response body.
	ErrorTypeResponseRead ErrorType = engine.ErrorTypeResponseRead
	// ErrorTypeTransport indicates an HTTP transport-level error.
	ErrorTypeTransport ErrorType = engine.ErrorTypeTransport
	// ErrorTypeRetryExhausted indicates the retry budget was exhausted.
	// The terminal error carries this type and wraps the LAST attempt's classified error,
	// e.g. Timeout or Network, as its Cause; errors.Is and errors.As still reach it.
	// Attempts is the total attempts made; IsRetryable() is false.
	ErrorTypeRetryExhausted ErrorType = engine.ErrorTypeRetryExhausted
	// ErrorTypeTLS indicates a TLS handshake or protocol error.
	ErrorTypeTLS ErrorType = engine.ErrorTypeTLS
	// ErrorTypeCertificate indicates a certificate validation error.
	ErrorTypeCertificate ErrorType = engine.ErrorTypeCertificate
	// ErrorTypeDNS indicates a DNS resolution error.
	ErrorTypeDNS ErrorType = engine.ErrorTypeDNS
	// ErrorTypeValidation indicates a request validation error.
	ErrorTypeValidation ErrorType = engine.ErrorTypeValidation
	// ErrorTypeHTTP indicates an HTTP-level error (4xx, 5xx responses).
	ErrorTypeHTTP ErrorType = engine.ErrorTypeHTTP
)

var (
	// ErrClientClosed is returned when attempting to use a closed client.
	// This occurs after calling Close() on a client instance.
	// Use errors.Is(err, httpc.ErrClientClosed) to detect this condition.
	ErrClientClosed = engine.ErrClientClosed

	// ErrNilConfig is returned by ValidateConfig(nil) and by Config.Validate on a nil receiver.
	// Always provide a valid Config, or use DefaultConfig().
	ErrNilConfig = errors.New("config cannot be nil")

	// ErrInvalidHeader is returned when header validation fails.
	// Headers must not contain control characters or exceed size limits.
	ErrInvalidHeader = errors.New("invalid header")

	// ErrInvalidTimeout is returned when timeout is negative or exceeds limits.
	// Scope-dependent: at the CONFIG level (Timeouts.Request), 0 is valid and means "no timeout",
	// so the accepted range is [0, 30min].
	// The per-request WithTimeout additionally rejects 0, making its accepted range (0, 30min].
	ErrInvalidTimeout = errors.New("invalid timeout")

	// ErrInvalidRetry is returned when retry configuration is invalid.
	// MaxRetries must be 0-10, BackoffFactor must be 1.0-10.0.
	ErrInvalidRetry = errors.New("invalid retry configuration")

	// ErrInvalidMaxRedirects is returned when a redirect limit is invalid:
	// the per-request limit (WithMaxRedirects) is negative or exceeds 50,
	// or the config-level Security.MaxRedirects is negative or exceeds 50.
	ErrInvalidMaxRedirects = errors.New("invalid max redirects")

	// ErrInvalidCredentials is returned when Basic or Bearer credentials fail validation;
	// credentials must not be empty, oversized, or contain invalid characters.
	ErrInvalidCredentials = errors.New("invalid credentials")

	// ErrInvalidConnection is returned when connection configuration is invalid.
	// MaxIdleConns and MaxConnsPerHost must be within allowed ranges.
	ErrInvalidConnection = errors.New("invalid connection configuration")

	// ErrInvalidSecurity is returned when security configuration is invalid.
	// MaxResponseBodySize and MaxDecompressedBodySize must be within allowed ranges.
	ErrInvalidSecurity = errors.New("invalid security configuration")

	// ErrInvalidMiddleware is returned when a middleware violates its contract —
	// e.g. a handler returns neither a response nor an error.
	// It no longer fires for Defaults.UserAgent (use ErrInvalidUserAgent);
	// code that previously matched it for UserAgent failures keeps working,
	// because the UserAgent error carries both sentinels (see sentinelPair).
	ErrInvalidMiddleware = errors.New("invalid middleware configuration")

	// ErrEmptyFilePath is returned when file path is empty.
	// Provide a valid file path for download operations.
	ErrEmptyFilePath = errors.New("file path cannot be empty")

	// ErrFileExists is returned when file already exists and Overwrite is false.
	// Set Overwrite=true or ResumeDownload=true in DownloadConfig.
	ErrFileExists = errors.New("file already exists")

	// ErrResponseBodyEmpty is returned when attempting to parse empty response body.
	// Check response.RawBody before calling Unmarshal() or other parsing methods.
	ErrResponseBodyEmpty = errors.New("response body is empty")

	// ErrResponseBodyTooLarge is returned by Result.Unmarshal for oversized bodies.
	// The 50MB JSON limit is fixed; Security.MaxResponseBodySize does not govern Unmarshal.
	// Stream such bodies via Download, or read RawBody directly.
	ErrResponseBodyTooLarge = errors.New("response body too large")

	// ErrStreamBodyRequiresDownload is returned when WithStreamBody is used on Get, Post,
	// Request, or any other standard request method.
	// Streaming is only effective through Download, which consumes the raw body reader directly;
	// every other path buffers the body into a Result and closes the stream;
	// the option is rejected instead of silently returning an empty body.
	// Use errors.Is(err, httpc.ErrStreamBodyRequiresDownload) to detect this condition.
	ErrStreamBodyRequiresDownload = errors.New("WithStreamBody requires Download; standard request methods buffer the response body")

	// ErrDownloadInProgress is returned when a Download targeting the same file path is already running.
	// Result.SaveToFile fails with this error as well when another download or save holds the lock.
	// Two concurrent downloads to one destination would corrupt each other's writes
	// through the shared temp file or concurrent appends;
	// the second caller fails fast instead of blocking; retry when the first download finishes.
	// The lock is in-process only;
	// coordinating downloads across separate processes is the caller's responsibility.
	ErrDownloadInProgress = errors.New("download already in progress for this file path")

	// ErrProxyConnectionFailed is returned when a configured proxy could not be dialed.
	// It is wrapped, alongside the underlying cause, into every proxy dial failure.
	// Callers can detect it with errors.Is(err, httpc.ErrProxyConnectionFailed),
	// without matching the specific transport error.
	ErrProxyConnectionFailed = connection.ErrProxyConnectionFailed

	// ErrInvalidUserAgent is returned when Defaults.UserAgent is invalid:
	// it must not exceed the length limit (512) and must not contain control characters.
	// The error it wraps also matches the legacy ErrInvalidMiddleware
	// (which formerly carried this check) for backward compatibility.
	ErrInvalidUserAgent = errors.New("invalid default user agent")

	// ErrInvalidMaxRoutedClients is returned when Config.MaxRoutedClients is negative.
	// The error it wraps also matches the legacy ErrInvalidConnection
	// (which formerly carried this check) for backward compatibility.
	ErrInvalidMaxRoutedClients = errors.New("invalid MaxRoutedClients")

	// ErrNilClient is returned when a nil client is passed where a live client
	// is required, e.g. SetDefaultClient(nil).
	ErrNilClient = errors.New("client cannot be nil")

	// ErrForeignClient is returned when a Client value was not created by this
	// package, e.g. SetDefaultClient with an external Client implementation.
	ErrForeignClient = errors.New("client was not created by this package")

	// ErrMiddlewareContract is returned when a middleware handler violates its
	// contract by returning neither a response nor an error.
	ErrMiddlewareContract = errors.New("middleware chain returned neither a response nor an error")

	// ErrInvalidCookie is returned when a cookie fails validation
	// (name/value syntax, or a nil cookie where one is required).
	ErrInvalidCookie = errors.New("invalid cookie")

	// ErrRoutingOptionScope is returned when a package-level routing option
	// (WithProxy, WithSystemProxy, WithTLSFingerprint) is applied to an
	// explicit client instance, where it has no per-request meaning.
	// Routing belongs in the Config; see each option's godoc.
	ErrRoutingOptionScope = errors.New("routing option applied to a client instance")

	// ErrNilBody is returned when a body option (WithBody, WithJSON, WithXML)
	// is given a nil body.
	ErrNilBody = errors.New("request body cannot be nil")

	// ErrInvalidBodyKind is returned when WithBody receives an explicit
	// BodyKind incompatible with the data type.
	ErrInvalidBodyKind = errors.New("invalid body kind")

	// ErrInvalidQuery is returned when a query option is invalid: an oversized
	// key or value, a key that fails validation, or a request type that does
	// not support query-parameter initialization.
	ErrInvalidQuery = errors.New("invalid query")

	// ErrNilAuthFunc is returned by WithAuthFunc(nil).
	ErrNilAuthFunc = errors.New("auth function cannot be nil")

	// ErrNilSessionManager is returned by SessionManager methods called on a
	// nil receiver.
	ErrNilSessionManager = errors.New("session manager is nil")

	// ErrNilDownloadConfig is returned when Download is called with a nil
	// DownloadConfig. Start from DefaultDownloadConfig() instead.
	ErrNilDownloadConfig = errors.New("download config cannot be nil")

	// ErrInvalidDigestChallenge is returned when a WWW-Authenticate value
	// carries no Digest challenge, or the challenge is missing mandatory
	// realm/nonce fields.
	ErrInvalidDigestChallenge = errors.New("invalid digest challenge")

	// ErrInvalidDigestInput is returned when BuildDigestAuthorization receives
	// an empty username or URI.
	ErrInvalidDigestInput = errors.New("invalid digest input")
)

// sentinelPair carries two sentinels through one %w verb so errors.Is matches
// either — used where a check moves to a new, correctly-named sentinel while
// existing callers still match the old one. Error() renders only the primary
// text: errors.Join would concatenate both and pollute the message.
type sentinelPair struct {
	primary error // the new, correctly-named sentinel
	legacy  error // the sentinel the check used to wrap, kept matching
}

func (p *sentinelPair) Error() string { return p.primary.Error() }

// Unwrap lets errors.Is walk both sentinels.
func (p *sentinelPair) Unwrap() []error { return []error{p.primary, p.legacy} }

// pairedSentinel wraps primary and legacy for %w use at check sites.
func pairedSentinel(primary, legacy error) *sentinelPair {
	return &sentinelPair{primary: primary, legacy: legacy}
}
