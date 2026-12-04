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
// When a proxy is configured (Connection.ProxyURL or a proxy pool), the
// ProxyURL field reports the proxy that was selected for the final attempt —
// same source as Result.Meta.ProxyURL on success, redacted (password masked),
// and populated even for proxy dial failures. Empty for direct connections
// and pre-dispatch errors (validation, callback failures).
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
	// ErrorTypeRetryExhausted indicates the retry budget was exhausted: the
	// terminal error carries this type and wraps the LAST attempt's
	// classified error (Timeout, Network, …) as its Cause — errors.Is/As
	// still reach it. Attempts is the total attempts made; IsRetryable()
	// is false.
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

	// ErrNilConfig is returned when a nil configuration is provided.
	// Always provide a valid Config or use DefaultConfig().
	ErrNilConfig = errors.New("config cannot be nil")

	// ErrInvalidHeader is returned when header validation fails.
	// Headers must not contain control characters or exceed size limits.
	ErrInvalidHeader = errors.New("invalid header")

	// ErrInvalidTimeout is returned when timeout is negative or exceeds limits.
	// Scope-dependent: at the CONFIG level (Timeouts.Request) 0 is valid and
	// means "no timeout", so the accepted range is [0, 30min]; the per-request
	// WithTimeout additionally rejects 0 ("zero is not a valid request timeout
	// — use WithNoTimeout"), making its accepted range (0, 30min].
	ErrInvalidTimeout = errors.New("invalid timeout")

	// ErrInvalidRetry is returned when retry configuration is invalid.
	// MaxRetries must be 0-10, BackoffFactor must be 1.0-10.0.
	ErrInvalidRetry = errors.New("invalid retry configuration")

	// ErrInvalidMaxRedirects is returned when a redirect limit is invalid —
	// the per-request limit (WithMaxRedirects) is negative or exceeds 50, or
	// the config-level Security.MaxRedirects is negative or exceeds 50.
	ErrInvalidMaxRedirects = errors.New("invalid max redirects")

	// ErrInvalidCredentials is returned when Basic or Bearer credentials fail
	// validation (empty, oversized, or containing invalid characters).
	ErrInvalidCredentials = errors.New("invalid credentials")

	// ErrInvalidConnection is returned when connection configuration is invalid.
	// MaxIdleConns and MaxConnsPerHost must be within allowed ranges.
	ErrInvalidConnection = errors.New("invalid connection configuration")

	// ErrInvalidSecurity is returned when security configuration is invalid.
	// MaxResponseBodySize and MaxDecompressedBodySize must be within allowed ranges.
	ErrInvalidSecurity = errors.New("invalid security configuration")

	// ErrInvalidMiddleware is returned when Defaults.UserAgent is invalid:
	// it must not exceed the length limit (512) and must not contain control
	// characters. The name is historical — despite "middleware", it never
	// fires for Config.Middleware misconfiguration; match on it only after
	// setting Config.Defaults.UserAgent.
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

	// ErrResponseBodyTooLarge is returned by Result.Unmarshal when the body
	// exceeds the fixed 50MB JSON limit — not governed by
	// Config.MaxResponseBodySize. Stream such bodies via Download or read
	// RawBody directly.
	ErrResponseBodyTooLarge = errors.New("response body too large")

	// ErrStreamBodyRequiresDownload is returned when WithStreamBody is used
	// with the standard request methods (Get, Post, ..., Request). Streaming
	// is only effective through Download, which consumes the raw body reader
	// directly; every other path buffers the body into a Result and closes
	// the stream, so the option is rejected instead of silently returning an
	// empty body. Use errors.Is(err, httpc.ErrStreamBodyRequiresDownload) to
	// detect this condition.
	ErrStreamBodyRequiresDownload = errors.New("WithStreamBody requires Download; standard request methods buffer the response body")

	// ErrDownloadInProgress is returned when a Download targeting the same
	// file path is already running in this process. Two concurrent downloads
	// to one destination would corrupt each other's writes (shared temp file
	// or concurrent append), so the second caller fails fast instead of
	// blocking; retry when the first download finishes. The lock is
	// in-process only — coordinating downloads across separate processes is
	// the caller's responsibility.
	ErrDownloadInProgress = errors.New("download already in progress for this file path")

	// ErrProxyConnectionFailed is returned when a configured proxy could not
	// be dialed. It is wrapped (alongside the underlying cause) in every
	// proxy dial failure so callers can detect the condition with
	// errors.Is(err, httpc.ErrProxyConnectionFailed) without matching the
	// specific transport error.
	ErrProxyConnectionFailed = connection.ErrProxyConnectionFailed
)
