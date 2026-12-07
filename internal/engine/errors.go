package engine

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sort"
	"strconv"
	"syscall"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/validation"
)

// retryableStatusCodes is the single source of truth for HTTP status codes
// that warrant automatic retry. Used by both retry.go and errors.go.
// Read-only after initialization — must not be mutated (concurrent reads).
var retryableStatusCodes = map[int]bool{
	408: true, // Request Timeout
	429: true, // Too Many Requests
	500: true, // Internal Server Error
	502: true, // Bad Gateway
	503: true, // Service Unavailable
	504: true, // Gateway Timeout
}

// retryableStatusPrefixes are pre-built search strings for fallback status
// detection, derived from retryableStatusCodes so the two declarations cannot
// drift. Sorted for deterministic iteration. Avoids fmt.Sprintf allocation in
// the isRetryableHTTPStatus fallback path.
var retryableStatusPrefixes = func() []string {
	codes := make([]int, 0, len(retryableStatusCodes))
	for code := range retryableStatusCodes {
		codes = append(codes, code)
	}
	sort.Ints(codes)
	prefixes := make([]string, len(codes))
	for i, code := range codes {
		prefixes[i] = "HTTP " + strconv.Itoa(code)
	}
	return prefixes
}()

// ErrorType represents the classification of an HTTP client error.
type ErrorType int

const (
	// ErrorTypeUnknown indicates an unknown or unclassified error.
	ErrorTypeUnknown ErrorType = iota
	// ErrorTypeNetwork indicates a network-level error.
	ErrorTypeNetwork
	// ErrorTypeTimeout indicates a timeout occurred during the request.
	ErrorTypeTimeout
	// ErrorTypeContextCanceled indicates the request context was canceled.
	ErrorTypeContextCanceled
	// ErrorTypeResponseRead indicates an error reading the response body.
	ErrorTypeResponseRead
	// ErrorTypeTransport indicates an HTTP transport-level error.
	ErrorTypeTransport
	// ErrorTypeRetryExhausted indicates the retry budget was exhausted
	// without a successful attempt. The terminal error carries this Type
	// (Code "RETRY_EXHAUSTED") while Cause holds the LAST attempt's classified error
	// (Timeout, Network, …), still reachable via errors.Is/As/Unwrap;
	// Attempts is the total attempts made, and IsRetryable() is false (exhaustion is terminal).
	ErrorTypeRetryExhausted
	// ErrorTypeTLS indicates a TLS handshake or protocol error.
	ErrorTypeTLS
	// ErrorTypeCertificate indicates a certificate validation error.
	ErrorTypeCertificate
	// ErrorTypeDNS indicates a DNS resolution error.
	ErrorTypeDNS
	// ErrorTypeValidation indicates a request validation error.
	ErrorTypeValidation
	// ErrorTypeHTTP indicates an HTTP-level error (4xx, 5xx responses).
	ErrorTypeHTTP
)

// ClientError objects escape to callers who may hold references indefinitely,
// so they cannot be safely pooled. Direct allocation avoids pool overhead
// for objects that are never returned.

// ClientError represents a classified HTTP client error with context about the failed request.
type ClientError struct {
	Type       ErrorType
	Message    string
	Cause      error
	URL        string
	Method     string
	Attempts   int
	StatusCode int // HTTP status code if applicable
	// Host is reserved for caller-set context: the library never populates it
	// (proxy circuit breakers report failures via proxypool directly).
	Host string
	// ProxyURL is the URL of the proxy that was selected for the final attempt of this request —
	// the same transport-recorded source that populates RequestMeta.ProxyURL on success (Result.Meta.ProxyURL).
	// The transport's Proxy callback runs before dialing,
	// so even proxy dial failures carry the proxy that was about to be used.
	// Populated on errors returned from Client request methods when a proxy is configured
	// (a single Connection.ProxyURL or a proxy pool entry);
	// empty for direct connections, for errors raised before dispatch (validation, callback failures),
	// and under EnableSystemProxy (dynamic detection is not recorded, mirroring RequestMeta.ProxyURL).
	// Redacted form (proxy password masked), safe to log.
	// With rotation each retry attempt may use a different proxy; this field reports the last attempt's proxy.
	ProxyURL string
	// urlSanitized indicates that URL has already been passed through
	// validation.SanitizeURL (e.g., by classifyErrorWithSanitizedURL) and
	// needs no further redaction in Error(). User-constructed ClientError
	// values leave this false so Error() still sanitizes raw URLs.
	urlSanitized bool
	// causeMsg is a log-safe rendering of the Cause chain for errors whose
	// raw text embeds an unredacted URL (SEC-001 M-1): net/http returns
	// *url.Error whose message quotes the full request URL, query string
	// included (`Get "https://…?token=…"`), so printing the cause verbatim
	// would leak sensitive query values even though URL is sanitized. Empty
	// means Cause.Error() is already safe and Error() prints it as-is. The
	// Cause itself is never altered, so errors.Is/As keep working.
	causeMsg string
}

// Error implements the error interface.
// It formats the error as "METHOD url: message" (with credentials redacted from the URL)
// followed by the cause and attempt count when present.
func (e *ClientError) Error() string {
	// Estimate capacity: method (~8) + URL (~64) + message (~64) + cause (~64) + overhead
	b := getTextBuffer()
	b.Grow(220)

	var numBuf [12]byte

	if e.URL != "" && e.Method != "" {
		// Skip SanitizeURL when the URL was already sanitized by
		// classifyErrorWithSanitizedURL. This avoids a redundant url.Parse +
		// redact cycle (and its allocations) for every Error() call on errors
		// produced by the engine's classification path.
		urlForMsg := e.URL
		if !e.urlSanitized {
			urlForMsg = validation.SanitizeURL(e.URL)
		}
		b.WriteString(e.Method)
		b.WriteByte(' ')
		b.WriteString(urlForMsg)
		b.WriteString(": ")
		b.WriteString(e.Message)
	} else {
		b.WriteString(e.Message)
	}

	if e.Cause != nil {
		b.WriteString(": ")
		causeText := e.Cause.Error()
		if e.causeMsg != "" {
			// causeMsg is the same chain with any embedded URL redacted (see
			// redactedCauseMessage); the Cause itself is untouched.
			causeText = e.causeMsg
		}
		b.WriteString(causeText)
	}

	if e.Attempts > 0 {
		b.WriteString(" (attempt ")
		b.Write(strconv.AppendInt(numBuf[:0], int64(e.Attempts), 10))
		b.WriteByte(')')
	}

	result := b.String() // String() copies; nothing aliases the pooled buffer
	putTextBuffer(b, maxErrorBufferCap)
	return result
}

// Unwrap returns the underlying cause error, supporting errors.Is and errors.As.
func (e *ClientError) Unwrap() error {
	return e.Cause
}

// IsRetryable determines if the error is retryable based on its type and cause.
//
// Scope: this consults the built-in retry classification only (error type,
// cause, and the built-in retryable HTTP status table).
// The retry ENGINE additionally honors Connection.ExtraRetryableStatusCodes:
// for a status code configured there, the engine may retry a request whose ClientError
// reports IsRetryable() == false. Treat this method as "retryable under the default policy",
// not as a prediction of the engine's behavior for custom status codes.
func (e *ClientError) IsRetryable() bool {
	// Check for context errors first - they are never retryable
	if e.isContextError() {
		return false
	}

	switch e.Type {
	case ErrorTypeContextCanceled, ErrorTypeValidation, ErrorTypeTLS, ErrorTypeCertificate:
		return false
	case ErrorTypeDNS:
		return e.isRetryableDNSError()
	case ErrorTypeNetwork:
		return e.isRetryableNetworkError()
	case ErrorTypeTimeout, ErrorTypeTransport:
		return true
	case ErrorTypeResponseRead:
		return e.isRetryableResponseReadError()
	case ErrorTypeHTTP:
		return e.isRetryableHTTPStatus()
	default:
		return false
	}
}

// isContextError checks if the cause is a context-related error.
func (e *ClientError) isContextError() bool {
	if e.Cause == nil {
		return false
	}
	return errors.Is(e.Cause, context.Canceled) || errors.Is(e.Cause, context.DeadlineExceeded)
}

// isRetryableDNSError checks if DNS error is temporary or timeout.
func (e *ClientError) isRetryableDNSError() bool {
	if e.Cause == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(e.Cause, &dnsErr) {
		return dnsErr.IsTemporary || dnsErr.IsTimeout
	}
	return false
}

// isRetryableNetworkError determines if a network error is retryable.
func (e *ClientError) isRetryableNetworkError() bool {
	if e.Cause == nil {
		return false
	}

	// Check for wrapped ClientError
	var innerClientErr *ClientError
	if errors.As(e.Cause, &innerClientErr) {
		return e.isRetryableWrappedError(innerClientErr)
	}

	// Check for OpError
	var opErr *net.OpError
	if errors.As(e.Cause, &opErr) {
		return e.isRetryableOpError(opErr)
	}

	// Check for generic net.Error — network errors with net.Error causes
	// are retryable by default (transient network failures like server
	// connection close, EOF, etc.). Context errors are handled by the
	// isContextError check in IsRetryable().
	var netErr net.Error
	if errors.As(e.Cause, &netErr) {
		return true
	}

	// Check error message patterns
	return isRetryableNetworkMessage(e.Cause.Error())
}

// isRetryableWrappedError checks if a wrapped ClientError is retryable.
func (e *ClientError) isRetryableWrappedError(innerClientErr *ClientError) bool {
	if innerClientErr.Cause != nil {
		if isRetryableNetworkMessage(innerClientErr.Cause.Error()) {
			return true
		}
	}
	return innerClientErr.IsRetryable()
}

// isRetryableOpError determines if a net.OpError is retryable.
func (e *ClientError) isRetryableOpError(opErr *net.OpError) bool {
	// Context errors are not retryable
	if opErr.Err != nil && (errors.Is(opErr.Err, context.Canceled) || errors.Is(opErr.Err, context.DeadlineExceeded)) {
		return false
	}
	// Timeout is retryable
	if opErr.Timeout() {
		return true
	}
	// Check for syscall errors
	if opErr.Err != nil {
		var errno syscall.Errno
		if errors.As(opErr.Err, &errno) {
			if isRetryableSyscallError(errno) {
				return true
			}
		}
		// Check error message patterns
		if isRetryableNetworkMessage(opErr.Err.Error()) {
			return true
		}
	}
	return false
}

// isRetryableSyscallError checks if a syscall errno indicates a retryable condition.
func isRetryableSyscallError(errno syscall.Errno) bool {
	switch errno {
	case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE,
		syscall.ETIMEDOUT, syscall.ENETUNREACH, syscall.EHOSTUNREACH,
		syscall.ECONNABORTED: // mirrors WSAECONNABORTED (10053) on Windows
		return true
	}
	// Check platform-specific error codes (Windows WSA errors) that are not
	// covered by the POSIX-style constants above.
	return retryableSyscallErrorsExt(errno)
}

// containsEOFToken reports whether msg contains "eof" as a standalone token.
// An EOF surfaces as "...: EOF" or "unexpected EOF"; the same letters inside a
// hostname (exampleeof.com) must not read as a network condition.
func containsEOFToken(msg string) bool {
	for i := 0; i+3 <= len(msg); i++ {
		if msg[i] != 'e' && msg[i] != 'E' {
			continue
		}
		if (msg[i+1] != 'o' && msg[i+1] != 'O') || (msg[i+2] != 'f' && msg[i+2] != 'F') {
			continue
		}
		if i > 0 && isASCIILetterOrDigit(msg[i-1]) {
			continue
		}
		if i+3 < len(msg) && isASCIILetterOrDigit(msg[i+3]) {
			continue
		}
		return true
	}
	return false
}

// isASCIILetterOrDigit reports whether b is an ASCII letter or digit.
func isASCIILetterOrDigit(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// isRetryableNetworkMessage checks if an error message indicates a retryable network condition.
// Uses containsFold for zero-allocation case-insensitive matching.
func isRetryableNetworkMessage(errMsg string) bool {
	return validation.ContainsFold(errMsg, "connection reset") ||
		containsEOFToken(errMsg) ||
		validation.ContainsFold(errMsg, "connection closed") ||
		validation.ContainsFold(errMsg, "broken pipe") ||
		validation.ContainsFold(errMsg, "network error") ||
		validation.ContainsFold(errMsg, "transport failed") ||
		// Momentary MaxTotalConns saturation is the archetypal transient this
		// list exists for (classifyError types ErrPoolExhausted as Network,
		// which promises normally-retryable). Reach depends on the wrapper:
		// through client.Do the url.Error wrapper already satisfies the
		// net.Error check above, while the PROXIED path surfaces as an
		// OpError{Op:"proxydial"} that preempts it — this pattern is what
		// flips that (and any wrapper-less construction) to retryable.
		validation.ContainsFold(errMsg, "pool exhausted")
}

// isRetryableResponseReadError determines if a response read error is retryable.
// Only read-related network operations qualify; file or write OpErrors are excluded.
func (e *ClientError) isRetryableResponseReadError() bool {
	if e.Cause == nil {
		return false
	}
	var netErr *net.OpError
	if errors.As(e.Cause, &netErr) {
		return netErr.Op == "read" || netErr.Op == "readfrom"
	}
	errMsg := e.Cause.Error()
	return containsEOFToken(errMsg) || validation.ContainsFold(errMsg, "connection") || validation.ContainsFold(errMsg, "timeout")
}

// isRetryableHTTPStatus checks if HTTP status code indicates a retryable condition.
func (e *ClientError) isRetryableHTTPStatus() bool {
	if retryableStatusCodes[e.StatusCode] {
		return true
	}
	// Fallback: check message for retryable status patterns using pre-built strings
	if e.StatusCode == 0 {
		for _, prefix := range retryableStatusPrefixes {
			if validation.ContainsFold(e.Message, prefix) {
				return true
			}
		}
	}
	return false
}

// Code returns a short string code identifying the error type (e.g., "NETWORK_ERROR", "TIMEOUT").
func (e *ClientError) Code() string {
	switch e.Type {
	case ErrorTypeNetwork:
		return "NETWORK_ERROR"
	case ErrorTypeTimeout:
		return "TIMEOUT"
	case ErrorTypeContextCanceled:
		return "CONTEXT_CANCELED"
	case ErrorTypeResponseRead:
		return "RESPONSE_READ_ERROR"
	case ErrorTypeTransport:
		return "TRANSPORT_ERROR"
	case ErrorTypeRetryExhausted:
		return "RETRY_EXHAUSTED"
	case ErrorTypeTLS:
		return "TLS_ERROR"
	case ErrorTypeCertificate:
		return "CERTIFICATE_ERROR"
	case ErrorTypeDNS:
		return "DNS_ERROR"
	case ErrorTypeValidation:
		return "VALIDATION_ERROR"
	case ErrorTypeHTTP:
		return "HTTP_ERROR"
	default:
		return "UNKNOWN_ERROR"
	}
}

// newRetryExhaustedError wraps the final attempt's classified error in an
// exhaustion-typed ClientError: the wrapper is the primary detection surface
// (Type/Code/Attempts), while Cause keeps the last attempt's classified error
// reachable via errors.Is/As/Unwrap. causeMsg is flattened from last so the
// wrapper's Error() renders the specific failure text once, without the inner
// ClientError's own METHOD/URL prefix or "(attempt N)" suffix.
func newRetryExhaustedError(last *ClientError, attempts int) *ClientError {
	e := &ClientError{
		Type:       ErrorTypeRetryExhausted,
		Message:    "retry budget exhausted",
		Cause:      last,
		URL:        last.URL,
		Method:     last.Method,
		Attempts:   attempts,
		StatusCode: last.StatusCode,
		Host:       last.Host,
		ProxyURL:   last.ProxyURL,
	}
	e.urlSanitized = last.urlSanitized
	switch {
	case last.causeMsg != "":
		e.causeMsg = last.causeMsg
	case last.Cause != nil:
		e.causeMsg = last.Cause.Error()
	default:
		e.causeMsg = last.Message
	}
	return e
}

func classifyError(err error, reqURL, method string, attempts int) *ClientError {
	if err == nil {
		return nil
	}

	sanitizedURL := validation.SanitizeURL(reqURL)
	return classifyErrorWithSanitizedURL(err, sanitizedURL, method, attempts)
}

// NewValidationClientError builds the unified error surface for caller-side
// failures that occur before dispatch — request-option application and request
// validation. Wrapping them as *ClientError means errors.As(err, &*ClientError)
// holds for every request error raised before dispatch (option application,
// validation, pre-flight shape checks), IsRetryable() is false (the request
// never reached the transport), and both the URL and the cause chain are
// redacted for safe logging. Transport-phase failures go through classifyError
// instead; two unreachable defensive fallbacks in the retry loop still return
// bare fmt.Errorf.
func NewValidationClientError(message string, cause error, reqURL, method string) *ClientError {
	ce := &ClientError{
		Type:    ErrorTypeValidation,
		Message: message,
		Cause:   cause,
		URL:     validation.SanitizeURL(reqURL),
		Method:  method,
	}
	ce.urlSanitized = true
	ce.causeMsg = redactedCauseMessage(cause)
	return ce
}

// redactedCauseMessage returns a redacted rendering of err's full chain when
// the chain quotes an unredacted URL (SEC-001 M-1). net/http returns *url.Error
// whose message embeds the request URL verbatim — `Get "https://…?token=…"` —
// so Error() must not print the raw cause text. Empty string means the chain
// carries nothing to redact and Error() should print Cause.Error() as-is.
func redactedCauseMessage(err error) string {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return ""
	}
	redacted := redactURLInError(err, urlErr.URL)
	if redacted == err {
		return ""
	}
	return redacted.Error()
}

// redactURLInError replaces any occurrence of rawURL inside err's message with
// its sanitized form, so a wrapping error cannot carry credentials or
// sensitive query values up the error chain into logs. Escaped (%q)
// occurrences are matched too — net/url renders *url.Error with %q, so a URL
// containing a character %q escapes (", \, control characters) reaches the
// message in escaped form and a plain substring match would miss it (see
// validation.RedactURLInMessage). When rawURL has nothing to sanitize, or the
// message does not quote it in either form, the original error is returned
// unchanged, preserving its type for errors.Is/As; otherwise a new error is
// built from the scrubbed message.
func redactURLInError(err error, rawURL string) error {
	msg, changed := validation.RedactURLInMessage(err.Error(), rawURL)
	if !changed {
		return err
	}
	return errors.New(msg)
}

// classifyErrorWithSanitizedURL classifies an error using a pre-sanitized URL.
// Use this when the same URL is reused across retry attempts to avoid re-sanitizing.
func classifyErrorWithSanitizedURL(err error, sanitizedURL, method string, attempts int) *ClientError {
	if err == nil {
		return nil
	}

	// Return a copy for already-classified errors to prevent shared-pointer mutation.
	// Copy is created without re-wrapping to avoid circular Unwrap chains:
	// cp.Cause retains the original chain, not err (which wraps existingErr).
	var existingErr *ClientError
	if errors.As(err, &existingErr) {
		cp := &ClientError{}
		*cp = *existingErr
		cp.URL = sanitizedURL
		cp.urlSanitized = true
		cp.Method = method
		if attempts > 0 {
			cp.Attempts = attempts
		}
		return cp
	}

	clientErr := &ClientError{}
	clientErr.Cause = err
	clientErr.causeMsg = redactedCauseMessage(err)
	clientErr.URL = sanitizedURL
	clientErr.urlSanitized = true
	clientErr.Method = method
	clientErr.Attempts = attempts

	if errors.Is(err, context.Canceled) {
		clientErr.Type = ErrorTypeContextCanceled
		clientErr.Message = "request was canceled"
		return clientErr
	}

	if errors.Is(err, context.DeadlineExceeded) {
		clientErr.Type = ErrorTypeTimeout
		clientErr.Message = "request timeout"
		return clientErr
	}

	if errors.Is(err, connection.ErrPoolExhausted) {
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "connection pool exhausted"
		return clientErr
	}

	var urlErr *url.Error
	innerMsg := ""
	if errors.As(err, &urlErr) {
		// Unwrap *url.Error to classify the actual underlying error.
		// *url.Error implements net.Error, which would match the net.Error
		// check below and produce a generic "network error occurred" message.
		// By unwrapping here, we get to the real error type.
		if urlErr.Err != nil {
			innerMsg = urlErr.Err.Error()
			err = urlErr.Err
		}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		clientErr.Type = ErrorTypeDNS
		if dnsErr.IsTimeout {
			clientErr.Message = "DNS resolution timed out"
		} else {
			clientErr.Message = "DNS resolution failed"
		}
		return clientErr
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		clientErr.Type = ErrorTypeNetwork
		if opErr.Timeout() {
			clientErr.Message = "network operation timed out"
		} else {
			clientErr.Message = "network operation failed"
		}
		return clientErr
	}

	// String probes on the unwrapped inner error run only AFTER the typed
	// checks above, never before: the composite *url.Error message embeds the
	// quoted request URL (so a URL containing "parse"/"http2" hijacked
	// classification into a non-retryable "URL validation failed"), and even
	// the INNER message can carry the hostname ("lookup
	// invalid-http2.example.com: no such host"), which satisfied the
	// http2∧invalid conjunction and misclassified DNS/TLS failures. Typed
	// errors carry the ground truth these probes guess at; by this point only
	// plain errors reach the probes. The bare "parse" substring is still
	// deliberately not probed — it would match hostnames like
	// "parse.example.com".
	if urlErr != nil {
		// "http2:" is anchored to the stdlib's message prefix (x/net/http2
		// and its fhttp fork always emit "http2: …"): a bare "http2" would
		// still match hostname-borne text in the plain errors that reach
		// this point (x509 messages embed both hostnames).
		if validation.ContainsFold(innerMsg, "http2:") && validation.ContainsFold(innerMsg, "invalid") {
			clientErr.Type = ErrorTypeValidation
			clientErr.Message = "invalid HTTP/2 request header"
			return clientErr
		}
		if urlErr.Op == "parse" || validation.ContainsFold(innerMsg, "invalid url") || validation.ContainsFold(innerMsg, "missing protocol") {
			clientErr.Type = ErrorTypeValidation
			clientErr.Message = "URL validation failed"
			return clientErr
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			clientErr.Type = ErrorTypeTimeout
			clientErr.Message = "network timeout occurred"
		} else {
			clientErr.Type = ErrorTypeNetwork
			clientErr.Message = "network error occurred"
		}
		return clientErr
	}

	errMsg := err.Error()
	clientErr.Type = ErrorTypeUnknown
	clientErr.Message = errMsg

	switch {
	case validation.ContainsFold(errMsg, "context canceled"):
		clientErr.Type = ErrorTypeContextCanceled
		clientErr.Message = "request context was canceled"
	case validation.ContainsFold(errMsg, "context deadline exceeded"):
		clientErr.Type = ErrorTypeTimeout
		clientErr.Message = "request context deadline exceeded"
	case validation.ContainsFold(errMsg, "stopped after") && validation.ContainsFold(errMsg, "redirect"):
		clientErr.Type = ErrorTypeValidation
		clientErr.Message = "redirect limit exceeded"
	case validation.ContainsFold(errMsg, "circular redirect"):
		clientErr.Type = ErrorTypeValidation
		clientErr.Message = "circular redirect detected"
	case validation.ContainsFold(errMsg, "redirect blocked"):
		clientErr.Type = ErrorTypeValidation
		clientErr.Message = "redirect blocked by policy"
	case validation.ContainsFold(errMsg, "http2:") && validation.ContainsFold(errMsg, "invalid"):
		// "http2:" prefix anchor, matching the urlError-block probe above:
		// bare "http2" matches hostname-borne text in messages that embed
		// hostnames (x509, DNS-shaped plain errors).
		clientErr.Type = ErrorTypeValidation
		clientErr.Message = "invalid HTTP/2 request header"
	case validation.ContainsFold(errMsg, "connection refused"):
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "connection refused by server"
	case validation.ContainsFold(errMsg, "no such host"):
		clientErr.Type = ErrorTypeDNS
		clientErr.Message = "DNS resolution failed"
	case validation.ContainsFold(errMsg, "connection reset"):
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "connection reset by peer"
	case validation.ContainsFold(errMsg, "connection closed") || validation.ContainsFold(errMsg, "peer closed"):
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "connection closed by peer"
	case validation.ContainsFold(errMsg, "broken pipe"):
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "broken pipe"
	case validation.ContainsFold(errMsg, "network unreachable"):
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "network unreachable"
	case validation.ContainsFold(errMsg, "host unreachable"):
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "host unreachable"
	case (validation.ContainsFold(errMsg, "tls") || validation.ContainsFold(errMsg, "ssl")) && validation.ContainsFold(errMsg, "handshake"):
		clientErr.Type = ErrorTypeTLS
		clientErr.Message = "TLS handshake error"
	case validation.ContainsFold(errMsg, "certificate") || validation.ContainsFold(errMsg, "x509"):
		clientErr.Type = ErrorTypeCertificate
		clientErr.Message = "certificate validation error"
	case validation.ContainsFold(errMsg, "transport"):
		clientErr.Type = ErrorTypeTransport
		clientErr.Message = "HTTP transport error"
	case validation.ContainsFold(errMsg, "protocol error"):
		clientErr.Type = ErrorTypeTransport
		clientErr.Message = "HTTP protocol error"
	case validation.ContainsFold(errMsg, "failed to read response body"):
		clientErr.Type = ErrorTypeResponseRead
		clientErr.Message = "failed to read response body"
	case validation.ContainsFold(errMsg, "unexpected eof"):
		clientErr.Type = ErrorTypeResponseRead
		clientErr.Message = "unexpected end of response"
	case validation.ContainsFold(errMsg, "validation failed"):
		clientErr.Type = ErrorTypeValidation
		clientErr.Message = "request validation failed"
	case validation.ContainsFold(errMsg, "invalid url") || validation.ContainsFold(errMsg, "missing protocol scheme"):
		clientErr.Type = ErrorTypeValidation
		clientErr.Message = "URL validation failed"
	case validation.ContainsFold(errMsg, "http 4") || validation.ContainsFold(errMsg, "http 5"):
		clientErr.Type = ErrorTypeHTTP
		clientErr.StatusCode = extractStatusCode(errMsg)
	case validation.ContainsFold(errMsg, "timeout") || validation.ContainsFold(errMsg, "timed out"):
		if !validation.ContainsFold(errMsg, "context") {
			clientErr.Type = ErrorTypeTimeout
			clientErr.Message = "operation timed out"
		}
	}

	// Fallback: if we unwrapped a *url.Error but the inner error didn't match
	// any specific type or string pattern, classify as network error.
	// This handles cases like io.EOF from server connection close where
	// the inner error is not a typed net error but the outer *url.Error
	// (which implements net.Error) indicates a network-level failure.
	if clientErr.Type == ErrorTypeUnknown && urlErr != nil {
		clientErr.Type = ErrorTypeNetwork
		clientErr.Message = "network error occurred"
	}

	return clientErr
}

// extractStatusCode extracts a 3-digit HTTP status code from an error message.
// Matches a space-prefixed 3-digit code in the 400-599 range that is not
// part of a longer number (e.g., avoids matching "404" inside "4043").
func extractStatusCode(msg string) int {
	for i := 0; i <= len(msg)-3; i++ {
		c := msg[i]
		if c >= '4' && c <= '5' && isDigit(msg[i+1]) && isDigit(msg[i+2]) {
			// Must be preceded by space (or start of string)
			if i > 0 && msg[i-1] != ' ' {
				continue
			}
			// Must NOT be followed by another digit (avoid matching inside "4043")
			if i+3 < len(msg) && isDigit(msg[i+3]) {
				continue
			}
			code := int(c-'0')*100 + int(msg[i+1]-'0')*10 + int(msg[i+2]-'0')
			if code >= 400 && code <= 599 {
				return code
			}
		}
	}
	return 0
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
