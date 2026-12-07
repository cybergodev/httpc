package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/validation"
)

// ============================================================================
// ERROR CLASSIFICATION UNIT TESTS
// ============================================================================

func TestClientError_Error(t *testing.T) {
	tests := []struct {
		name     string
		err      *ClientError
		expected string
	}{
		{
			name: "With URL and Method",
			err: &ClientError{
				Type:    ErrorTypeNetwork,
				Message: "connection failed",
				URL:     "https://example.com",
				Method:  "GET",
			},
			expected: "GET https://example.com: connection failed",
		},
		{
			name: "Without URL and Method",
			err: &ClientError{
				Type:    ErrorTypeTimeout,
				Message: "timeout occurred",
			},
			expected: "timeout occurred",
		},
		{
			name: "With URL containing credentials",
			err: &ClientError{
				Type:    ErrorTypeNetwork,
				Message: "connection failed",
				URL:     "https://user:password@example.com/path",
				Method:  "GET",
			},
			expected: "GET https://***:***@example.com/path: connection failed",
		},
		{
			name: "With cause",
			err: &ClientError{
				Type:    ErrorTypeNetwork,
				Message: "network operation failed",
				URL:     "https://example.com",
				Method:  "GET",
				Cause:   errors.New("dial tcp 192.168.1.1:443: connection refused"),
			},
			expected: "GET https://example.com: network operation failed: dial tcp 192.168.1.1:443: connection refused",
		},
		{
			name: "With cause and attempts",
			err: &ClientError{
				Type:     ErrorTypeNetwork,
				Message:  "network operation failed",
				URL:      "https://example.com",
				Method:   "GET",
				Cause:    &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")},
				Attempts: 3,
			},
			expected: "GET https://example.com: network operation failed: dial tcp: refused (attempt 3)",
		},
		{
			// (Absorbed from the former TestClientError_ErrorWithAttempts.)
			name: "Zero attempts no suffix",
			err: &ClientError{
				Type:    ErrorTypeNetwork,
				Message: "failed",
				URL:     "https://example.com",
				Method:  "GET",
			},
			expected: "GET https://example.com: failed",
		},
		{
			name: "Without URL and Method but with cause",
			err: &ClientError{
				Type:    ErrorTypeTimeout,
				Message: "timeout occurred",
				Cause:   context.DeadlineExceeded,
			},
			expected: "timeout occurred: context deadline exceeded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.err.Error()
			if result != tt.expected {
				t.Errorf("Expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestClientError_Unwrap(t *testing.T) {
	cause := errors.New("underlying error")
	err := &ClientError{
		Type:    ErrorTypeNetwork,
		Message: "network error",
		Cause:   cause,
	}

	unwrapped := err.Unwrap()
	if unwrapped != cause {
		t.Errorf("Expected unwrapped error to be %v, got %v", cause, unwrapped)
	}
}

func TestClientError_IsRetryable(t *testing.T) {
	tests := []struct {
		name      string
		err       *ClientError
		wantRetry bool
	}{
		{
			name:      "Network error with timeout is retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: &net.OpError{Op: "dial", Net: "tcp", Err: &mockNetError{timeout: true}}},
			wantRetry: true,
		},
		{
			name:      "Network error without cause is not retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: nil},
			wantRetry: false,
		},
		{
			name:      "Timeout error is retryable",
			err:       &ClientError{Type: ErrorTypeTimeout},
			wantRetry: true,
		},
		{
			name:      "Transport error is retryable",
			err:       &ClientError{Type: ErrorTypeTransport},
			wantRetry: true,
		},
		{
			name:      "Context canceled is not retryable",
			err:       &ClientError{Type: ErrorTypeContextCanceled},
			wantRetry: false,
		},
		{
			name:      "Unknown error is not retryable",
			err:       &ClientError{Type: ErrorTypeUnknown},
			wantRetry: false,
		},
		{
			name:      "Response read with network cause is retryable",
			err:       &ClientError{Type: ErrorTypeResponseRead, Cause: &net.OpError{Op: "read"}},
			wantRetry: true,
		},
		{
			// readfrom is the io.ReaderFrom fast path net/http uses when the
			// response body is copied straight into a caller buffer.
			name:      "Response read readfrom Op is retryable",
			err:       &ClientError{Type: ErrorTypeResponseRead, Cause: &net.OpError{Op: "readfrom"}},
			wantRetry: true,
		},
		{
			// Write operations are excluded: only read-related Ops qualify.
			name:      "Response read write Op is not retryable",
			err:       &ClientError{Type: ErrorTypeResponseRead, Cause: &net.OpError{Op: "write"}},
			wantRetry: false,
		},
		{
			name:      "Response read without network cause is not retryable",
			err:       &ClientError{Type: ErrorTypeResponseRead, Cause: errors.New("parse error")},
			wantRetry: false,
		},
		{
			name:      "DNS temp error is retryable",
			err:       &ClientError{Type: ErrorTypeDNS, Cause: &net.DNSError{IsTemporary: true}},
			wantRetry: true,
		},
		{
			name:      "DNS timeout is retryable",
			err:       &ClientError{Type: ErrorTypeDNS, Cause: &net.DNSError{IsTimeout: true}},
			wantRetry: true,
		},
		{
			name:      "DNS permanent is not retryable",
			err:       &ClientError{Type: ErrorTypeDNS, Cause: &net.DNSError{}},
			wantRetry: false,
		},
		{
			name:      "HTTP 429 is retryable",
			err:       &ClientError{Type: ErrorTypeHTTP, StatusCode: 429},
			wantRetry: true,
		},
		{
			name:      "HTTP 500 is retryable",
			err:       &ClientError{Type: ErrorTypeHTTP, StatusCode: 500},
			wantRetry: true,
		},
		{
			name:      "HTTP 503 is retryable",
			err:       &ClientError{Type: ErrorTypeHTTP, StatusCode: 503},
			wantRetry: true,
		},
		{
			name:      "HTTP 404 is not retryable",
			err:       &ClientError{Type: ErrorTypeHTTP, StatusCode: 404},
			wantRetry: false,
		},
		{
			name:      "HTTP status 0 with retryable message",
			err:       &ClientError{Type: ErrorTypeHTTP, StatusCode: 0, Message: "HTTP 503 unavailable"},
			wantRetry: true,
		},
		{
			name:      "TLS error is not retryable",
			err:       &ClientError{Type: ErrorTypeTLS},
			wantRetry: false,
		},
		{
			name:      "Certificate error is not retryable",
			err:       &ClientError{Type: ErrorTypeCertificate},
			wantRetry: false,
		},
		{
			name:      "Validation error is not retryable",
			err:       &ClientError{Type: ErrorTypeValidation},
			wantRetry: false,
		},
		{
			name:      "Network error with connection reset message",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: errors.New("connection reset by peer")},
			wantRetry: true,
		},
		{
			name:      "Network error with EOF message",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: errors.New("unexpected EOF")},
			wantRetry: true,
		},
		{
			// Wrapped ClientError: the classifier unwraps to the inner error and
			// consults the inner cause message. (Rows folded in from the former
			// standalone TestIsRetryableWrappedError.)
			name: "Wrapped ClientError with retryable inner cause message",
			err: &ClientError{Type: ErrorTypeNetwork, Cause: &ClientError{
				Type: ErrorTypeNetwork, Cause: errors.New("connection reset by peer"),
			}},
			wantRetry: true,
		},
		{
			name: "Wrapped ClientError with non-retryable inner cause",
			err: &ClientError{Type: ErrorTypeNetwork, Cause: &ClientError{
				Type: ErrorTypeNetwork, Cause: errors.New("something unknown"),
			}},
			wantRetry: false,
		},
		{
			name: "Wrapped ClientError with nil inner cause and retryable type",
			err: &ClientError{Type: ErrorTypeNetwork, Cause: &ClientError{
				Type: ErrorTypeTimeout,
			}},
			wantRetry: true,
		},
		{
			name:      "Response read nil cause is not retryable",
			err:       &ClientError{Type: ErrorTypeResponseRead, Cause: nil},
			wantRetry: false,
		},
		{
			name:      "Context canceled via cause is not retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: context.Canceled},
			wantRetry: false,
		},
		// OpError-specific paths (isRetryableOpError) — syscall errno and
		// wrapped-message classification inside a *net.OpError.
		{
			name:      "OpError with ECONNREFUSED errno is retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
			wantRetry: true,
		},
		{
			name:      "OpError with non-retryable errno (EINVAL) is not retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EINVAL}},
			wantRetry: false,
		},
		{
			name:      "OpError with connection reset message is retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}},
			wantRetry: true,
		},
		{
			name:      "OpError with context.DeadlineExceeded is not retryable",
			err:       &ClientError{Type: ErrorTypeNetwork, Cause: &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}},
			wantRetry: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.IsRetryable()
			if got != tt.wantRetry {
				t.Errorf("IsRetryable() = %v, want %v", got, tt.wantRetry)
			}
		})
	}
}

func TestClassifyError(t *testing.T) {
	// nil input: classifyError returns nil rather than a zero ClientError.
	// (Absorbed from the former TestClassifyError_NilError.)
	if result := classifyError(nil, "", "", 0); result != nil {
		t.Errorf("classifyError(nil) = %v, want nil", result)
	}

	tests := []struct {
		name     string
		inputErr error
		wantType ErrorType
	}{
		// ContextErrors cases
		{"Context canceled", context.Canceled, ErrorTypeContextCanceled},
		{"Context deadline exceeded", context.DeadlineExceeded, ErrorTypeTimeout},
		{"Context canceled in message", errors.New("context canceled"), ErrorTypeContextCanceled},
		{"Context deadline in message", errors.New("context deadline exceeded"), ErrorTypeTimeout},
		// NetworkErrors cases
		{"OpError", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, ErrorTypeNetwork},
		{"DNSError", &net.DNSError{Name: "example.com", Err: "no such host"}, ErrorTypeDNS},
		// MessagePatterns cases
		{"Transport error", errors.New("transport connection broken"), ErrorTypeTransport},
		{"Response read error", errors.New("failed to read response body"), ErrorTypeResponseRead},
		{"Connection refused", errors.New("connection refused"), ErrorTypeNetwork},
		{"No such host", errors.New("no such host"), ErrorTypeDNS},
		{"Timeout", errors.New("timeout waiting for response"), ErrorTypeTimeout},
		{"Unknown error", errors.New("something went wrong"), ErrorTypeUnknown},
		// AdditionalPatterns cases
		{"ConnectionReset", errors.New("connection reset by peer"), ErrorTypeNetwork},
		{"ConnectionClosed", errors.New("connection closed by peer"), ErrorTypeNetwork},
		{"PeerClosed", errors.New("peer closed connection"), ErrorTypeNetwork},
		{"BrokenPipe", errors.New("broken pipe error"), ErrorTypeNetwork},
		{"NetworkUnreachable", errors.New("network unreachable"), ErrorTypeNetwork},
		{"HostUnreachable", errors.New("host unreachable"), ErrorTypeNetwork},
		{"TLSHandshake", errors.New("TLS handshake failure"), ErrorTypeTLS},
		{"SSLHandshake", errors.New("SSL handshake error"), ErrorTypeTLS},
		{"Certificate", errors.New("certificate verify failed"), ErrorTypeCertificate},
		{"X509", errors.New("x509 certificate error"), ErrorTypeCertificate},
		{"Transport", errors.New("transport error occurred"), ErrorTypeTransport},
		{"ProtocolError", errors.New("protocol error in response"), ErrorTypeTransport},
		{"ResponseReadBody", errors.New("failed to read response body"), ErrorTypeResponseRead},
		{"UnexpectedEOF", errors.New("unexpected eof in response"), ErrorTypeResponseRead},
		{"ValidationFailed", errors.New("validation failed for input"), ErrorTypeValidation},
		{"InvalidURL", errors.New("invalid url format"), ErrorTypeValidation},
		{"MissingProtocol", errors.New("missing protocol scheme"), ErrorTypeValidation},
		{"HTTP4xx", errors.New("HTTP 403 forbidden"), ErrorTypeHTTP},
		{"HTTP5xx", errors.New("HTTP 503 unavailable"), ErrorTypeHTTP},
		{"Timeout additional", errors.New("connection timeout"), ErrorTypeTimeout},
		{"TimedOut", errors.New("request timed out"), ErrorTypeTimeout},
		{"ContextCanceled additional", errors.New("request context canceled"), ErrorTypeContextCanceled},
		{"ContextDeadlineExceeded additional", errors.New("context deadline exceeded"), ErrorTypeTimeout},
		// MessagePatterns_Extra cases
		{"CircularRedirect", errors.New("circular redirect detected"), ErrorTypeValidation},
		{"RedirectBlockedByPolicy", errors.New("redirect blocked by policy"), ErrorTypeValidation},
		{"BrokenPipe extra", errors.New("broken pipe"), ErrorTypeNetwork},
		{"TLSHandshakeFailure", errors.New("TLS handshake failure"), ErrorTypeTLS},
		{"SSLHandshakeError", errors.New("SSL handshake error"), ErrorTypeTLS},
		{"CertificateVerifyFailed", errors.New("certificate verify failed"), ErrorTypeCertificate},
		{"X509CertUnknownAuthority", errors.New("x509: certificate signed by unknown authority"), ErrorTypeCertificate},
		{"TransportConnectionReset", errors.New("transport connection reset"), ErrorTypeNetwork},
		{"ProtocolErrorDuringConnection", errors.New("protocol error during connection"), ErrorTypeTransport},
		{"UnexpectedEOF extra", errors.New("unexpected EOF"), ErrorTypeResponseRead},
		{"ValidationFailedInvalidHeader", errors.New("validation failed: invalid header"), ErrorTypeValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := classifyError(tt.inputErr, "", "", 0)
			if result == nil {
				t.Fatal("classifyError() returned nil, want non-nil *ClientError")
			}
			if result.Type != tt.wantType {
				t.Errorf("classifyError() type = %v, want %v", result.Type, tt.wantType)
			}
		})
	}
}

func TestClassifyError_NetError(t *testing.T) {
	tests := []struct {
		name         string
		err          net.Error
		expectedType ErrorType
		expectedMsg  string
	}{
		{
			name: "Timeout error",
			err: &mockNetError{
				timeout: true,
				msg:     "i/o timeout",
			},
			expectedType: ErrorTypeTimeout,
			expectedMsg:  "network timeout occurred",
		},
		{
			name: "Temporary error",
			err: &mockNetError{
				temporary: true,
				msg:       "temporary failure",
			},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network error occurred",
		},
		{
			name: "Permanent network error",
			err: &mockNetError{
				timeout:   false,
				temporary: false,
				msg:       "permanent failure",
			},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network error occurred",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := classifyError(tt.err, "", "", 0)

			if result.Type != tt.expectedType {
				t.Errorf("Expected type %v, got %v", tt.expectedType, result.Type)
			}

			if result.Message != tt.expectedMsg {
				t.Errorf("Expected message %q, got %q", tt.expectedMsg, result.Message)
			}
		})
	}
}

// TestErrorType_String was removed: it checked a hand-written list of
// distinct iota constants for duplicates — logically unable to fail and
// it never called any production code.

func TestClientError_Code(t *testing.T) {
	tests := []struct {
		name       string
		errorType  ErrorType
		expectCode string
	}{
		{"Network", ErrorTypeNetwork, "NETWORK_ERROR"},
		{"Timeout", ErrorTypeTimeout, "TIMEOUT"},
		{"ContextCanceled", ErrorTypeContextCanceled, "CONTEXT_CANCELED"},
		{"ResponseRead", ErrorTypeResponseRead, "RESPONSE_READ_ERROR"},
		{"Transport", ErrorTypeTransport, "TRANSPORT_ERROR"},
		{"RetryExhausted", ErrorTypeRetryExhausted, "RETRY_EXHAUSTED"},
		{"TLS", ErrorTypeTLS, "TLS_ERROR"},
		{"Certificate", ErrorTypeCertificate, "CERTIFICATE_ERROR"},
		{"DNS", ErrorTypeDNS, "DNS_ERROR"},
		{"Validation", ErrorTypeValidation, "VALIDATION_ERROR"},
		{"HTTP", ErrorTypeHTTP, "HTTP_ERROR"},
		{"Unknown", ErrorTypeUnknown, "UNKNOWN_ERROR"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := &ClientError{Type: tt.errorType}
			if got := err.Code(); got != tt.expectCode {
				t.Errorf("Code() = %q, want %q", got, tt.expectCode)
			}
		})
	}
}

// TestExtractStatusCode_EdgeCases tests edge-case inputs for extractStatusCode.
func TestExtractStatusCode_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{"Space before code at non-zero position", "HTTP 503", 503},
		{"Status with code and text", "status 429 rate limited", 429},
		{"No space before code", "HTTP503", 0},
		{"Below 400", "got 399", 0},
		{"Above 599", "got 600", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractStatusCode(tt.input)
			if got != tt.expected {
				t.Errorf("extractStatusCode(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

// TestErrorHandling_IntegrationWithClient validates error handling with a real client and server.
func TestErrorHandling_IntegrationWithClient(t *testing.T) {
	tests := []struct {
		name          string
		serverHandler http.HandlerFunc
		expectedError bool
		expectedType  ErrorType
		expectedRetry bool
		wantStatus    int // for expectedError=false rows: the status returned as-is
	}{
		{
			name: "Server returns 500 error",
			serverHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("Internal Server Error"))
			}),
			expectedError: false, // 500 errors will be retried, may eventually succeed or fail
			expectedType:  ErrorTypeHTTP,
			expectedRetry: true,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name: "Server returns 404 error",
			serverHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("Not Found"))
			}),
			expectedError: false, // 404 will not retry, returns response directly
			expectedType:  ErrorTypeHTTP,
			expectedRetry: false,
			wantStatus:    http.StatusNotFound,
		},
		{
			name: "Server closes connection immediately",
			serverHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Close connection immediately
				hj, ok := w.(http.Hijacker)
				if ok {
					conn, _, _ := hj.Hijack()
					_ = conn.Close()
				}
			}),
			expectedError: true,
			// The failure is retryable and retries to exhaustion (MaxRetries=2):
			// the terminal error is exhaustion-typed with the last attempt's
			// Network error reachable as its Cause — see ErrorTypeRetryExhausted.
			expectedType:  ErrorTypeRetryExhausted,
			expectedRetry: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.serverHandler)
			defer server.Close()

			config := &Config{
				Timeout: 10 * time.Second, // Increase timeout

				MaxRetries:    2,
				RetryDelay:    50 * time.Millisecond,
				MaxRetryDelay: 1 * time.Second,
				BackoffFactor: 2.0,
				Jitter:        false, Connection: connection.Config{AllowPrivateIPs: true},
			}

			client, err := NewClient(config)
			if err != nil {
				t.Fatalf("Failed to create client: %v", err)
			}
			defer func() { _ = client.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resp, err := client.Request(ctx, "GET", server.URL)

			if tt.expectedError {
				if err == nil {
					t.Error("Expected error, got nil")
					if resp != nil {
						t.Logf("Unexpected response: %d", resp.StatusCode())
					}
					return
				}

				var clientErr *ClientError
				if errors.As(err, &clientErr) {
					if clientErr.Type != tt.expectedType {
						t.Errorf("Expected error type %v, got %v (error: %q)", tt.expectedType, clientErr.Type, err.Error())
					}

					if clientErr.IsRetryable() != tt.expectedRetry {
						t.Errorf("Expected isRetryable=%v, got %v", tt.expectedRetry, clientErr.IsRetryable())
					}
				} else {
					t.Errorf("Expected ClientError, got %T: %v", err, err)
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error: %v", err)
					return
				}

				if resp == nil {
					t.Error("Expected response, got nil")
					return
				}

				if resp.StatusCode() != tt.wantStatus {
					t.Errorf("status = %d, want %d returned as-is", resp.StatusCode(), tt.wantStatus)
				}
			}
		})
	}
}

// TestClassifyError_UrlErrorWrapping verifies that errors wrapped in *url.Error
// are classified based on the actual underlying error, not the outer *url.Error.
// *url.Error implements net.Error, which would cause misclassification as
// "network error occurred" without proper unwrapping.
func TestClassifyError_UrlErrorWrapping(t *testing.T) {
	tests := []struct {
		name         string
		err          error
		expectedType ErrorType
		expectedMsg  string
	}{
		{
			name:         "url.Error wrapping OpError connection refused",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network operation failed",
		},
		{
			name:         "url.Error wrapping OpError timeout",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: &net.OpError{Op: "dial", Net: "tcp", Err: &mockNetError{timeout: true}}},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network operation timed out",
		},
		{
			name:         "url.Error wrapping DNSError",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: &net.DNSError{Name: "example.com", Err: "no such host"}},
			expectedType: ErrorTypeDNS,
			expectedMsg:  "DNS resolution failed",
		},
		{
			name:         "url.Error wrapping TLS handshake error",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("tls: handshake failure")},
			expectedType: ErrorTypeTLS,
			expectedMsg:  "TLS handshake error",
		},
		{
			name:         "url.Error wrapping certificate error",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("x509: certificate signed by unknown authority")},
			expectedType: ErrorTypeCertificate,
			expectedMsg:  "certificate validation error",
		},
		{
			name:         "url.Error wrapping fmt.Errorf wrapping OpError",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: fmt.Errorf("connection failed: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")})},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network operation failed",
		},
		{
			name:         "url.Error with HTTP/2 invalid header",
			err:          &url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("http2: invalid header field")},
			expectedType: ErrorTypeValidation,
			expectedMsg:  "invalid HTTP/2 request header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := classifyError(tt.err, "https://example.com", "GET", 1)
			if result == nil {
				t.Fatal("Expected non-nil result")
			}
			if result.Type != tt.expectedType {
				t.Errorf("Expected type %v, got %v", tt.expectedType, result.Type)
			}
			if result.Message != tt.expectedMsg {
				t.Errorf("Expected message %q, got %q", tt.expectedMsg, result.Message)
			}
		})
	}
}

// TestClassifyError_URLSubstringDoesNotHijack pins the inner-error probing of
// the *url.Error branches: *url.Error.Error() embeds the QUOTED request URL in
// the composite message, so substring probes against the composite let the
// URL itself hijack classification — a dial failure on any URL whose path
// contains "parse" was misclassified as a non-retryable "URL validation
// failed" (silently skipping retries), and a URL containing "http2" could
// misfire the HTTP/2 header probe.
func TestClassifyError_URLSubstringDoesNotHijack(t *testing.T) {
	dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}

	cases := []struct {
		name         string
		err          error
		expectedType ErrorType
		expectedMsg  string
	}{
		{
			name:         "URL path containing parse",
			err:          &url.Error{Op: "Get", URL: "https://api.example.com/v1/parse?token=x", Err: dialErr},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network operation failed",
		},
		{
			name:         "URL host containing http2",
			err:          &url.Error{Op: "Get", URL: "https://http2.example.com/guide", Err: errors.New("http: invalid Host header")},
			expectedType: ErrorTypeNetwork,
			expectedMsg:  "network error occurred",
		},
		{
			// Genuine parse failures keep their Op-anchored classification.
			name:         "Op parse still validates",
			err:          &url.Error{Op: "parse", URL: "://missing-scheme", Err: errors.New("missing protocol scheme")},
			expectedType: ErrorTypeValidation,
			expectedMsg:  "URL validation failed",
		},
		{
			// net/http's redirect Location failure: the inner url.Error text
			// carries "invalid URL escape", matched on the INNER message.
			name:         "nested Location parse failure still validates",
			err:          &url.Error{Op: "Get", URL: "https://a.example/", Err: fmt.Errorf("failed to parse Location header %q: %w", "https://x%zz", &url.Error{Op: "parse", URL: "https://x%zz", Err: errors.New(`invalid URL escape "%zz"`)})},
			expectedType: ErrorTypeValidation,
			expectedMsg:  "URL validation failed",
		},
		{
			// The re-review residual: a hostname satisfying http2∧invalid
			// must not hijack a typed DNS failure into Validation. The name
			// ends in "http2" so the DNSError's own "lookup %s:" formatting
			// yields the literal "http2:" — this row pins the REORDER (typed
			// checks before probes), not just the prefix anchor.
			name:         "hostname satisfying http2+invalid keeps DNS type",
			err:          &url.Error{Op: "Get", URL: "https://invalid.x.http2/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Name: "invalid.x.http2", Err: "no such host"}}},
			expectedType: ErrorTypeDNS,
			expectedMsg:  "DNS resolution failed",
		},
		{
			// Plain x509 errors embed both hostnames; the "http2:" prefix
			// anchor keeps the probe from firing on hostname-borne "http2".
			name:         "hostname satisfying http2+invalid keeps certificate type",
			err:          &url.Error{Op: "Get", URL: "https://invalid-http2.example.com/", Err: errors.New("x509: certificate is valid for acme.test, not invalid-http2.example.com")},
			expectedType: ErrorTypeCertificate,
			expectedMsg:  "certificate validation error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := classifyError(tc.err, "https://sanitized.example/", "GET", 1)
			if result.Type != tc.expectedType {
				t.Errorf("type = %v, want %v", result.Type, tc.expectedType)
			}
			if result.Message != tc.expectedMsg {
				t.Errorf("message = %q, want %q", result.Message, tc.expectedMsg)
			}
		})
	}
}

// TestClassifyError_DoubleClassificationPrevention verifies that passing an
// already-classified *ClientError into classifyError returns a copy with
// updated fields, preventing shared-pointer mutation between retry attempts.
func TestClassifyError_DoubleClassificationPrevention(t *testing.T) {
	originalCause := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	original := &ClientError{
		Type:     ErrorTypeNetwork,
		Message:  "network operation failed",
		Cause:    originalCause,
		URL:      "https://example.com",
		Method:   "GET",
		Attempts: 1,
	}

	result := classifyError(original, "https://example.com/api", "POST", 3)

	// Must be a distinct pointer to prevent mutation of the original.
	if result == original {
		t.Fatal("Expected a new *ClientError copy, not the same pointer")
	}
	if result.Type != ErrorTypeNetwork {
		t.Errorf("Expected type %v, got %v", ErrorTypeNetwork, result.Type)
	}
	if result.Message != "network operation failed" {
		t.Errorf("Expected original message preserved, got %q", result.Message)
	}
	if result.URL != "https://example.com/api" {
		t.Errorf("Expected URL updated, got %q", result.URL)
	}
	if result.Method != "POST" {
		t.Errorf("Expected Method updated, got %q", result.Method)
	}
	if result.Attempts != 3 {
		t.Errorf("Expected Attempts updated to 3, got %d", result.Attempts)
	}
	if result.Cause != originalCause {
		t.Error("Expected Cause preserved")
	}
	// Verify original is unmutated.
	if original.URL != "https://example.com" {
		t.Errorf("Original was mutated: URL=%q", original.URL)
	}
	if original.Method != "GET" {
		t.Errorf("Original was mutated: Method=%q", original.Method)
	}
	if original.Attempts != 1 {
		t.Errorf("Original was mutated: Attempts=%d", original.Attempts)
	}
}

// TestClassifyError_UrlErrorWrappingRetryability verifies that errors classified
// through *url.Error unwrapping have correct retryability.
func TestClassifyError_UrlErrorWrappingRetryability(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantRetry bool
	}{
		{
			name:      "url.Error wrapping OpError with reset is retryable",
			err:       &url.Error{Op: "Get", URL: "https://example.com", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection reset by peer")}},
			wantRetry: true,
		},
		{
			name:      "url.Error wrapping OpError with refused is not retryable",
			err:       &url.Error{Op: "Get", URL: "https://example.com", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
			wantRetry: false,
		},
		{
			name:      "url.Error wrapping TLS error is not retryable",
			err:       &url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("tls: handshake failure")},
			wantRetry: false,
		},
		{
			name:      "url.Error wrapping certificate error is not retryable",
			err:       &url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("x509: certificate verify failed")},
			wantRetry: false,
		},
		{
			name:      "url.Error wrapping DNS timeout is retryable",
			err:       &url.Error{Op: "Get", URL: "https://example.com", Err: &net.DNSError{Name: "example.com", IsTimeout: true}},
			wantRetry: true,
		},
		{
			name:      "url.Error wrapping DNS permanent is not retryable",
			err:       &url.Error{Op: "Get", URL: "https://example.com", Err: &net.DNSError{Name: "example.com"}},
			wantRetry: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := classifyError(tt.err, "https://example.com", "GET", 1)
			if result == nil {
				t.Fatal("Expected non-nil result")
			}
			if result.IsRetryable() != tt.wantRetry {
				t.Errorf("IsRetryable() = %v, want %v (type=%v, msg=%q)", result.IsRetryable(), tt.wantRetry, result.Type, result.Message)
			}
		})
	}
}

// TestErrorHandling_TimeoutScenarios validates timeout behavior under various conditions.
func TestErrorHandling_TimeoutScenarios(t *testing.T) {
	tests := []struct {
		name          string
		serverDelay   time.Duration
		clientTimeout time.Duration
		expectTimeout bool
	}{
		{
			name:          "Request completes within timeout",
			serverDelay:   100 * time.Millisecond,
			clientTimeout: 1 * time.Second,
			expectTimeout: false,
		},
		{
			name:          "Request exceeds timeout",
			serverDelay:   2 * time.Second,
			clientTimeout: 500 * time.Millisecond,
			expectTimeout: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(tt.serverDelay)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("OK"))
			}))
			defer server.Close()

			config := &Config{
				Timeout: tt.clientTimeout,

				MaxRetries: 0, Connection: // Disable retry to test pure timeout
				connection.Config{AllowPrivateIPs: true},
			}

			client, err := NewClient(config)
			if err != nil {
				t.Fatalf("Failed to create client: %v", err)
			}
			defer func() { _ = client.Close() }()

			start := time.Now()
			ctx := context.Background()
			resp, err := client.Request(ctx, "GET", server.URL)
			duration := time.Since(start)

			if tt.expectTimeout {
				if err == nil {
					t.Error("Expected timeout error, got nil")
					if resp != nil {
						t.Logf("Unexpected response: %+v", resp)
					}
					return
				}

				var clientErr *ClientError
				if errors.As(err, &clientErr) {
					if clientErr.Type != ErrorTypeTimeout {
						t.Errorf("Expected timeout error, got %v", clientErr.Type)
					}
				}

				// Check if timeout occurred within reasonable time
				if duration > tt.clientTimeout+200*time.Millisecond {
					t.Errorf("Timeout took too long: %v (expected ~%v)", duration, tt.clientTimeout)
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error: %v", err)
					return
				}

				if resp == nil {
					t.Error("Expected response, got nil")
					return
				}

				if resp.StatusCode() != http.StatusOK {
					t.Errorf("Expected status 200, got %d", resp.StatusCode())
				}
			}
		})
	}
}

// TestIsRetryableSyscallError_WSAErrno verifies that Windows WSA error codes
// (returned by real networking functions) are recognized as retryable.
//
// On Go 1.25+ Windows, POSIX-style syscall.E* constants (e.g. ECONNREFUSED)
// use an APPLICATION_ERROR (1<<29) base offset that does not match the raw
// WSA* codes returned by Windows networking. This test ensures the raw WSA
// values are caught by the platform-specific retryableSyscallErrorsExt check.
func TestIsRetryableSyscallError_WSAErrno(t *testing.T) {
	// These raw WSA error codes are what Windows networking functions return.
	// They do not match syscall.ECONNREFUSED etc. on Go 1.25+ Windows.
	type wsaErrnoCase struct {
		name     string
		errno    uintptr // raw WSA code value
		retryabl bool
	}
	wsaErrnos := []wsaErrnoCase{
		// Non-retryable errno (folded from the retired coverage_test.go table).
		{"EINVAL is not retryable", uintptr(syscall.EINVAL), false},
	}
	// The raw WSA codes are only produced by Windows networking and are only
	// classified by the Windows-specific retryableSyscallErrorsExt; skip them
	// elsewhere so the suite stays green under -race on Linux containers.
	if runtime.GOOS == "windows" {
		wsaErrnos = append(wsaErrnos,
			wsaErrnoCase{"WSAECONNABORTED", 10053, true},
			wsaErrnoCase{"WSAECONNRESET", 10054, true},
			wsaErrnoCase{"WSAENETRESET", 10052, true},
			wsaErrnoCase{"WSAENOBUFS", 10055, true},
			wsaErrnoCase{"WSAETIMEDOUT", 10060, true},
			wsaErrnoCase{"WSAECONNREFUSED", 10061, true},
			wsaErrnoCase{"WSAENETUNREACH", 10051, true},
			wsaErrnoCase{"WSAEHOSTUNREACH", 10065, true},
		)
	}
	for _, tt := range wsaErrnos {
		t.Run(tt.name, func(t *testing.T) {
			errno := syscall.Errno(tt.errno)
			if got := isRetryableSyscallError(errno); got != tt.retryabl {
				t.Errorf("isRetryableSyscallError(Errno(%d)) = %v, want %v (WSA code %s)", tt.errno, got, tt.retryabl, tt.name)
			}
		})
	}
}

// TestContainsEOFToken pins the token-boundary semantics of the EOF retry
// heuristic: standalone "EOF" (as it surfaces in ": EOF" / "unexpected EOF")
// is retryable, while the same letters inside a hostname are not.
func TestContainsEOFToken(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{"EOF", true},
		{"read tcp 1.2.3.4:5->6.7.8.9:443: EOF", true},
		{"unexpected EOF", true},
		{"unexpected eof", true},
		{"UNEXPECTED EOF", true},
		{"EOFx", false}, // trailing alnum: not a token
		{"xEOF", false}, // leading alnum: not a token
		{"host exampleeof.com refused", false},
		{"host eof.example.com refused", true}, // '.' is a boundary
		{"", false},
		{"connection reset", false},
	}
	for _, tt := range cases {
		if got := containsEOFToken(tt.msg); got != tt.want {
			t.Errorf("containsEOFToken(%q) = %v, want %v", tt.msg, got, tt.want)
		}
	}
}

// TestProxyConnectionRefused_RealDial dials a dead port to produce a real
// connection-refused error, then verifies the full error chain (url.Error →
// proxyconnect OpError → "proxy connection failed" → dial OpError → syscall)
// is classified as retryable. This is the exact error path triggered when a
// proxy in a ProxyPool is unreachable.
func TestProxyConnectionRefused_RealDial(t *testing.T) {
	dialer := &net.Dialer{}
	_, err := dialer.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil {
		t.Skip("port 1 is open, cannot test connection-refused")
	}

	// Replicate the error wrapping chain from pool.go createDialer +
	// Go's http.Transport + http.Client:
	//   1. dialer wraps: fmt.Errorf("proxy connection failed: %w", dialErr)
	//   2. transport wraps: &net.OpError{Op: "proxyconnect", Err: wrapped}
	//   3. client wraps: &url.Error{Op: "Get", Err: proxyErr}
	wrapped := fmt.Errorf("proxy connection failed: %w", err)
	proxyErr := &net.OpError{Op: "proxyconnect", Net: "tcp", Err: wrapped}
	urlErr := &url.Error{Op: "Get", URL: "https://example.com", Err: proxyErr}

	clientErr := classifyError(urlErr, "", "", 0)
	if clientErr.Type != ErrorTypeNetwork {
		t.Fatalf("expected ErrorTypeNetwork, got %v", clientErr.Type)
	}
	if !clientErr.IsRetryable() {
		t.Fatal("proxy connection-refused should be retryable (enables proxy rotation on retry)")
	}

	// Also verify the retryEngine path used by executeWithRetry
	re := newRetryEngine(&Config{MaxRetries: 3})
	if !re.ShouldRetry(nil, urlErr, 0) {
		t.Fatal("retryEngine.ShouldRetry should return true for proxy connection-refused")
	}
}

// TestClassifyError_SanitizesURL pins the credential-redaction contract of the
// classification path: the raw URL never lands in ClientError.URL.
func TestClassifyError_SanitizesURL(t *testing.T) {
	raw := "https://user:secret@example.com/path?token=abc&page=2"
	ce := classifyError(errors.New("connection reset by peer"), raw, "GET", 2)

	if strings.Contains(ce.URL, "secret") || strings.Contains(ce.URL, "token=abc") {
		t.Errorf("ClientError.URL leaks credentials: %q", ce.URL)
	}
	if !strings.Contains(ce.URL, "example.com") {
		t.Errorf("ClientError.URL lost the host: %q", ce.URL)
	}
	if ce.Method != "GET" || ce.Attempts != 2 {
		t.Errorf("method/attempts not carried: %q/%d", ce.Method, ce.Attempts)
	}

	// Error() reuses the pre-sanitized URL without re-redacting, and must not
	// leak either.
	if strings.Contains(ce.Error(), "secret") {
		t.Errorf("Error() leaks credentials: %q", ce.Error())
	}
}

// TestClientError_IsRetryableDNSError_Causes covers the remaining branches of
// isRetryableDNSError: nil cause, non-DNSError cause, and a DNSError that is
// neither temporary nor a timeout must not be retryable.
func TestClientError_IsRetryableDNSError_Causes(t *testing.T) {
	tests := []struct {
		name string
		err  *ClientError
		want bool
	}{
		{
			name: "nil cause",
			err:  &ClientError{Type: ErrorTypeDNS},
		},
		{
			name: "non-DNSError cause",
			err:  &ClientError{Type: ErrorTypeDNS, Cause: errors.New("plain error")},
		},
		{
			name: "permanent DNSError",
			err: &ClientError{Type: ErrorTypeDNS, Cause: &net.DNSError{
				Err: "no such host", Name: "example.invalid",
			}},
		},
		{
			name: "temporary DNSError",
			err: &ClientError{Type: ErrorTypeDNS, Cause: &net.DNSError{
				Err: "i/o timeout", Name: "example.com", IsTemporary: true,
			}},
			want: true,
		},
		{
			name: "timeout DNSError",
			err: &ClientError{Type: ErrorTypeDNS, Cause: &net.DNSError{
				Err: "i/o timeout", Name: "example.com", IsTimeout: true,
			}},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.isRetryableDNSError(); got != tt.want {
				t.Errorf("isRetryableDNSError() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ============================================================================
// SEC-001 M-1: error chains must not leak sensitive query parameters
// ============================================================================

// net/http returns *url.Error whose message quotes the full request URL, query
// string included. ClientError.URL is sanitized, but Error() used to print the
// raw cause chain verbatim, re-exposing the sensitive values. The Cause itself
// must stay intact so errors.Is/As keep matching the original chain.
func TestClientError_CauseChainRedactsSensitiveQuery(t *testing.T) {
	raw := "http://host.invalid/api?token=SECRETVALUE123&x=1"
	inner := errors.New("dial tcp: lookup host.invalid: no such host")
	urlErr := &url.Error{Op: "Get", URL: raw, Err: inner}

	clientErr := classifyErrorWithSanitizedURL(urlErr, validation.SanitizeURL(raw), "GET", 1)
	msg := clientErr.Error()

	if strings.Contains(msg, "SECRETVALUE123") {
		t.Fatalf("error message leaks raw sensitive query value: %s", msg)
	}
	if !strings.Contains(msg, "token=[REDACTED]") {
		t.Fatalf("error message should carry the redacted URL, got: %s", msg)
	}
	// The Cause chain itself must remain untouched for errors.Is/As.
	if !errors.Is(clientErr, inner) {
		t.Fatal("errors.Is no longer matches the inner sentinel through the cause chain")
	}
	var ue *url.Error
	if !errors.As(clientErr, &ue) {
		t.Fatal("errors.As no longer finds *url.Error in the cause chain")
	}
	if ue.URL != raw {
		t.Fatalf("cause *url.Error was mutated: %q", ue.URL)
	}
}

// The same leak through a wrapped *url.Error: the redaction must preserve the
// outer wrapper's text while scrubbing the embedded URL.
func TestClientError_CauseChainRedactsWrappedURLError(t *testing.T) {
	raw := "https://host.invalid/download?api_key=TOPSECRET&z=1"
	urlErr := &url.Error{Op: "Post", URL: raw, Err: errors.New("connection refused")}
	wrapped := fmt.Errorf("attempt setup: %w", urlErr)

	clientErr := classifyErrorWithSanitizedURL(wrapped, validation.SanitizeURL(raw), "POST", 2)
	msg := clientErr.Error()

	if strings.Contains(msg, "TOPSECRET") {
		t.Fatalf("wrapped error message leaks raw sensitive query value: %s", msg)
	}
	if !strings.Contains(msg, "api_key=[REDACTED]") {
		t.Fatalf("error message should carry the redacted URL, got: %s", msg)
	}
	if !strings.Contains(msg, "attempt setup:") {
		t.Fatalf("redaction dropped the outer wrapper text: %s", msg)
	}
}

// A URL with nothing sensitive keeps the verbatim cause text (no behavior
// change for the common case).
func TestClientError_CauseChainPlainURLUnchanged(t *testing.T) {
	raw := "http://host.invalid/api"
	urlErr := &url.Error{Op: "Get", URL: raw, Err: errors.New("connection refused")}

	clientErr := classifyErrorWithSanitizedURL(urlErr, raw, "GET", 1)
	msg := clientErr.Error()

	if !strings.Contains(msg, `Get "http://host.invalid/api": connection refused`) {
		t.Fatalf("plain cause text should print verbatim, got: %s", msg)
	}
}

// url.Parse errors quote the raw URL inside the message; redactURLInError must
// scrub it. Parse failures are what requestProcessor.Build sees when URL
// validation is disabled. The invalid escape sits in the path (url.Parse does
// not validate escapes in the query string), so the parse error quotes the
// full URL including the sensitive parameter.
func TestRedactURLInError_ParseErrorsQuoteRawURL(t *testing.T) {
	// Built via Sprintf so staticcheck (SA1007) cannot const-fold the
	// value; the %zz in the path is deliberate — it forces a parse error.
	raw := fmt.Sprintf("http://host.invalid/ap%%zzi?token=%s", "SECRETVALUE")
	_, parseErr := url.Parse(raw)
	if parseErr == nil {
		t.Fatal("expected url.Parse to reject the URL")
	}

	if red := redactURLInError(parseErr, raw).Error(); strings.Contains(red, "SECRETVALUE") || !strings.Contains(red, "token=[REDACTED]") {
		t.Fatalf("parse error not redacted: %s", red)
	}
}

// ============================================================================
// ERROR REDACTION (from the former errors_redaction_test.go)
// ============================================================================

// TestClientErrorQuotedURLRedaction pins the engine-side %q redaction path
// (SEC-001 M-1): net/url renders *url.Error with %q, so a URL whose sensitive
// query value contains a character %q escapes (", \, control chars) reaches
// the cause text in ESCAPED form. Before the quoted form was matched,
// redactedCauseMessage's substring check missed it and ClientError.Error()
// printed the raw cause with the sensitive value fully readable (escaped, but
// readable).
func TestClientErrorQuotedURLRedaction(t *testing.T) {
	const rawURL = `https://host/p?token=a"b`
	// Exactly how net/http surfaces a transport failure: *url.Error quotes the
	// URL with %q — strconv.Quote semantics.
	cause := &url.Error{Op: "Get", URL: rawURL, Err: errors.New("dial tcp: connection refused")}

	clientErr := classifyErrorWithSanitizedURL(cause, validation.SanitizeURL(rawURL), "GET", 1)
	msg := clientErr.Error()

	for _, leak := range []string{`a"b`, `a\"b`} {
		if strings.Contains(msg, leak) {
			t.Errorf("ClientError.Error() leaks the sensitive value: %q", msg)
		}
	}
	if !strings.Contains(msg, "[REDACTED]") {
		t.Errorf("ClientError.Error() should carry the redacted form, got: %q", msg)
	}
}

// TestClientErrorQuotedURLRedactionUserinfo extends the same guarantee to
// userinfo credentials: the sanitized URL field and the redacted cause must
// agree — neither may carry the password.
func TestClientErrorQuotedURLRedactionUserinfo(t *testing.T) {
	const rawURL = `https://user:se"cret@host/p`
	cause := &url.Error{Op: "Get", URL: rawURL, Err: errors.New("connection refused")}

	clientErr := classifyErrorWithSanitizedURL(cause, validation.SanitizeURL(rawURL), "GET", 1)
	msg := clientErr.Error()

	for _, leak := range []string{`se"cret`, `se\"cret`} {
		if strings.Contains(msg, leak) {
			t.Errorf("ClientError.Error() leaks the password: %q", msg)
		}
	}
}

// TestNewValidationClientError pins the unified pre-dispatch error surface:
// validation type (never retryable), redacted URL and cause rendering, and
// errors.Is reachability into the cause chain.
func TestNewValidationClientError(t *testing.T) {
	cause := fmt.Errorf("bad option value")
	err := NewValidationClientError("failed to apply request option", cause, "https://user:secret@example.com/path?token=hunter2", "GET")

	if err.Type != ErrorTypeValidation {
		t.Errorf("Type = %v, want ErrorTypeValidation", err.Type)
	}
	if err.IsRetryable() {
		t.Error("validation errors must not be retryable")
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is must reach the cause through Unwrap")
	}
	msg := err.Error()
	if !strings.Contains(msg, "GET https://***:***@example.com/path") {
		t.Errorf("Error() should prefix method + redacted URL, got: %s", msg)
	}
	if strings.Contains(msg, "user:secret") || strings.Contains(msg, "hunter2") {
		t.Errorf("Error() leaked credentials or query token: %s", msg)
	}
	if !strings.Contains(msg, "failed to apply request option") || !strings.Contains(msg, "bad option value") {
		t.Errorf("Error() should carry message + cause, got: %s", msg)
	}
}

// TestNewRetryExhaustedError_CauseMessageArms pins the causeMsg flattening
// switch: a pre-flattened causeMsg wins, a Cause chain is rendered next, and
// a bare message is the default — so the exhaustion wrapper's Error() always
// carries the last attempt's diagnostic.
func TestNewRetryExhaustedError_CauseMessageArms(t *testing.T) {
	t.Run("pre-flattened causeMsg wins", func(t *testing.T) {
		last := &ClientError{Message: "outer", causeMsg: "inner redacted text"}
		got := newRetryExhaustedError(last, 2)
		if got.causeMsg != "inner redacted text" {
			t.Errorf("causeMsg = %q, want the pre-flattened value", got.causeMsg)
		}
	})

	t.Run("Cause chain rendered when causeMsg empty", func(t *testing.T) {
		last := &ClientError{Message: "outer", Cause: errors.New("dial: refused")}
		got := newRetryExhaustedError(last, 2)
		if got.causeMsg != "dial: refused" {
			t.Errorf("causeMsg = %q, want the cause's text", got.causeMsg)
		}
	})

	t.Run("bare message default", func(t *testing.T) {
		last := &ClientError{Message: "just the message"}
		got := newRetryExhaustedError(last, 2)
		if got.causeMsg != "just the message" {
			t.Errorf("causeMsg = %q, want the message default", got.causeMsg)
		}
	})
}
