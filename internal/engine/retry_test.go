package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/types"

	"github.com/cybergodev/httpc/internal/connection"
)

// ============================================================================
// RETRY ENGINE UNIT TESTS
// ============================================================================

// TestRetryEngine_GetDelay_Int64Overflow verifies that an extreme-but-valid
// configuration (RetryDelay=30m, BackoffFactor=10, attempt>=7 grows the
// product past int64's range) never produces a negative or uncapped delay.
// Before the clamp, the out-of-range float64→Duration conversion yielded
// minInt64, which slipped past the MaxRetryDelay cap and made retries fire
// immediately instead of backing off.
func TestRetryEngine_GetDelay_Int64Overflow(t *testing.T) {
	const maxDelay = 30 * time.Second
	re := newRetryEngine(&Config{
		RetryDelay:    30 * time.Minute, // public validation ceiling (maxTimeout)
		BackoffFactor: 10.0,             // public validation ceiling (maxBackoffFactor)
		MaxRetryDelay: maxDelay,
		Jitter:        false, // deterministic assertions
	})

	// attempt 9 is the highest index the retry loop can request (MaxRetries
	// is validated to at most 10, and sleep uses attempt < MaxRetries).
	for attempt := 0; attempt <= 9; attempt++ {
		d := re.calculateExponentialDelay(attempt)
		if d < 0 {
			t.Errorf("attempt %d: negative delay %v — int64 overflow not clamped", attempt, d)
		}
		if d > maxDelay {
			t.Errorf("attempt %d: delay %v exceeds MaxRetryDelay %v", attempt, d, maxDelay)
		}
	}
}

// TestRetryEngine_NewAndMaxRetries consolidates the former constructor and
// accessor echo tests (TestRetryEngine_New, TestRetryEngine_MaxRetries) into
// one table.
func TestRetryEngine_NewAndMaxRetries(t *testing.T) {
	tests := []struct {
		name       string
		maxRetries int
	}{
		{"constructor keeps config, MaxRetries 3", 3},
		{"constructor keeps config, MaxRetries 5", 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				MaxRetries:    tt.maxRetries,
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
			}

			engine := newRetryEngine(config)

			if engine == nil {
				t.Fatal("Expected non-nil retry engine")
			}

			if engine.config != config {
				t.Error("Config should be set")
			}

			if engine.MaxRetries() != tt.maxRetries {
				t.Errorf("Expected MaxRetries %d, got %d", tt.maxRetries, engine.MaxRetries())
			}
		})
	}
}

func TestRetryEngine_ShouldRetry_MaxAttemptsExceeded(t *testing.T) {
	config := &Config{
		MaxRetries: 3,
	}

	engine := newRetryEngine(config)

	// Attempt 3 (0-indexed, so this is the 4th attempt)
	shouldRetry := engine.ShouldRetry(nil, errors.New("network error"), 3)

	if shouldRetry {
		t.Error("Should not retry when max attempts exceeded")
	}
}

// TestRetryEngine_ShouldRetry_Boundaries pins the policy contract at the
// attempt-budget edge: the engine's ShouldRetry is attempt-agnostic on the
// response path (it reports whether the STATUS is retryable; the caller in
// executeWithRetry enforces the budget via attempt < maxRetries), and a
// nil-response/nil-error consultation is never retryable.
func TestRetryEngine_ShouldRetry_Boundaries(t *testing.T) {
	engine := newRetryEngine(&Config{MaxRetries: 2})

	resp := &Response{}
	resp.SetStatusCode(http.StatusServiceUnavailable)

	t.Run("response path at attempt == MaxRetries still reports retryable", func(t *testing.T) {
		if !engine.ShouldRetry(resp, nil, 2) {
			t.Error("policy must stay attempt-agnostic; the caller enforces the budget")
		}
	})

	t.Run("nil response and nil error is not retryable", func(t *testing.T) {
		if engine.ShouldRetry(nil, nil, 0) {
			t.Error("nil/nil consultation must not be retryable")
		}
	})
}

func TestRetryEngine_ShouldRetry(t *testing.T) {
	config := &Config{
		MaxRetries: 3,
	}

	engine := newRetryEngine(config)

	t.Run("NetworkErrors", func(t *testing.T) {
		// OpError/DNSError/context rows were removed: ShouldRetry(nil, err, n)
		// delegates to isRetryableError, whose full classification table lives
		// in TestRetryEngine_IsRetryableError. One delegation row remains.
		tests := []struct {
			name     string
			err      error
			expected bool
		}{
			{
				name:     "Context canceled is not retryable (delegates to isRetryableError)",
				err:      context.Canceled,
				expected: false,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				result := engine.ShouldRetry(nil, tt.err, 0)
				if result != tt.expected {
					t.Errorf("Expected %v, got %v for error: %v", tt.expected, result, tt.err)
				}
			})
		}
	})

	t.Run("StatusCodes", func(t *testing.T) {
		tests := []struct {
			name       string
			statusCode int
			expected   bool
		}{
			{
				name:       "408 Request Timeout is retryable",
				statusCode: http.StatusRequestTimeout,
				expected:   true,
			},
			{
				name:       "429 Too Many Requests is retryable",
				statusCode: http.StatusTooManyRequests,
				expected:   true,
			},
			{
				name:       "500 Internal Server Error is retryable",
				statusCode: http.StatusInternalServerError,
				expected:   true,
			},
			{
				name:       "502 Bad Gateway is retryable",
				statusCode: http.StatusBadGateway,
				expected:   true,
			},
			{
				name:       "503 Service Unavailable is retryable",
				statusCode: http.StatusServiceUnavailable,
				expected:   true,
			},
			{
				name:       "504 Gateway Timeout is retryable",
				statusCode: http.StatusGatewayTimeout,
				expected:   true,
			},
			{
				name:       "200 OK is not retryable",
				statusCode: http.StatusOK,
				expected:   false,
			},
			{
				name:       "400 Bad Request is not retryable",
				statusCode: http.StatusBadRequest,
				expected:   false,
			},
			{
				name:       "404 Not Found is not retryable",
				statusCode: http.StatusNotFound,
				expected:   false,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				resp := &Response{}
				resp.SetStatusCode(tt.statusCode)

				result := engine.ShouldRetry(resp, nil, 0)
				if result != tt.expected {
					t.Errorf("Expected %v, got %v", tt.expected, result)
				}
			})
		}
	})
}

// TestRetryEngine_ExtraRetryableStatusCodes verifies that status codes supplied
// via ExtraRetryableStatusCodes (e.g. 403 for proxy rotation) are treated as
// retryable while codes outside both the built-in and extra sets are not.
func TestRetryEngine_ExtraRetryableStatusCodes(t *testing.T) {
	config := &Config{
		MaxRetries:                3,
		ExtraRetryableStatusCodes: []int{403},
	}
	engine := newRetryEngine(config)

	tests := []struct {
		name       string
		statusCode int
		expected   bool
	}{
		{"403 extra-retryable", 403, true},
		{"429 built-in retryable", 429, true},
		{"200 not retryable", 200, false},
		{"404 not retryable", 404, false},
		{"500 built-in retryable", 500, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &Response{}
			resp.SetStatusCode(tt.statusCode)
			result := engine.ShouldRetry(resp, nil, 0)
			if result != tt.expected {
				t.Errorf("status %d: expected retryable=%v, got %v", tt.statusCode, tt.expected, result)
			}
		})
	}
}

// TestRetryEngine_GetDelay_ExponentialBackoff was removed: its exact-value
// rows for attempts 0-3 are rows of TestRetryEngine_GetDelay_TableDriven.

func TestRetryEngine_GetDelay_WithJitter(t *testing.T) {
	config := &Config{
		RetryDelay:    100 * time.Millisecond,
		BackoffFactor: 2.0,
		Jitter:        true,
	}

	engine := newRetryEngine(config)

	// With jitter, delays should vary
	delays := make([]time.Duration, 10)
	for i := 0; i < 10; i++ {
		delays[i] = engine.GetDelay(1)
	}

	// Check that we have some variation (not all delays are the same)
	allSame := true
	firstDelay := delays[0]
	for _, delay := range delays[1:] {
		if delay != firstDelay {
			allSame = false
			break
		}
	}

	if allSame {
		t.Error("Expected variation in delays with jitter enabled")
	}

	// All delays should be within reasonable bounds (±10% jitter)
	baseDelay := 200 * time.Millisecond      // 100ms * 2^1
	minDelay := baseDelay - (baseDelay / 10) // -10%
	maxDelay := baseDelay + (baseDelay / 10) // +10%

	for i, delay := range delays {
		if delay < minDelay || delay > maxDelay {
			t.Errorf("Delay %d out of expected range: %v (expected %v to %v)",
				i, delay, minDelay, maxDelay)
		}
	}
}

// TestRetryEngine_GetDelay_TableDriven consolidates MaxRetryDelay and DefaultValues
// into a single table-driven test.
func TestRetryEngine_GetDelay_TableDriven(t *testing.T) {
	tests := []struct {
		name          string
		config        *Config
		attempt       int
		expectedDelay time.Duration
		expectedMax   time.Duration
		checkMax      bool // if true, verify delay <= expectedMax instead of exact match
	}{
		{
			name: "exponential attempt 0 = base delay",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
				Jitter:        false,
			},
			attempt:       0,
			expectedDelay: 100 * time.Millisecond,
		},
		{
			name: "exponential attempt 1 = base * 2",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
				Jitter:        false,
			},
			attempt:       1,
			expectedDelay: 200 * time.Millisecond,
		},
		{
			name: "exponential attempt 2 = base * 4",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
				Jitter:        false,
			},
			attempt:       2,
			expectedDelay: 400 * time.Millisecond,
		},
		{
			name: "exponential attempt 3 = base * 8",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
				Jitter:        false,
			},
			attempt:       3,
			expectedDelay: 800 * time.Millisecond,
		},
		{
			name: "MaxRetryDelay caps exponential growth",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
				MaxRetryDelay: 500 * time.Millisecond,
				Jitter:        false,
			},
			attempt:       3,
			expectedDelay: 500 * time.Millisecond,
		},
		{
			name: "Zero RetryDelay uses default 1s",
			config: &Config{
				RetryDelay:    0,
				BackoffFactor: 2.0,
				Jitter:        false,
			},
			attempt:       0,
			expectedDelay: 1 * time.Second,
		},
		{
			name: "Zero BackoffFactor uses default 2.0",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 0,
				Jitter:        false,
			},
			attempt:       1,
			expectedDelay: 200 * time.Millisecond,
		},
		{
			name: "Normal exponential at attempt 0",
			config: &Config{
				RetryDelay:    200 * time.Millisecond,
				BackoffFactor: 3.0,
				Jitter:        false,
			},
			attempt:       0,
			expectedDelay: 200 * time.Millisecond,
		},
		{
			name: "Normal exponential at attempt 2",
			config: &Config{
				RetryDelay:    100 * time.Millisecond,
				BackoffFactor: 2.0,
				Jitter:        false,
			},
			attempt:       2,
			expectedDelay: 400 * time.Millisecond,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := newRetryEngine(tt.config)
			delay := engine.GetDelay(tt.attempt)

			if tt.checkMax {
				if delay > tt.expectedMax {
					t.Errorf("Expected delay <= %v, got %v", tt.expectedMax, delay)
				}
			} else {
				if delay != tt.expectedDelay {
					t.Errorf("Expected delay %v, got %v", tt.expectedDelay, delay)
				}
			}
		})
	}
}

func TestRetryEngine_IsRetryableError(t *testing.T) {
	config := &Config{
		MaxRetries: 3,
	}

	engine := newRetryEngine(config)

	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "Context canceled",
			err:      context.Canceled,
			expected: false,
		},
		{
			name:     "Context deadline exceeded",
			err:      context.DeadlineExceeded,
			expected: false,
		},
		{
			name:     "Context canceled in message",
			err:      errors.New("context canceled"),
			expected: false,
		},
		{
			name:     "Request context canceled",
			err:      errors.New("request context canceled"),
			expected: false,
		},
		{
			name: "OpError without context (not temporary)",
			err: &net.OpError{
				Op:   "dial",
				Net:  "tcp",
				Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80},
				Err:  errors.New("connection refused"),
			},
			expected: false, // OpError.Temporary() returns false by default
		},
		{
			name: "OpError with context",
			err: &net.OpError{
				Op:   "dial",
				Net:  "tcp",
				Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80},
				Err:  errors.New("context deadline exceeded"),
			},
			expected: false,
		},
		{
			name: "DNSError temporary",
			err: &net.DNSError{
				Err:         "no such host",
				Name:        "example.com",
				Server:      "8.8.8.8",
				IsTimeout:   false,
				IsTemporary: true, // Set to true to make it retryable
			},
			expected: true,
		},
		{
			name: "DNSError not temporary",
			err: &net.DNSError{
				Err:         "no such host",
				Name:        "example.com",
				Server:      "8.8.8.8",
				IsTimeout:   false,
				IsTemporary: false,
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := engine.isRetryableError(tt.err)
			if result != tt.expected {
				t.Errorf("Expected %v, got %v for error: %v", tt.expected, result, tt.err)
			}
		})
	}
}

// Note: mockNetError is defined in helpers_test.go and shared across test files

func TestRetryEngine_GetJitter(t *testing.T) {
	t.Run("Random jitter within bounds", func(t *testing.T) {
		config := &Config{}
		engine := newRetryEngine(config)

		maxJitter := 100 * time.Millisecond

		// Test multiple times to ensure randomness
		for i := 0; i < 10; i++ {
			jitter := engine.getJitter(maxJitter)

			if jitter < 0 {
				t.Errorf("Jitter should not be negative, got %v", jitter)
			}

			if jitter > maxJitter {
				t.Errorf("Jitter should not exceed max, got %v (max: %v)", jitter, maxJitter)
			}
		}
	})

	t.Run("Zero max returns zero", func(t *testing.T) {
		config := &Config{}
		engine := newRetryEngine(config)

		jitter := engine.getJitter(0)

		if jitter != 0 {
			t.Errorf("Expected 0 jitter for 0 maxJitter, got %v", jitter)
		}
	})
}

// ============================================================================
// PARSE RETRY-AFTER HEADER TESTS
// ============================================================================

func TestParseRetryAfterHeader(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		expectDelay time.Duration
		expectMin   time.Duration // For time-based tests (future dates)
	}{
		// --- Basic header cases ---
		{
			name:        "Nil headers",
			headers:     nil,
			expectDelay: 0,
		},
		{
			name:        "Empty headers",
			headers:     http.Header{},
			expectDelay: 0,
		},
		{
			name:        "No Retry-After header",
			headers:     http.Header{"Content-Type": {"application/json"}},
			expectDelay: 0,
		},
		// --- Delta-seconds format ---
		{
			name:        "Delta-seconds format",
			headers:     http.Header{"Retry-After": {"30"}},
			expectDelay: 30 * time.Second,
		},
		{
			name:        "Delta-seconds zero",
			headers:     http.Header{"Retry-After": {"0"}},
			expectDelay: 0,
		},
		{
			name:        "Delta-seconds negative-like string",
			headers:     http.Header{"Retry-After": {"-1"}},
			expectDelay: 0, // strconv.Atoi fails on negative in this implementation
		},
		{
			name:        "Delta-seconds large value capped at 60s",
			headers:     http.Header{"Retry-After": {"3600"}},
			expectDelay: 60 * time.Second,
		},
		{
			name:        "Invalid number format",
			headers:     http.Header{"Retry-After": {"abc"}},
			expectDelay: 0,
		},
		{
			name:        "Invalid date format",
			headers:     http.Header{"Retry-After": {"Not-A-Date"}},
			expectDelay: 0,
		},
		{
			name:        "Empty header value",
			headers:     http.Header{"Retry-After": {""}},
			expectDelay: 0,
		},
		{
			name:        "Multiple values uses first",
			headers:     http.Header{"Retry-After": {"30", "60"}},
			expectDelay: 30 * time.Second,
		},
		// --- Edge cases ---
		{
			name:        "Whitespace in value",
			headers:     http.Header{"Retry-After": {" 30 "}},
			expectDelay: 0, // strconv.Atoi does NOT trim whitespace, so this should fail and return 0
		},
		{
			name:        "Float value falls back to date parsing",
			headers:     http.Header{"Retry-After": {"30.5"}},
			expectDelay: 0, // Float should fail both integer and date parsing
		},
		{
			name:        "Very large seconds value capped at 60s",
			headers:     http.Header{"Retry-After": {"86400"}}, // 24 hours
			expectDelay: 60 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			delay := parseRetryAfterHeader(tt.headers)

			if tt.expectMin > 0 {
				// For time-based expectations, check minimum
				if delay < tt.expectMin {
					t.Errorf("Expected delay >= %v, got %v", tt.expectMin, delay)
				}
			} else {
				if delay != tt.expectDelay {
					t.Errorf("Expected delay %v, got %v", tt.expectDelay, delay)
				}
			}
		})
	}

	// --- HTTP date format tests (time-dependent, cannot use static table) ---
	t.Run("HTTP date format", func(t *testing.T) {
		t.Run("Future date returns positive delay", func(t *testing.T) {
			// Create a date 30 seconds in the future
			futureTime := time.Now().Add(30 * time.Second).UTC()
			httpDate := futureTime.Format(time.RFC1123)

			headers := http.Header{"Retry-After": {httpDate}}
			delay := parseRetryAfterHeader(headers)

			// Should be approximately 30 seconds (allow some tolerance for test execution)
			if delay < 25*time.Second || delay > 35*time.Second {
				t.Errorf("Expected delay around 30s, got %v", delay)
			}
		})

		t.Run("Past date returns zero", func(t *testing.T) {
			// Create a date in the past
			pastTime := time.Now().Add(-30 * time.Second).UTC()
			httpDate := pastTime.Format(time.RFC1123)

			headers := http.Header{"Retry-After": {httpDate}}
			delay := parseRetryAfterHeader(headers)

			if delay != 0 {
				t.Errorf("Expected 0 delay for past date, got %v", delay)
			}
		})

		t.Run("Current time returns zero or very small delay", func(t *testing.T) {
			// Create a date at current time
			now := time.Now().UTC()
			httpDate := now.Format(time.RFC1123)

			headers := http.Header{"Retry-After": {httpDate}}
			delay := parseRetryAfterHeader(headers)

			// Should be very small (0 or close to it)
			if delay > 5*time.Second {
				t.Errorf("Expected very small delay for current time, got %v", delay)
			}
		})

		// RFC1123Z date format test
		t.Run("RFC1123Z date format", func(t *testing.T) {
			futureTime := time.Now().Add(30 * time.Second).UTC()
			httpDate := futureTime.Format(time.RFC1123Z)

			headers := http.Header{"Retry-After": {httpDate}}
			delay := parseRetryAfterHeader(headers)

			if delay < 25*time.Second || delay > 35*time.Second {
				t.Errorf("Expected delay around 30s for RFC1123Z, got %v", delay)
			}
		})

		// Cap branches: a future date beyond maxRetryAfterDelay (60s) must be
		// capped at exactly 60s in both supported date formats
		// (retry.go:89-91 RFC1123, :99-101 RFC1123Z).
		t.Run("RFC1123 future date capped at 60s", func(t *testing.T) {
			farFuture := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC1123)
			delay := parseRetryAfterHeader(http.Header{"Retry-After": {farFuture}})
			if delay != 60*time.Second {
				t.Errorf("RFC1123 far-future date: expected 60s cap, got %v", delay)
			}
		})

		t.Run("RFC1123Z future date capped at 60s", func(t *testing.T) {
			farFuture := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC1123Z)
			delay := parseRetryAfterHeader(http.Header{"Retry-After": {farFuture}})
			if delay != 60*time.Second {
				t.Errorf("RFC1123Z far-future date: expected 60s cap, got %v", delay)
			}
		})
	})
}

func TestRetryEngine_GetDelayWithResponse(t *testing.T) {
	config := &Config{
		RetryDelay:    100 * time.Millisecond,
		BackoffFactor: 2.0,
		Jitter:        false,
	}

	engine := newRetryEngine(config)

	t.Run("Uses Retry-After header when present", func(t *testing.T) {
		resp := &Response{}
		resp.SetHeaders(http.Header{"Retry-After": {"50"}})

		delay := engine.GetDelayWithResponse(0, resp)

		if delay != 50*time.Second {
			t.Errorf("Expected 50s delay from Retry-After, got %v", delay)
		}
	})

	t.Run("Falls back to exponential backoff when no header", func(t *testing.T) {
		resp := &Response{}
		resp.SetHeaders(http.Header{})

		delay := engine.GetDelayWithResponse(0, resp)

		if delay != 100*time.Millisecond {
			t.Errorf("Expected 100ms exponential delay, got %v", delay)
		}
	})

	t.Run("Nil response uses exponential backoff", func(t *testing.T) {
		delay := engine.GetDelayWithResponse(1, nil)

		if delay != 200*time.Millisecond {
			t.Errorf("Expected 200ms exponential delay, got %v", delay)
		}
	})
}

// retryableTimeoutErr is a minimal net.Error used to drive the retry loop:
// classifyError maps a net.Error with Timeout()==true to ErrorTypeTimeout,
// which IsRetryable() reports as retryable. fmt.Errorf("connection refused")
// (used elsewhere) classifies as ErrorTypeNetwork and is NOT retried, so a
// custom net.Error is required to genuinely exercise the error-retry path.
type retryableTimeoutErr struct{}

func (retryableTimeoutErr) Error() string   { return "network timeout occurred" }
func (retryableTimeoutErr) Timeout() bool   { return true }
func (retryableTimeoutErr) Temporary() bool { return true }

// TestExecuteWithRetry_RetryableErrorExhaustsRetries covers the budget-
// exhausted branch of executeWithRetry: a retryable error is re-attempted
// until MaxRetries is exhausted. Asserts two transport calls (1 + 1 retry),
// that the terminal error is a *ClientError typed ErrorTypeRetryExhausted
// with Attempts==2, and that the LAST attempt's classified error (Timeout)
// stays reachable via Unwrap.
func TestExecuteWithRetry_RetryableErrorExhaustsRetries(t *testing.T) {
	mock := newMockTransport(200, "should not be reached")
	mock.SetError(retryableTimeoutErr{}) // always fails, but is retryable

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    1,
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(config, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Request(backgroundCtx, "GET", "https://example.com")
	if err == nil {
		t.Fatal("expected error after retries exhausted, got nil")
	}
	if got := mock.GetCallCount(); got != 2 {
		t.Errorf("expected 2 transport calls (1 + 1 retry), got %d", got)
	}
	var clientErr *ClientError
	if !errors.As(err, &clientErr) {
		t.Fatalf("expected *ClientError, got %T: %v", err, err)
	}
	if clientErr.Type != ErrorTypeRetryExhausted {
		t.Errorf("expected Type=ErrorTypeRetryExhausted, got %v", clientErr.Type)
	}
	if clientErr.Attempts != 2 {
		t.Errorf("expected Attempts=2, got %d", clientErr.Attempts)
	}
	if clientErr.IsRetryable() {
		t.Error("exhausted error must not report IsRetryable()=true")
	}
	// The wrapper's message and the last attempt's diagnostic must both be
	// present, with a single "(attempt N)" suffix.
	msg := err.Error()
	if !strings.Contains(msg, "retry budget exhausted") {
		t.Errorf("error message missing exhaustion text: %q", msg)
	}
	if !strings.Contains(msg, "network timeout occurred") {
		t.Errorf("error message missing last attempt's cause: %q", msg)
	}
	if strings.Count(msg, "(attempt ") != 1 {
		t.Errorf("error message should carry exactly one attempt suffix: %q", msg)
	}
	// errors.As matches the exhaustion wrapper (first *ClientError in the
	// chain); the last attempt's classified error is one Unwrap deeper.
	inner, ok := errors.Unwrap(err).(*ClientError)
	if !ok {
		t.Fatalf("expected wrapped *ClientError cause, got %T", errors.Unwrap(err))
	}
	if inner.Type != ErrorTypeTimeout {
		t.Errorf("expected inner Type=ErrorTypeTimeout, got %v", inner.Type)
	}
}

// TestExecuteWithRetry_BodyBufferedForRetry covers the io.Reader body-buffering
// path (client.go:641-693): a streaming (io.Reader) body is read into a []byte
// once so every retry attempt re-sends the full payload instead of an exhausted
// reader. Driven by a custom RequestOption that sets the body as a reader, with
// a retryable error forcing the loop to iterate.
func TestExecuteWithRetry_BodyBufferedForRetry(t *testing.T) {
	mock := newMockTransport(200, "should not be reached")
	mock.SetError(retryableTimeoutErr{}) // retryable → buffer-then-retry path

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    1,
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0",
		// The body under test rides a POST; the retry loop (and thus the
		// io.Reader buffering branch) only engages for it when non-idempotent
		// retries are explicitly enabled.
		RetryNonIdempotent: true, Connection: connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(config, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Custom option sets the body as an io.Reader, triggering the buffering
	// branch in executeWithRetry.
	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(strings.NewReader("payload-that-must-be-buffered-for-retry"))
		return nil
	}

	_, err = client.Request(backgroundCtx, "POST", "https://example.com", bodyOption)
	if err == nil {
		t.Fatal("expected error after retries exhausted, got nil")
	}
	if got := mock.GetCallCount(); got != 2 {
		t.Errorf("expected 2 transport calls (buffered body retried), got %d", got)
	}
}

// TestSleepWithContext covers the three control-flow branches of
// sleepWithContext: nil context (time.Sleep), timer-fires, and
// context-cancelled-during-sleep. sleepWithContext touches no client state, so
// a zero-value *Client is sufficient and avoids constructing a full transport
// stack.
func TestSleepWithContext(t *testing.T) {
	c := &Client{}

	t.Run("nil context sleeps and returns nil", func(t *testing.T) {
		start := time.Now()
		//nolint:staticcheck // SA1012: nil ctx is deliberate — covers sleepWithContext's nil branch
		if err := c.sleepWithContext(nil, 5*time.Millisecond); err != nil {
			t.Errorf("nil context should return nil, got %v", err)
		}
		if elapsed := time.Since(start); elapsed < 4*time.Millisecond {
			t.Errorf("expected to actually sleep ~5ms, slept %v", elapsed)
		}
	})

	t.Run("timer fires returns nil", func(t *testing.T) {
		if err := c.sleepWithContext(context.Background(), 5*time.Millisecond); err != nil {
			t.Errorf("expected nil when timer fires, got %v", err)
		}
	})

	t.Run("context cancelled during sleep", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(2 * time.Millisecond)
			cancel()
		}()

		start := time.Now()
		err := c.sleepWithContext(ctx, 5*time.Second)
		elapsed := time.Since(start)

		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected context.Canceled, got %v", err)
		}
		if elapsed > 1*time.Second {
			t.Errorf("sleep should return promptly on cancel, took %v", elapsed)
		}
	})

	// Sleeps and timer Stop are now managed by the stdlib (Go 1.23+); these
	// tight cancel/sleep races exercise the select branch under -race and guard
	// against regressions to the timer handling.
	t.Run("cancel races timer", func(t *testing.T) {
		for i := 0; i < 50; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				time.Sleep(time.Millisecond)
				cancel()
			}()
			_ = c.sleepWithContext(ctx, 2*time.Millisecond)
		}
	})
}

// TestExecuteWithRetry_BodyBufferReadError covers the error branch of the
// retry-body buffering (client.go: a body io.Reader that fails mid-read must
// surface a "buffer request body failed" error instead of being silently
// retried with an empty or partial body).
func TestExecuteWithRetry_BodyBufferReadError(t *testing.T) {
	mock := newMockTransport(200, "never reached")

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    1,
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(config, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(errBodyReader{})
		return nil
	}

	_, err = client.Request(backgroundCtx, "GET", "https://example.com", bodyOption)
	if err == nil {
		t.Fatal("expected buffer error, got nil")
	}
	if !strings.Contains(err.Error(), "buffer request body failed") {
		t.Errorf("error should mention body buffering failure, got: %v", err)
	}
	if got := mock.GetCallCount(); got != 0 {
		t.Errorf("transport calls = %d, want 0 (fail before first attempt)", got)
	}
}

// errBodyReader fails every Read, to drive the retry-body buffering error path.
type errBodyReader struct{}

func (errBodyReader) Read([]byte) (int, error) { return 0, errors.New("body stream broken") }

// countingReadCloser is shared with response_processor_test.go (single
// definition there).

// TestExecuteWithRetry_BufferedBodyClosesOriginalReader pins the M2
// regression: once the retry loop buffers an io.Reader body, the original
// reader must be closed — on the non-retry path net/http owns and closes the
// request body, so buffering without closing leaked one handle per request
// (e.g. an *os.File via WithBody) until the GC finalizer ran.
func TestExecuteWithRetry_BufferedBodyClosesOriginalReader(t *testing.T) {
	mock := newMockTransport(200, "ok")

	client, err := NewClient(&Config{
		Timeout:       30 * time.Second,
		MaxRetries:    1,
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0",
		Connection:    connection.Config{AllowPrivateIPs: true},
	}, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	body := &countingReadCloser{inner: strings.NewReader("payload-that-gets-buffered")}
	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(body)
		return nil
	}

	resp, err := client.Request(backgroundCtx, "GET", "https://example.com", bodyOption)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	ReleaseResponse(resp)

	if got := body.closes; got != 1 {
		t.Errorf("original body closed %d times, want exactly 1", got)
	}
}

// TestFastPath_ReaderBodyClosedUnderSizeLimit pins the review fix for the M8
// wrapper: bodyLimitReader must implement Close so a caller-supplied
// io.ReadCloser body is still closed by net/http when MaxRequestBodySize is
// set — the io.NopCloser fallback would have leaked the handle on the
// no-retry path.
func TestFastPath_ReaderBodyClosedUnderSizeLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // best-effort drain of the tiny body
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	config := &Config{
		Timeout:            30 * time.Second,
		MaxRequestBodySize: 16, // > body size: the request must succeed
		Connection:         connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	body := &countingReadCloser{inner: strings.NewReader("tiny")}
	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(body)
		return nil
	}

	resp, err := client.Request(backgroundCtx, "POST", server.URL, bodyOption)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	ReleaseResponse(resp)

	if got := body.closes; got != 1 {
		t.Errorf("body closed %d times, want exactly 1 (net/http owns the body on the no-retry path)", got)
	}
}

// TestExecuteWithRetry_PerRequestRetryNonIdempotentOverride covers the
// per-request override arm of the idempotence guard: with client-level
// RetryNonIdempotent=false, a request-level override must still allow POST
// retries (and vice versa the fast path applies without it).
func TestExecuteWithRetry_PerRequestRetryNonIdempotentOverride(t *testing.T) {
	tests := []struct {
		name        string
		option      RequestOption
		wantCalls   int
		wantSuccess bool
	}{
		{
			name: "override enables POST retry",
			option: func(r types.RequestMutator) error {
				allow := true
				r.(*Request).SetRetryNonIdempotent(&allow)
				return nil
			},
			wantCalls:   2,
			wantSuccess: true,
		},
		{
			name:        "no override keeps POST single-shot",
			option:      func(types.RequestMutator) error { return nil },
			wantCalls:   1,
			wantSuccess: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := newMockTransport(200, "recovered")
			mock.failFirst = 1

			config := &Config{
				Timeout: 30 * time.Second,

				MaxRetries:    1,
				RetryDelay:    time.Millisecond,
				BackoffFactor: 1.0,
				UserAgent:     "test/1.0",
				// Client-level opt-in deliberately OFF: only the per-request
				// override may enable retries for the POST.
				RetryNonIdempotent: false, Connection: connection.Config{AllowPrivateIPs: true},
			}
			client, err := NewClient(config, withMockTransport(mock))
			if err != nil {
				t.Fatalf("Failed to create client: %v", err)
			}
			defer func() { _ = client.Close() }()

			resp, err := client.Request(backgroundCtx, "POST", "https://example.com", tt.option)
			if tt.wantSuccess {
				if err != nil {
					t.Fatalf("expected success after retry, got: %v", err)
				}
				ReleaseResponse(resp)
			} else if err == nil {
				t.Fatal("expected single-shot failure, got success")
			}
			if got := mock.GetCallCount(); got != tt.wantCalls {
				t.Errorf("transport calls = %d, want %d", got, tt.wantCalls)
			}
		})
	}
}

// TestExecuteWithRetry_CustomPolicyResponseDelay covers the custom-policy arm
// of the response-path delay computation: when a retryable *response* (not an
// error) is retried under a custom policy, the delay comes from the policy's
// GetDelay (the built-in GetDelayWithResponse path is for *retryEngine only).
func TestExecuteWithRetry_CustomPolicyResponseDelay(t *testing.T) {
	mock := newMockTransport(503, "unavailable") // always retryable response

	client, err := NewClient(&Config{
		Timeout: 30 * time.Second,

		MaxRetries:        1,
		CustomRetryPolicy: &testRetryPolicy{maxRetries: 1, delay: 25 * time.Millisecond}, Connection: connection.Config{AllowPrivateIPs: true},
	}, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	start := time.Now()
	resp, err := client.Request(backgroundCtx, "GET", "https://example.com")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer ReleaseResponse(resp)
	if got := mock.GetCallCount(); got != 2 {
		t.Errorf("transport calls = %d, want 2 (503 then exhausted)", got)
	}
	if resp.Attempts() != 2 {
		t.Errorf("attempts = %d, want 2", resp.Attempts())
	}
	// The custom policy's 25ms delay must have been honored between attempts.
	if elapsed < 20*time.Millisecond {
		t.Errorf("retry delay not honored: elapsed %v, want >= 20ms", elapsed)
	}
}

// ============================================================================
// CLIENT-LEVEL RETRY / TIMEOUT INTEGRATION
// The client-integration tests formerly in this block (TestClient_RetryOnServerErrors,
// TestClient_OverrideMaxRetries, TestClient_ExecuteRetry_MaxReached,
// TestClient_CustomRetryPolicy, TestClient_CustomRetryPolicy_NegativeMaxRetries,
// TestClient_MockTransportRetry, and the zero/per-request timeout tests) moved
// to client_test.go, next to the other executeWithRetry-driven coverage.
// ============================================================================

// ============================================================================
// RETRY IDEMPOTENCY CLASSIFICATION
// (from the former origin_test.go; isIdempotentMethod lives in retry.go)
// ============================================================================

// TestIsIdempotentMethod covers the retry idempotency classification:
// RFC 9110 §9.2.1 idempotent methods plus the fail-safe default for anything
// else (POST, PATCH, custom methods).
func TestIsIdempotentMethod(t *testing.T) {
	t.Parallel()

	idempotent := []string{
		http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace,
		http.MethodPut, http.MethodDelete,
	}
	for _, m := range idempotent {
		if !isIdempotentMethod(m) {
			t.Errorf("isIdempotentMethod(%q) = false, want true", m)
		}
	}

	nonIdempotent := []string{http.MethodPost, http.MethodPatch, http.MethodConnect, "PURGE", ""}
	for _, m := range nonIdempotent {
		if isIdempotentMethod(m) {
			t.Errorf("isIdempotentMethod(%q) = true, want false", m)
		}
	}
}
