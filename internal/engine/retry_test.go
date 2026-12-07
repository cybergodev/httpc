package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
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

// TestRetryEngine_ShouldRetry pins the policy contract (consolidates the
// former TestRetryEngine_ShouldRetry_MaxAttemptsExceeded,
// TestRetryEngine_ShouldRetry_Boundaries, and TestRetryEngine_ShouldRetry):
// ShouldRetry is fully attempt-agnostic — the attempt argument is ignored on
// BOTH paths (the caller in executeWithRetry enforces the budget via
// attempt < maxRetries) — error consultations delegate to isRetryableError
// (full table in TestRetryEngine_IsRetryableError), response consultations
// delegate to isRetryableStatus, and a nil/nil consultation is never
// retryable.
func TestRetryEngine_ShouldRetry(t *testing.T) {
	engine := newRetryEngine(&Config{MaxRetries: 3})

	// The former "max attempts exceeded" test asserted that an error at
	// attempt==MaxRetries stops the retry; the stop actually comes from the
	// error's classification, not the budget — ShouldRetry never inspects
	// attempt. Pinned explicitly so a future signature change surfaces here.
	unclassified := errors.New("network error")
	if engine.ShouldRetry(nil, unclassified, 3) {
		t.Error("unclassified error must not be retryable")
	}
	if engine.ShouldRetry(nil, unclassified, 0) {
		t.Error("the attempt value must not change the error-path verdict")
	}

	resp := &Response{}
	resp.SetStatusCode(http.StatusServiceUnavailable)
	if !engine.ShouldRetry(resp, nil, 2) {
		t.Error("response path must stay attempt-agnostic; the caller enforces the budget")
	}
	if engine.ShouldRetry(nil, nil, 0) {
		t.Error("nil response and nil error must not be retryable")
	}

	tests := []struct {
		name       string
		statusCode int
		expected   bool
	}{
		{"408 Request Timeout is retryable", http.StatusRequestTimeout, true},
		{"429 Too Many Requests is retryable", http.StatusTooManyRequests, true},
		{"500 Internal Server Error is retryable", http.StatusInternalServerError, true},
		{"502 Bad Gateway is retryable", http.StatusBadGateway, true},
		{"503 Service Unavailable is retryable", http.StatusServiceUnavailable, true},
		{"504 Gateway Timeout is retryable", http.StatusGatewayTimeout, true},
		{"200 OK is not retryable", http.StatusOK, false},
		{"400 Bad Request is not retryable", http.StatusBadRequest, false},
		{"404 Not Found is not retryable", http.StatusNotFound, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &Response{}
			resp.SetStatusCode(tt.statusCode)

			if got := engine.ShouldRetry(resp, nil, 0); got != tt.expected {
				t.Errorf("ShouldRetry(%d) = %v, want %v", tt.statusCode, got, tt.expected)
			}
		})
	}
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := newRetryEngine(tt.config)
			delay := engine.GetDelay(tt.attempt)

			if delay != tt.expectedDelay {
				t.Errorf("Expected delay %v, got %v", tt.expectedDelay, delay)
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
		{
			// 9999999999 fits int64 but overflows time.Duration (int64
			// nanoseconds) when multiplied by time.Second; the seconds-domain
			// clamp must catch it before the multiply, not after.
			name:        "Seconds overflowing Duration clamps at 60s",
			headers:     http.Header{"Retry-After": {"9999999999"}},
			expectDelay: 60 * time.Second,
		},
		{
			// Exceeds int64 entirely: Atoi fails, date parsing fails.
			name:        "Seconds exceeding int64 yield zero delay",
			headers:     http.Header{"Retry-After": {"99999999999999999999999"}},
			expectDelay: 0,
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

		t.Run("RFC1123Z past date returns zero", func(t *testing.T) {
			// A past date in the numeric-timezone format fails the delay > 0
			// guard in the RFC1123Z branch and must fall through to 0.
			pastTime := time.Now().Add(-30 * time.Second).UTC().Format(time.RFC1123Z)
			delay := parseRetryAfterHeader(http.Header{"Retry-After": {pastTime}})
			if delay != 0 {
				t.Errorf("RFC1123Z past date: expected 0, got %v", delay)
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
