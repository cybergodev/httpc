package engine

// executeWithRetry orchestration and client-level retry integration: the
// retry loop's error/response paths, proxy-rotation wiring, retry-body
// buffering and its size caps, custom-policy exits, per-request overrides,
// and sleepWithContext. Merged from the former executeWithRetry blocks of
// retry_test.go and client_test.go so the file mirrors client_retry.go;
// retry_test.go keeps the RetryEngine policy surface (GetDelay / ShouldRetry /
// IsRetryable / Retry-After parsing).

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/types"
)

// retryableTimeoutErr is a minimal net.Error used to drive the retry loop:
// classifyError marks it retryable (Timeout), so the loop retries it up to
// the configured budget without any timing sensitivity.
type retryableTimeoutErr struct{}

func (retryableTimeoutErr) Error() string   { return "network timeout occurred" }
func (retryableTimeoutErr) Timeout() bool   { return true }
func (retryableTimeoutErr) Temporary() bool { return true }

// ============================================================================
// RETRY LOOP: ERROR PATHS
// ============================================================================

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
// path: a streaming (io.Reader) body is read into a []byte once so every retry
// attempt re-sends the full payload instead of an exhausted reader. Driven by a
// custom RequestOption that sets the body as a reader, with a retryable error
// forcing the loop to iterate.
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

// TestExecuteWithRetry_StreamedMultipartRejected pins the fail-fast guard for
// streamed multipart bodies under a retry budget (client_retry.go): generic
// io.Reader sources are single-shot — a second attempt would silently upload
// an empty part from the exhausted reader — so the request must be rejected
// before the transport is ever called.
func TestExecuteWithRetry_StreamedMultipartRejected(t *testing.T) {
	mock := newMockTransport(200, "never reached")

	client, err := NewClient(&Config{
		Timeout:            30 * time.Second,
		MaxRetries:         1,
		UserAgent:          "test/1.0",
		RetryNonIdempotent: true, // required: POST is single-shot without it, before the guard is reached
		Connection:         connection.Config{AllowPrivateIPs: true},
	}, withMockTransport(mock))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(&types.FormData{
			Fields: map[string]string{"note": "streamed"},
			Streams: []types.StreamFileData{
				{FieldName: "file", Filename: "a.txt", Reader: strings.NewReader("x")},
			},
		})
		return nil
	}

	_, err = client.Request(backgroundCtx, "POST", "https://example.com", bodyOption)
	if err == nil {
		t.Fatal("expected rejection for streamed multipart body under a retry budget, got nil")
	}
	if !strings.Contains(err.Error(), "cannot be retried") {
		t.Errorf("error should explain the single-shot reader contract, got: %v", err)
	}
	if got := mock.GetCallCount(); got != 0 {
		t.Errorf("transport calls = %d, want 0 (reject before the first attempt)", got)
	}
}

// TestExecuteWithRetry_BodyBufferReadError covers the error branch of the
// retry-body buffering: a body io.Reader that fails mid-read must surface a
// "buffer request body failed" error instead of being silently retried with an
// empty or partial body.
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

// ============================================================================
// RETRY LOOP: PROXY ROTATION & CUSTOM POLICY
// ============================================================================

// TestExecuteWithRetry_ProxyRotationPaths covers the proxy-rotation branches
// of executeWithRetry that plain mock-transport retry tests cannot reach:
// recorder attachment + NextProxyIndex reservation in both the no-retry fast
// path and the retry loop, and per-attempt WithProxyAttempt context wiring.
// The mock transport bypasses the real Proxy callback, so ProxyURL stays
// empty — the branches, not the value, are the point here.
func TestExecuteWithRetry_ProxyRotationPaths(t *testing.T) {
	newPoolCfg := func(maxRetries int) *Config {
		return &Config{
			Timeout: 5 * time.Second,

			MaxRetries: maxRetries,
			RetryDelay: time.Millisecond,

			ProxyRotatePerRequest: true, Connection: connection.Config{AllowPrivateIPs: true,

				ProxyPool: []string{"http://p1.example.com:8080", "http://p2.example.com:8080"}},
		}
	}

	t.Run("fast path attaches recorder and reserves index", func(t *testing.T) {
		mt := newMockTransport(200, "ok")
		client, err := NewClient(newPoolCfg(0), withMockTransport(mt))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		resp, err := client.Request(context.Background(), "GET", "https://example.com")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.Attempts() != 1 {
			t.Errorf("Attempts = %d, want 1 (no-retry fast path)", resp.Attempts())
		}
		ReleaseResponse(resp)
	})

	t.Run("retry loop rotates proxy index across attempts", func(t *testing.T) {
		mt := newMockTransport(200, "ok")
		mt.failFirst = 2 // two retryable failures, success on attempt 3
		client, err := NewClient(newPoolCfg(2), withMockTransport(mt))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		resp, err := client.Request(context.Background(), "GET", "https://example.com")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.Attempts() != 3 {
			t.Errorf("Attempts = %d, want 3", resp.Attempts())
		}
		if mt.GetCallCount() != 3 {
			t.Errorf("transport calls = %d, want 3", mt.GetCallCount())
		}
		ReleaseResponse(resp)
	})
}

// TestExecuteWithRetry_FastPathProxyRecorder drives the no-retry fast path's
// proxy-recorder wiring (client_retry.go) against a REAL connection pool —
// mock transports bypass attachProxyContext's pool checks, so the recorder
// attach and WithProxyAttempt/SetContext calls are skipped there. The proxy
// is unreachable, so the request fails, but the branch executes end to end
// and the error must surface as the classified *ClientError with the proxy
// context attached.
func TestExecuteWithRetry_FastPathProxyRecorder(t *testing.T) {
	client, err := NewClient(&Config{
		Timeout:               2 * time.Second,
		MaxRetries:            0, // fast path
		UserAgent:             "test/1.0",
		ProxyRotatePerRequest: true,
		Connection: connection.Config{
			AllowPrivateIPs: true,
			ProxyPool:       []string{"http://127.0.0.1:1"}, // nothing listens here
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Request(backgroundCtx, "GET", "https://httpc-proxy-branch.invalid/")
	if err == nil {
		t.Fatal("expected error dialing through the unreachable proxy, got nil")
	}
	var ce *ClientError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ClientError from the fast path, got %T: %v", err, err)
	}
	if ce.Attempts != 1 {
		t.Errorf("Attempts = %d, want 1 (fast path counts the single attempt)", ce.Attempts)
	}
}

// TestExecuteWithRetry_CustomPolicyVetoAndSleepError covers the two
// custom-policy exits of the retry loop: a policy that vetoes a retryable
// error (ShouldRetry=false → immediate return), and a sleep aborted by the
// request deadline during the inter-attempt delay.
func TestExecuteWithRetry_CustomPolicyVetoAndSleepError(t *testing.T) {
	t.Run("policy vetoes retryable error", func(t *testing.T) {
		mt := newMockTransport(200, "ok")
		mt.failFirst = 1 // retryable connection-reset, but policy says stop
		client, err := NewClient(&Config{
			Timeout: 5 * time.Second,

			MaxRetries:        2,
			CustomRetryPolicy: &testRetryPolicy{maxRetries: 0, delay: time.Millisecond}, Connection: connection.Config{AllowPrivateIPs: true},
		}, withMockTransport(mt))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		_, err = client.Request(context.Background(), "GET", "https://example.com")
		if err == nil {
			t.Fatal("expected error: policy must stop after first failure")
		}
		if mt.GetCallCount() != 1 {
			t.Errorf("transport calls = %d, want 1 (veto honored)", mt.GetCallCount())
		}
	})

	t.Run("sleep aborted by request deadline", func(t *testing.T) {
		mt := newMockTransport(200, "ok")
		mt.failFirst = 1
		client, err := NewClient(&Config{
			Timeout: 30 * time.Second, // > ctx deadline: ctx deadline wins

			MaxRetries: 1,
			CustomRetryPolicy: &testRetryPolicy{
				maxRetries: 1,
				delay:      500 * time.Millisecond, // longer than the ctx deadline
			}, Connection: connection.Config{AllowPrivateIPs: true},
		}, withMockTransport(mt))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err = client.Request(ctx, "GET", "https://example.com")
		if err == nil {
			t.Fatal("expected error: sleep must be aborted by the deadline")
		}
	})
}

// TestExecuteWithRetry_CustomPolicyOverridesNonRetryableError pins the M4
// regression: a custom RetryPolicy decides the error path. Previously the
// built-in IsRetryable() veto ran first, so the policy was never consulted
// for errors the classifier marked non-retryable — despite Config docs
// promising "If set, it overrides the built-in retry logic". The built-in
// engine policy delegates to the same classifyError call, so default
// behavior is unchanged (first subtest).
func TestExecuteWithRetry_CustomPolicyOverridesNonRetryableError(t *testing.T) {
	permanentErr := errors.New("permanent failure") // matches no retryable pattern

	t.Run("built-in classifier still stops", func(t *testing.T) {
		mock := newMockTransport(200, "ok")
		mock.SetError(permanentErr)
		client, err := NewClient(&Config{
			Timeout:    5 * time.Second,
			MaxRetries: 2,
			Connection: connection.Config{AllowPrivateIPs: true},
		}, withMockTransport(mock))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		_, err = client.Request(backgroundCtx, "GET", "https://example.com")
		if err == nil {
			t.Fatal("expected error: non-retryable classification must stop the built-in loop")
		}
		if got := mock.GetCallCount(); got != 1 {
			t.Errorf("transport calls = %d, want 1", got)
		}
	})

	t.Run("custom policy retries what the classifier rejects", func(t *testing.T) {
		mock := newMockTransport(200, "recovered")
		mock.failFirst = 1
		mock.failFirstErr = permanentErr
		client, err := NewClient(&Config{
			Timeout:           5 * time.Second,
			MaxRetries:        2,
			CustomRetryPolicy: &testRetryPolicy{maxRetries: 2, delay: time.Millisecond},
			Connection:        connection.Config{AllowPrivateIPs: true},
		}, withMockTransport(mock))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		resp, err := client.Request(backgroundCtx, "GET", "https://example.com")
		if err != nil {
			t.Fatalf("custom policy must be allowed to retry: %v", err)
		}
		defer ReleaseResponse(resp)
		if got := mock.GetCallCount(); got != 2 {
			t.Errorf("transport calls = %d, want 2 (policy overrode the classification)", got)
		}
	})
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
// RETRY LOOP: BODY-SIZE CAP BOUNDARIES
// ============================================================================

// infiniteReader is an io.Reader that never runs out of bytes, for driving
// the retry-body size caps without allocating the source data.
type infiniteReader struct{}

func (infiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// TestExecuteWithRetry_RetryBodyCaps pins the retry pre-buffer's size-cap
// semantics (merged from the former StreamingBodyOverRetryBufferLimit,
// RetryBodyCapConfigurable, and PreBufferRespectsRequestBodyCap):
//   - the default 100MB cap rejects an oversized stream with the
//     "retry not supported" message;
//   - Config.MaxRetryBodySize replaces the default and is reflected in the
//     message;
//   - MaxRequestBodySize wins when it is the SMALLER of the two limits, the
//     rejection names the binding limit, and it uses the validation surface.
func TestExecuteWithRetry_RetryBodyCaps(t *testing.T) {
	tests := []struct {
		name         string
		applyConfig  func(*Config)
		wantErrParts []string
		wantValidn   bool // additionally pin the validation-type ClientError surface
	}{
		{
			name: "default cap rejects oversized stream",
			wantErrParts: []string{
				"retry not supported for streaming bodies exceeding",
			},
		},
		{
			// Pins the default cap VALUE: defaultRetryBodySize is 8MB, so the
			// unconfigured rejection message must name 8388608 bytes.
			name: "default cap is 8MB",
			wantErrParts: []string{
				"exceeding 8388608 bytes",
				"Retry.MaxRetryBodySize cap",
			},
		},
		{
			name: "configured MaxRetryBodySize replaces the default",
			applyConfig: func(c *Config) {
				c.MaxRetryBodySize = 1024
			},
			wantErrParts: []string{"exceeding 1024 bytes"},
		},
		{
			name: "pre-buffer honors the smaller MaxRequestBodySize",
			applyConfig: func(c *Config) {
				c.MaxRetryBodySize = 10 * 1024 * 1024 // generous retry budget ...
				c.MaxRequestBodySize = 64             // ... but a tiny body cap that must win
			},
			wantErrParts: []string{
				"exceeding 64 bytes",
				"Security.MaxRequestBodySize cap",
			},
			wantValidn: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := newMockTransport(200, "never reached")

			cfg := &Config{
				Timeout:       30 * time.Second,
				MaxRetries:    1,
				RetryDelay:    time.Millisecond,
				BackoffFactor: 1.0,
				UserAgent:     "test/1.0",
				Connection:    connection.Config{AllowPrivateIPs: true},
			}
			if tt.applyConfig != nil {
				tt.applyConfig(cfg)
			}

			client, err := NewClient(cfg, withMockTransport(mock))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer func() { _ = client.Close() }()

			bodyOption := func(r types.RequestMutator) error {
				r.SetBody(infiniteReader{})
				return nil
			}

			_, err = client.Request(backgroundCtx, "GET", "https://example.com", bodyOption)
			if err == nil {
				t.Fatal("expected error for over-cap retry body, got nil")
			}
			for _, part := range tt.wantErrParts {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error should contain %q, got: %v", part, err)
				}
			}
			if tt.wantValidn {
				var ce *ClientError
				if !errors.As(err, &ce) || ce.Type != ErrorTypeValidation {
					t.Errorf("pre-buffer rejection must be the validation surface, got %T (%v)", err, err)
				}
				if ce != nil && ce.IsRetryable() {
					t.Error("pre-buffer rejection must not be retryable")
				}
			}
			if got := mock.GetCallCount(); got != 0 {
				t.Errorf("transport calls = %d, want 0 (fail before the first attempt)", got)
			}
		})
	}
}

// TestExecuteWithRetry_DefaultCapBodyRetries pins that a body comfortably
// under the 8MB default pre-buffer cap (defaultRetryBodySize) is buffered and
// retried normally — the cap is a rejection threshold, not a retry disabler.
func TestExecuteWithRetry_DefaultCapBodyRetries(t *testing.T) {
	mock := newMockTransport(200, "should not be reached")
	mock.SetError(retryableTimeoutErr{}) // retryable → buffer-then-retry path

	config := &Config{
		Timeout:            30 * time.Second,
		MaxRetries:         1,
		RetryDelay:         time.Millisecond,
		BackoffFactor:      1.0,
		UserAgent:          "test/1.0",
		RetryNonIdempotent: true,
		Connection:         connection.Config{AllowPrivateIPs: true},
		// MaxRetryBodySize deliberately unset: exercises defaultRetryBodySize (8MB).
	}
	client, err := NewClient(config, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	body := make([]byte, 2*1024*1024) // 2MB, well under the 8MB default cap
	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(bytes.NewReader(body))
		return nil
	}

	_, err = client.Request(backgroundCtx, "POST", "https://example.com", bodyOption)
	if err == nil {
		t.Fatal("expected error after retries exhausted, got nil")
	}
	if got := mock.GetCallCount(); got != 2 {
		t.Errorf("expected 2 transport calls (2MB body under default cap retried), got %d", got)
	}
}

// readSpyReader records whether the retry loop touched the body reader.
type readSpyReader struct {
	reads int
}

func (r *readSpyReader) Read(p []byte) (int, error) {
	r.reads++
	copy(p, "payload")
	return len("payload"), nil
}

// TestExecuteWithRetry_PreCancelledContextSkipsBodyBuffering pins the
// fail-fast check before the up-to-100MB retry-body buffering: an
// already-cancelled context must abort with the context error BEFORE any
// body byte is read.
func TestExecuteWithRetry_PreCancelledContextSkipsBodyBuffering(t *testing.T) {
	mock := newMockTransport(200, "never reached")

	client, err := NewClient(&Config{
		Timeout:       30 * time.Second,
		MaxRetries:    1,
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0",
		Connection:    connection.Config{AllowPrivateIPs: true},
	}, withMockTransport(mock))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	body := &readSpyReader{}
	bodyOption := func(r types.RequestMutator) error {
		r.SetBody(body)
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancelled before the request

	_, err = client.Request(ctx, "GET", "https://example.com", bodyOption)
	if err == nil {
		t.Fatal("expected error for pre-cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error should unwrap to context.Canceled, got: %v", err)
	}
	if body.reads != 0 {
		t.Errorf("body was read %d times before the cancellation check; want 0", body.reads)
	}
	if got := mock.GetCallCount(); got != 0 {
		t.Errorf("transport calls = %d, want 0", got)
	}
}

// TestExecuteWithRetry_NilResponseFromTransport drives a (nil, nil) RoundTrip
// result — a contract violation only a caller-injected transport can produce —
// and pins that it surfaces as an error instead of panicking. The buffered-path
// defer once dereferenced httpResp.Body before the defensive "no response from
// transport" guard in executeWithRetry could run; executeRequest now fails
// immediately on a nil httpResp.
func TestExecuteWithRetry_NilResponseFromTransport(t *testing.T) {
	mock := &mockTransport{} // Response nil, Error nil → RoundTrip returns (nil, nil)

	client, err := NewClient(&Config{
		Timeout:    30 * time.Second,
		MaxRetries: 0,
		UserAgent:  "test/1.0",
		Connection: connection.Config{AllowPrivateIPs: true},
	}, withMockTransport(mock))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Request(backgroundCtx, "GET", "https://example.com")
	if err == nil {
		t.Fatal("expected error for (nil, nil) transport result, got nil")
	}
	if !strings.Contains(err.Error(), "no response from transport") {
		t.Errorf("error should name the missing response, got: %v", err)
	}
}

// TestStreamingResponse_ContentEncodingRejected pins the streaming guard:
// streaming requests advertise Accept-Encoding: identity, so a server that
// compresses anyway must fail loudly — handing raw compressed bytes to the
// caller would silently persist a gzip archive under the original filename.
func TestStreamingResponse_ContentEncodingRejected(t *testing.T) {
	mock := newMockTransport(200, "compressed bytes")
	mock.Response.Header.Set("Content-Encoding", "gzip")

	client, err := NewClient(&Config{
		Timeout:    30 * time.Second,
		MaxRetries: 0,
		UserAgent:  "test/1.0",
		Connection: connection.Config{AllowPrivateIPs: true},
	}, withMockTransport(mock))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	streamOption := func(r types.RequestMutator) error {
		r.SetStreamBody(true)
		return nil
	}

	_, err = client.Request(backgroundCtx, "GET", "https://example.com", streamOption)
	if err == nil {
		t.Fatal("expected error for compressed streaming response, got nil")
	}
	if !strings.Contains(err.Error(), "server ignored Accept-Encoding: identity") {
		t.Errorf("error should explain the ignored identity hint, got: %v", err)
	}
	if !strings.Contains(err.Error(), "Content-Encoding") {
		t.Errorf("error should name the offending Content-Encoding, got: %v", err)
	}
}

// ============================================================================
// sleepWithContext
// ============================================================================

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
}

// ============================================================================
// CLIENT-LEVEL RETRY INTEGRATION
// ============================================================================

// TestClient_PerRequestMaxRetriesZeroDisablesRetry pins the zero-vs-unset
// sentinel contract through the public Request path: SetMaxRetries(0) is an
// EXPLICIT disable (one attempt total even with client MaxRetries=3), while
// an unset value inherits the client's budget (see TestClient_ExecuteRetry_MaxReached).
func TestClient_PerRequestMaxRetriesZeroDisablesRetry(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusServiceUnavailable) // always retryable
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    3,
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	zeroRetriesOption := func(req types.RequestMutator) error {
		req.SetMaxRetries(0) // explicit disable — NOT the unset sentinel
		return nil
	}

	resp, err := client.Request(backgroundCtx, "GET", server.URL, zeroRetriesOption)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer ReleaseResponse(resp)
	if resp.StatusCode() != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 returned as-is", resp.StatusCode())
	}
	if resp.Attempts() != 1 {
		t.Errorf("attempts = %d, want 1 (retries explicitly disabled)", resp.Attempts())
	}
	if attempts != 1 {
		t.Errorf("server hits = %d, want 1", attempts)
	}
}

// TestClient_RetryOnServerErrors validates retry behavior on server errors.
func TestClient_RetryOnServerErrors(t *testing.T) {
	attemptCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attemptCount++
		if attemptCount < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    3,
		RetryDelay:    50 * time.Millisecond,
		BackoffFactor: 2.0,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "GET", server.URL)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if resp.StatusCode() != 200 {
		t.Errorf("Expected status 200, got %d", resp.StatusCode())
	}
	if resp.Attempts() < 3 {
		t.Errorf("Expected at least 3 attempts, got %d", resp.Attempts())
	}
}

// TestClient_OverrideMaxRetries validates the per-request retry override: the
// client budget is 0 (retrying off), but SetMaxRetries(2) must grant the
// request a real 2-retry budget — two 503s then success take exactly 3
// attempts. (The former version served only 200s, so the override was never
// exercised.)
func TestClient_OverrideMaxRetries(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    0, // client default: no retrying ...
		RetryDelay:    time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	retryOption := func(req types.RequestMutator) error {
		req.SetMaxRetries(2) // ... but the per-request override grants 2 retries
		return nil
	}

	resp, err := client.Request(backgroundCtx, "GET", server.URL, retryOption)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	defer ReleaseResponse(resp)
	if resp.StatusCode() != 200 {
		t.Errorf("Expected status 200, got %d", resp.StatusCode())
	}
	if resp.Attempts() != 3 {
		t.Errorf("attempts = %d, want 3 (per-request override must engage)", resp.Attempts())
	}
	if attempts != 3 {
		t.Errorf("server hits = %d, want 3", attempts)
	}
}

// TestClient_ExecuteRetry_MaxReached validates the full retry exhaustion path.
func TestClient_ExecuteRetry_MaxReached(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	config := &Config{
		Timeout: 5 * time.Second,

		MaxRetries:    2,
		RetryDelay:    10 * time.Millisecond,
		BackoffFactor: 1.5,
		Jitter:        false,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "GET", server.URL)
	// After retries are exhausted, the server must have been hit exactly
	// 1 + MaxRetries times and the last (503) response is returned.
	_ = err
	if wantHits := 3; attempts != wantHits { // 1 initial + 2 retries
		t.Errorf("Expected server to be hit %d times, got %d", wantHits, attempts)
	}
	if resp == nil {
		t.Fatal("expected non-nil response after exhausted retries")
	}
	if resp.StatusCode() != http.StatusServiceUnavailable {
		t.Errorf("Expected status %d after exhausted retries, got %d", http.StatusServiceUnavailable, resp.StatusCode())
	}
}

// TestClient_CustomRetryPolicy validates custom retry policy integration.
func TestClient_CustomRetryPolicy(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:        0, // Let custom policy decide
		RetryDelay:        10 * time.Millisecond,
		BackoffFactor:     1.0,
		UserAgent:         "test/1.0",
		CustomRetryPolicy: &testRetryPolicy{maxRetries: 3, delay: 10 * time.Millisecond}, Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "GET", server.URL)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if resp.StatusCode() != 200 {
		t.Errorf("Expected status 200, got %d", resp.StatusCode())
	}
}

// TestClient_CustomRetryPolicy_NegativeMaxRetries verifies that a custom
// policy violating the RetryPolicy contract (MaxRetries < 0) still results in
// the request being executed exactly once. Before the clamp in
// executeWithRetry, a negative value skipped the no-retry fast path and fell
// into a never-entered retry loop, returning "request failed after -4
// attempts" without the request ever being sent.
func TestClient_CustomRetryPolicy_NegativeMaxRetries(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		UserAgent:         "test/1.0",
		CustomRetryPolicy: &testRetryPolicy{maxRetries: -5, delay: time.Millisecond}, Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "GET", server.URL)
	if err != nil {
		t.Fatalf("Request must still execute with a contract-violating policy, got: %v", err)
	}
	if resp.StatusCode() != 200 {
		t.Errorf("Expected status 200, got %d", resp.StatusCode())
	}
	if resp.Attempts() != 1 {
		t.Errorf("Expected exactly 1 attempt, got %d", resp.Attempts())
	}
	if attempts != 1 {
		t.Errorf("Server saw %d requests, want 1", attempts)
	}
}

// TestClient_MockTransportRetry validates fail-then-succeed retry behavior
// through the mock transport. (The former "Success without retries" subtest
// was removed: the plain single-attempt round trip is pinned by
// TestClient_Request, and the fast-path attempts contract by the
// "fast path attaches recorder" subtest of TestExecuteWithRetry_ProxyRotationPaths.)
func TestClient_MockTransportRetry(t *testing.T) {
	mock := newMockTransport(200, "OK")
	mock.failFirst = 1 // first attempt fails, second succeeds
	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:    2,
		RetryDelay:    10 * time.Millisecond,
		BackoffFactor: 1.0,
		UserAgent:     "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config, withMockTransport(mock))
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Request(context.Background(), "GET", "https://example.com")
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	if resp.StatusCode() != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode())
	}
	if resp.Attempts() != 2 {
		t.Errorf("attempts = %d, want 2 (1 failure + 1 success)", resp.Attempts())
	}
}
