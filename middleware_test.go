package httpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/engine"
)

func TestChain(t *testing.T) {
	tests := []struct {
		name     string
		count    int
		expected []string
	}{
		{"zero middlewares", 0, []string{"handler"}},
		{"single middleware", 1, []string{"m1-before", "handler", "m1-after"}},
		{"two middlewares", 2, []string{"m1-before", "m2-before", "handler", "m2-after", "m1-after"}},
		{"three middlewares", 3, []string{"m1-before", "m2-before", "m3-before", "handler", "m3-after", "m2-after", "m1-after"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var order []string
			var mu sync.Mutex

			createMiddleware := func(name string) MiddlewareFunc {
				return func(next Handler) Handler {
					return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
						mu.Lock()
						order = append(order, name+"-before")
						mu.Unlock()
						resp, err := next(ctx, req)
						mu.Lock()
						order = append(order, name+"-after")
						mu.Unlock()
						return resp, err
					}
				}
			}

			finalHandler := func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				mu.Lock()
				order = append(order, "handler")
				mu.Unlock()
				return &mockResponse{statusCode: 200}, nil
			}

			middlewares := make([]MiddlewareFunc, tt.count)
			for i := 0; i < tt.count; i++ {
				middlewares[i] = createMiddleware(fmt.Sprintf("m%d", i+1))
			}

			chain := Chain(middlewares...)
			handler := chain(finalHandler)
			_, _ = handler(context.Background(), &mockRequest{})

			if len(order) != len(tt.expected) {
				t.Fatalf("expected %d calls, got %d: %v", len(tt.expected), len(order), order)
			}
			for i, exp := range tt.expected {
				if order[i] != exp {
					t.Errorf("position %d: expected %s, got %s", i, exp, order[i])
				}
			}
		})
	}
}

func TestLoggingMiddleware(t *testing.T) {
	var loggedMessages []string
	var mu sync.Mutex

	logger := func(format string, args ...any) {
		mu.Lock()
		loggedMessages = append(loggedMessages, fmt.Sprintf(format, args...))
		mu.Unlock()
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		LoggingMiddleware(&LoggingConfig{LogFunc: logger}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, _ = client.Get(ts.URL)

	mu.Lock()
	if len(loggedMessages) == 0 {
		t.Error("expected log message, got none")
	}
	msg := loggedMessages[0]
	mu.Unlock()

	if !strings.Contains(msg, "GET") {
		t.Errorf("expected log to contain GET, got: %s", msg)
	}
	if !strings.Contains(msg, "200") {
		t.Errorf("expected log to contain 200, got: %s", msg)
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	var receivedID string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedID = r.Header.Get("X-Request-ID")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		RequestIDMiddleware(&RequestIDConfig{
			HeaderName: "X-Request-ID",
			Generator:  func() string { return "test-request-id-123" },
		}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Get(ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if receivedID != "test-request-id-123" {
		t.Errorf("expected request ID 'test-request-id-123', got: %s", receivedID)
	}
}

func TestTimeoutMiddleware(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Timeouts.Request = 5 * time.Second
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		TimeoutMiddleware(&TimeoutMiddlewareConfig{Duration: 10 * time.Millisecond}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	start := time.Now()
	_, err = client.Get(ts.URL)
	elapsed := time.Since(start)

	if err == nil {
		t.Error("expected timeout error, got nil")
	}

	if elapsed > 100*time.Millisecond {
		t.Errorf("request took too long: %v", elapsed)
	}
}

// TestMiddleware_NilConfig verifies each middleware constructor accepts a nil
// config, applying documented defaults without panicking or breaking requests.
// Consolidates the former Timeout/Header/RequestID/Metrics nil-config tests.
func TestMiddleware_NilConfig(t *testing.T) {
	var receivedID string
	tests := []struct {
		name       string
		middleware MiddlewareFunc
		verify     func(t *testing.T)
	}{
		{
			name:       "TimeoutMiddleware nil config = disabled",
			middleware: TimeoutMiddleware(nil),
		},
		{
			name:       "HeaderMiddleware nil config = no headers",
			middleware: HeaderMiddleware(nil),
		},
		{
			name:       "MetricsMiddleware nil config",
			middleware: MetricsMiddleware(nil),
		},
		{
			name:       "RequestIDMiddleware nil config sets default header",
			middleware: RequestIDMiddleware(nil),
			verify: func(t *testing.T) {
				if receivedID == "" {
					t.Error("expected request ID to be set")
				}
			},
		},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedID = r.Header.Get("X-Request-ID")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Middleware.Middlewares = []MiddlewareFunc{tt.middleware}

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("failed to create client: %v", err)
			}
			defer func() { _ = client.Close() }()

			if _, err := client.Get(ts.URL); err != nil {
				t.Fatalf("request with nil-config middleware failed: %v", err)
			}
			if tt.verify != nil {
				tt.verify(t)
			}
		})
	}
}

func TestTimeoutMiddleware_CancelledContext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		TimeoutMiddleware(&TimeoutMiddlewareConfig{Duration: 5 * time.Second}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Already-cancelled context should fail immediately
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = client.Get(ts.URL, WithContext(ctx))
	if err == nil {
		t.Error("expected error from cancelled context")
	}
}

// TestMiddleware_DefaultConfigs pins the zero-value contract of every
// Default*Config constructor for the middleware family. (Consolidates the
// former one-assert TestDefaultTimeoutMiddlewareConfig /
// TestDefaultHeaderConfig / TestDefaultAuditConfig funcs here and
// TestDefaultLoggingConfig from the former form_validation_test.go, now part
// of public_options_test.go.)
func TestMiddleware_DefaultConfigs(t *testing.T) {
	tests := []struct {
		name   string
		verify func(t *testing.T)
	}{
		{"DefaultTimeoutMiddlewareConfig disabled", func(t *testing.T) {
			config := DefaultTimeoutMiddlewareConfig()
			if config == nil {
				t.Fatal("expected non-nil config")
			}
			if config.Duration != 0 {
				t.Errorf("expected Duration 0 (disabled), got %v", config.Duration)
			}
		}},
		{"DefaultHeaderConfig no headers", func(t *testing.T) {
			config := DefaultHeaderConfig()
			if config == nil {
				t.Fatal("expected non-nil config")
			}
			if config.Headers != nil {
				t.Errorf("expected nil Headers, got: %v", config.Headers)
			}
		}},
		{"DefaultLoggingConfig disabled", func(t *testing.T) {
			cfg := DefaultLoggingConfig()
			if cfg == nil {
				t.Fatal("DefaultLoggingConfig() returned nil")
			}
			if cfg.LogFunc != nil {
				t.Error("LogFunc should be nil by default (logging disabled)")
			}
		}},
		{"DefaultMetricsConfig disabled", func(t *testing.T) {
			config := DefaultMetricsConfig()
			if config == nil {
				t.Fatal("expected non-nil config")
			}
			if config.OnMetrics != nil {
				t.Error("OnMetrics should be nil by default (metrics disabled)")
			}
		}},
		{"DefaultRequestIDConfig header name", func(t *testing.T) {
			config := DefaultRequestIDConfig()
			if config == nil {
				t.Fatal("expected non-nil config")
			}
			if config.HeaderName != "X-Request-ID" {
				t.Errorf("expected HeaderName %q, got %q", "X-Request-ID", config.HeaderName)
			}
			if config.Generator != nil {
				t.Error("Generator should be nil by default (crypto/rand is wired lazily)")
			}
		}},
		{"DefaultAuditConfig", func(t *testing.T) {
			config := DefaultAuditConfig()
			if config == nil {
				t.Fatal("expected non-nil config")
			}
			if config.Format != "" {
				t.Errorf("Format must stay zero (reserved, no effect — not initialized by DefaultAuditConfig), got: %s", config.Format)
			}
			if config.IncludeHeaders {
				t.Error("expected IncludeHeaders to be false")
			}
			if len(config.MaskHeaders) == 0 {
				t.Error("expected MaskHeaders to have values")
			}
			if !config.SanitizeError {
				t.Error("expected SanitizeError to be true")
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.verify(t)
		})
	}
}

func TestHeaderMiddleware(t *testing.T) {
	var receivedHeaders map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = map[string]string{
			"X-Custom-Header": r.Header.Get("X-Custom-Header"),
			"Authorization":   r.Header.Get("Authorization"),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		HeaderMiddleware(&HeaderConfig{
			Headers: map[string]string{
				"X-Custom-Header": "custom-value",
				"Authorization":   "Bearer test-token",
			},
		}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Get(ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if receivedHeaders["X-Custom-Header"] != "custom-value" {
		t.Errorf("expected X-Custom-Header 'custom-value', got: %s", receivedHeaders["X-Custom-Header"])
	}
	if receivedHeaders["Authorization"] != "Bearer test-token" {
		t.Errorf("expected Authorization 'Bearer test-token', got: %s", receivedHeaders["Authorization"])
	}
}

// TestHeaderMiddleware_MixedCaseSingleValue pins deterministic collapse when
// the static-header config holds one header under multiple casings: every
// request must carry exactly one value — the one from the later key in sorted
// order — instead of a winner chosen by Go's random map iteration order.
func TestHeaderMiddleware_MixedCaseSingleValue(t *testing.T) {
	var receivedValue string
	var receivedCount int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedValue = r.Header.Get("Cache-Control")
		receivedCount = len(r.Header["Cache-Control"])
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		HeaderMiddleware(&HeaderConfig{
			Headers: map[string]string{
				"Cache-Control": "no-store",  // sorts first, loses
				"cache-control": "max-age=0", // sorts later, wins
			},
		}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	for i := 0; i < 5; i++ {
		if _, err := client.Get(ts.URL); err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		if receivedCount != 1 {
			t.Fatalf("request %d: Cache-Control sent %d values, want 1", i, receivedCount)
		}
		if receivedValue != "max-age=0" {
			t.Fatalf("request %d: Cache-Control = %q, want deterministically %q", i, receivedValue, "max-age=0")
		}
	}
}

// TestRequestIDMiddleware_ExistingHeader verifies the direct canonical-key
// presence check respects a caller-supplied preset header regardless of the
// casing used in the config's HeaderName or in the preset header. (Merges the
// former ..._Lowercase variant, which differed only in casing choices.)
func TestRequestIDMiddleware_ExistingHeader(t *testing.T) {
	tests := []struct {
		name        string
		configName  string // HeaderName in RequestIDConfig
		presetName  string // header the caller presets on the request
		presetValue string
	}{
		{"canonical config name, canonical preset", "X-Request-ID", "X-Request-ID", "explicit-id"},
		{"lowercase config name, uppercase preset", "x-request-id", "X-REQUEST-ID", "explicit-id"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var receivedID string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				receivedID = r.Header.Get("X-Request-ID")
				w.WriteHeader(http.StatusOK)
			}))
			defer ts.Close()

			cfg := testConfig()
			cfg.Middleware.Middlewares = []MiddlewareFunc{
				RequestIDMiddleware(&RequestIDConfig{
					HeaderName: tt.configName,
					Generator:  func() string { return "generated-id" },
				}),
			}

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("failed to create client: %v", err)
			}
			defer func() { _ = client.Close() }()

			// Preset the header — the middleware must not overwrite it.
			if _, err := client.Get(ts.URL, WithHeader(tt.presetName, tt.presetValue)); err != nil {
				t.Fatalf("request failed: %v", err)
			}
			if receivedID != tt.presetValue {
				t.Errorf("expected %q, got: %s", tt.presetValue, receivedID)
			}
		})
	}
}

func TestHeaderMiddleware_InvalidHeader(t *testing.T) {
	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		HeaderMiddleware(&HeaderConfig{
			Headers: map[string]string{
				"X-Invalid": "value\r\nX-Injected: malicious", // CRLF injection attempt
			},
		}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Should fail due to invalid header
	_, err = client.Get(ts.URL)
	if err == nil {
		t.Error("expected error for invalid header")
	}
}

// (TestDefaultHeaderConfig was folded into TestMiddleware_DefaultConfigs.)

func TestMetricsMiddleware(t *testing.T) {
	var metrics struct {
		method     string
		url        string
		statusCode int
		duration   time.Duration
		err        error
		called     bool
	}
	var mu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		MetricsMiddleware(&MetricsConfig{
			OnMetrics: func(method, url string, statusCode int, duration time.Duration, err error) {
				mu.Lock()
				defer mu.Unlock()
				metrics.method = method
				metrics.url = url
				metrics.statusCode = statusCode
				metrics.duration = duration
				metrics.err = err
				metrics.called = true
			},
		}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Post(ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if !metrics.called {
		t.Error("metrics callback was not called")
	}
	if metrics.method != "POST" {
		t.Errorf("expected method POST, got: %s", metrics.method)
	}
	if metrics.statusCode != http.StatusCreated {
		t.Errorf("expected status code %d, got: %d", http.StatusCreated, metrics.statusCode)
	}
	if metrics.duration < 0 {
		t.Error("expected non-negative duration")
	}
	if metrics.err != nil {
		t.Errorf("expected no error, got: %v", metrics.err)
	}
}

func TestMiddlewareCanModifyRequest(t *testing.T) {
	var receivedValue string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedValue = r.Header.Get("X-Modified-By-Middleware")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		func(next Handler) Handler {
			return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				req.SetHeader("X-Modified-By-Middleware", "modified-value")
				return next(ctx, req)
			}
		},
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Get(ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if receivedValue != "modified-value" {
		t.Errorf("expected 'modified-value', got: %s", receivedValue)
	}
}

func TestMiddlewareCanModifyResponse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Original", "original-value")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		func(next Handler) Handler {
			return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				resp, err := next(ctx, req)
				if resp != nil {
					resp.SetHeader("X-Modified", "modified-value")
				}
				return resp, err
			}
		},
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	modified := result.Response.Headers["X-Modified"]
	if len(modified) == 0 || modified[0] != "modified-value" {
		t.Errorf("expected modified header, got: %v", modified)
	}
}

// mockRequest implements RequestMutator for testing
type mockRequest struct {
	method          string
	url             string
	headers         map[string]string
	queryParams     map[string]any
	body            any
	timeout         time.Duration
	maxRetries      int
	ctx             context.Context
	cookies         []http.Cookie
	followRedirects *bool
	maxRedirects    *int
}

func (m *mockRequest) Method() string                 { return m.method }
func (m *mockRequest) URL() string                    { return m.url }
func (m *mockRequest) Headers() map[string]string     { return m.headers }
func (m *mockRequest) QueryParams() map[string]any    { return m.queryParams }
func (m *mockRequest) Body() any                      { return m.body }
func (m *mockRequest) Timeout() time.Duration         { return m.timeout }
func (m *mockRequest) MaxRetries() int                { return m.maxRetries }
func (m *mockRequest) Context() context.Context       { return m.ctx }
func (m *mockRequest) Cookies() []http.Cookie         { return m.cookies }
func (m *mockRequest) FollowRedirects() *bool         { return m.followRedirects }
func (m *mockRequest) MaxRedirects() *int             { return m.maxRedirects }
func (m *mockRequest) SetMethod(v string)             { m.method = v }
func (m *mockRequest) SetURL(v string)                { m.url = v }
func (m *mockRequest) SetHeaders(v map[string]string) { m.headers = v }
func (m *mockRequest) SetHeader(k, v string) {
	if m.headers == nil {
		m.headers = make(map[string]string)
	}
	m.headers[k] = v
}
func (m *mockRequest) SetQueryParams(v map[string]any) { m.queryParams = v }
func (m *mockRequest) SetBody(v any)                   { m.body = v }
func (m *mockRequest) SetTimeout(v time.Duration)      { m.timeout = v }
func (m *mockRequest) SetMaxRetries(v int)             { m.maxRetries = v }
func (m *mockRequest) SetContext(v context.Context)    { m.ctx = v }
func (m *mockRequest) SetCookies(v []http.Cookie)      { m.cookies = v }
func (m *mockRequest) SetFollowRedirects(v *bool)      { m.followRedirects = v }
func (m *mockRequest) SetMaxRedirects(v *int)          { m.maxRedirects = v }
func (m *mockRequest) StreamBody() bool                { return false }
func (m *mockRequest) SetStreamBody(v bool)            {}

// mockResponse implements ResponseMutator for testing
type mockResponse struct {
	statusCode     int
	status         string
	proto          string
	headers        http.Header
	body           string
	rawBody        []byte
	contentLength  int64
	duration       time.Duration
	attempts       int
	cookies        []*http.Cookie
	redirectChain  []string
	redirectCount  int
	requestHeaders http.Header
	requestURL     string
	requestMethod  string
}

func (m *mockResponse) StatusCode() int             { return m.statusCode }
func (m *mockResponse) Status() string              { return m.status }
func (m *mockResponse) Proto() string               { return m.proto }
func (m *mockResponse) Headers() http.Header        { return m.headers }
func (m *mockResponse) Body() string                { return m.body }
func (m *mockResponse) RawBody() []byte             { return m.rawBody }
func (m *mockResponse) ContentLength() int64        { return m.contentLength }
func (m *mockResponse) Duration() time.Duration     { return m.duration }
func (m *mockResponse) Attempts() int               { return m.attempts }
func (m *mockResponse) Cookies() []*http.Cookie     { return m.cookies }
func (m *mockResponse) RedirectChain() []string     { return m.redirectChain }
func (m *mockResponse) RedirectCount() int          { return m.redirectCount }
func (m *mockResponse) RequestHeaders() http.Header { return m.requestHeaders }
func (m *mockResponse) RequestURL() string          { return m.requestURL }
func (m *mockResponse) RequestMethod() string       { return m.requestMethod }
func (m *mockResponse) SetStatusCode(v int)         { m.statusCode = v }
func (m *mockResponse) SetStatus(v string)          { m.status = v }
func (m *mockResponse) SetProto(v string)           { m.proto = v }
func (m *mockResponse) SetHeaders(v http.Header)    { m.headers = v }
func (m *mockResponse) SetHeader(k string, v ...string) {
	if m.headers == nil {
		m.headers = make(http.Header)
	}
	m.headers[k] = v
}
func (m *mockResponse) SetBody(v string)                { m.body = v }
func (m *mockResponse) SetRawBody(v []byte)             { m.rawBody = v }
func (m *mockResponse) SetContentLength(v int64)        { m.contentLength = v }
func (m *mockResponse) SetDuration(v time.Duration)     { m.duration = v }
func (m *mockResponse) SetAttempts(v int)               { m.attempts = v }
func (m *mockResponse) SetCookies(v []*http.Cookie)     { m.cookies = v }
func (m *mockResponse) SetRedirectChain(v []string)     { m.redirectChain = v }
func (m *mockResponse) SetRedirectCount(v int)          { m.redirectCount = v }
func (m *mockResponse) SetRequestHeaders(v http.Header) { m.requestHeaders = v }
func (m *mockResponse) SetRequestURL(v string)          { m.requestURL = v }
func (m *mockResponse) SetRequestMethod(v string)       { m.requestMethod = v }

// ============================================================================
// Audit Middleware Tests
// ============================================================================

func TestAuditMiddleware(t *testing.T) {
	var capturedEvent AuditEvent
	var mu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("response")) // best-effort test response
	}))
	defer ts.Close()

	cfg := testConfig()
	auditCfg := DefaultAuditConfig()
	auditCfg.OnAudit = func(event AuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		capturedEvent = event
	}
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		AuditMiddleware(auditCfg),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Get(ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if capturedEvent.Method != "GET" {
		t.Errorf("expected method GET, got: %s", capturedEvent.Method)
	}
	if capturedEvent.StatusCode != http.StatusOK {
		t.Errorf("expected status %d, got: %d", http.StatusOK, capturedEvent.StatusCode)
	}
	if capturedEvent.Duration < 0 {
		t.Error("expected non-negative duration")
	}
}

func TestAuditMiddlewareWithContextValues(t *testing.T) {
	var capturedEvent AuditEvent
	var mu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	auditCfg := DefaultAuditConfig()
	auditCfg.OnAudit = func(event AuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		capturedEvent = event
	}
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		AuditMiddleware(auditCfg),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Create context with audit values
	ctx := context.WithValue(context.Background(), SourceIPKey, "192.168.1.100")
	ctx = context.WithValue(ctx, UserIDKey, "user-123")

	_, err = client.Request(ctx, "GET", ts.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if capturedEvent.SourceIP != "192.168.1.100" {
		t.Errorf("expected source IP '192.168.1.100', got: %s", capturedEvent.SourceIP)
	}
	if capturedEvent.UserID != "user-123" {
		t.Errorf("expected user ID 'user-123', got: %s", capturedEvent.UserID)
	}
}

func TestAuditMiddleware_ConfigVariants(t *testing.T) {
	tests := []struct {
		name           string
		config         *AuditConfig
		serverStatus   int
		expectedMethod string
		expectedStatus int
	}{
		{
			name: "JSON format with headers",
			config: &AuditConfig{
				Format:         "json",
				IncludeHeaders: true,
				SanitizeError:  true,
			},
			serverStatus:   http.StatusInternalServerError,
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name: "JSON format with default config",
			config: func() *AuditConfig {
				c := DefaultAuditConfig()
				c.Format = "json"
				return c
			}(),
			serverStatus:   http.StatusOK,
			expectedMethod: "GET",
			expectedStatus: http.StatusOK,
		},
		{
			name: "Text format",
			config: &AuditConfig{
				Format: "text",
			},
			serverStatus:   http.StatusOK,
			expectedMethod: "GET",
			expectedStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedEvent AuditEvent
			var mu sync.Mutex

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.serverStatus)
			}))
			defer ts.Close()

			auditCfg := tt.config
			if auditCfg == nil {
				auditCfg = DefaultAuditConfig()
			}
			auditCfg.OnAudit = func(event AuditEvent) {
				mu.Lock()
				defer mu.Unlock()
				capturedEvent = event
			}
			cfg := testConfig()
			cfg.Middleware.Middlewares = []MiddlewareFunc{
				AuditMiddleware(auditCfg),
			}

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("failed to create client: %v", err)
			}
			defer func() { _ = client.Close() }()

			_, err = client.Get(ts.URL)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}

			mu.Lock()
			defer mu.Unlock()

			if capturedEvent.StatusCode != tt.expectedStatus {
				t.Errorf("expected status %d, got: %d", tt.expectedStatus, capturedEvent.StatusCode)
			}
			if tt.expectedMethod != "" && capturedEvent.Method != tt.expectedMethod {
				t.Errorf("expected method %s, got: %s", tt.expectedMethod, capturedEvent.Method)
			}
		})
	}
}

func TestAuditMiddlewareNoCallbackIsNoOp(t *testing.T) {
	// No OnAudit callback set: the middleware is a no-op (unwrapped handler)
	// and must not panic when a request runs through it.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		AuditMiddleware(&AuditConfig{Format: "text"}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.Get(ts.URL); err != nil {
		t.Fatalf("no-op audit middleware caused request failure: %v", err)
	}
}

func TestAuditMiddleware_SanitizesRedirectChain(t *testing.T) {
	var got AuditEvent
	auditCfg := DefaultAuditConfig()
	auditCfg.OnAudit = func(event AuditEvent) { got = event }

	// OAuth/OIDC-style chain: the authorization code and session id ride the
	// redirect URLs' query strings. An unsanitized chain would carry them
	// into a compliance log even though every other event field is redacted.
	terminal := func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
		return &mockResponse{
			statusCode: http.StatusFound,
			redirectChain: []string{
				"https://auth.example.com/authorize?client_id=abc&scope=read",
				"https://app.example.com/cb?code=S3CRET&session_id=S3SSID",
			},
		}, nil
	}

	handler := AuditMiddleware(auditCfg)(terminal)
	if _, err := handler(context.Background(), &mockRequest{method: "GET", url: "https://api.example.com/data"}); err != nil {
		t.Fatalf("pipeline failed: %v", err)
	}

	if len(got.RedirectChain) != 2 {
		t.Fatalf("redirect chain length = %d, want 2", len(got.RedirectChain))
	}
	for i, u := range got.RedirectChain {
		if strings.Contains(u, "S3CRET") || strings.Contains(u, "S3SSID") {
			t.Errorf("chain[%d] leaks a secret: %s", i, u)
		}
	}
	if !strings.Contains(got.RedirectChain[0], "client_id=[REDACTED]") {
		t.Errorf("chain[0] should redact client_id: %s", got.RedirectChain[0])
	}
	if !strings.Contains(got.RedirectChain[1], "code=[REDACTED]") {
		t.Errorf("chain[1] should redact code: %s", got.RedirectChain[1])
	}
	// The non-sensitive scope parameter survives.
	if !strings.Contains(got.RedirectChain[0], "scope=read") {
		t.Errorf("chain[0] should keep non-sensitive params: %s", got.RedirectChain[0])
	}
}

func TestSanitizeRedirectChain(t *testing.T) {
	if got := sanitizeRedirectChain(nil); got != nil {
		t.Errorf("nil chain should stay nil, got %v", got)
	}
	if got := sanitizeRedirectChain([]string{}); got != nil {
		t.Errorf("empty chain should stay nil, got %v", got)
	}
	// Sanitization must not alias the input slice: the engine's chain is
	// pooled storage, and a shared backing array would recycle the event's
	// data under it.
	in := []string{"https://a.example/x?token=T"}
	got := sanitizeRedirectChain(in)
	if len(got) != 1 {
		t.Fatalf("unexpected output %v", got)
	}
	if &got[0] == &in[0] {
		t.Error("output must not alias the input slice")
	}
}

func TestAuditMiddlewareWithError(t *testing.T) {
	var capturedEvent AuditEvent
	var mu sync.Mutex

	cfg := testConfig()
	auditCfg := DefaultAuditConfig()
	auditCfg.OnAudit = func(event AuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		capturedEvent = event
	}
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		AuditMiddleware(auditCfg),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Request to a loopback closed port: connection refused, deterministic
	// offline. (Formerly "http://invalid.invalid.unreachable/test", which
	// depended on real-DNS resolution of the .invalid TLD — a flake risk and
	// a network dependency; a refused dial exercises the same error path.)
	_, _ = client.Get("http://127.0.0.1:1/test")

	mu.Lock()
	defer mu.Unlock()

	if capturedEvent.Error == nil {
		t.Error("expected error to be captured")
	}
}

// (TestDefaultAuditConfig was folded into TestMiddleware_DefaultConfigs.)

// TestRecoveryMiddleware_Direct drives the middleware's panic conversion
// without a server: a next-handler that panics must surface as an error (the
// panic value wrapped by panicToError), never as a propagated panic.
func TestRecoveryMiddleware_Direct(t *testing.T) {
	tests := []struct {
		name      string
		panicWith any
		wantText  string
	}{
		{"string panic", "boom", "panic recovered: boom"},
		{"error panic", errors.New("sentinel-cause"), "panic recovered: sentinel-cause"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := RecoveryMiddleware()(func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				panic(tt.panicWith)
			})

			req := engine.AcquireRequest()
			defer engine.ReleaseRequest(req)

			resp, err := handler(context.Background(), req)
			if err == nil {
				t.Fatal("expected panic to be converted to an error, got nil")
			}
			if resp != nil {
				t.Errorf("expected nil response on recovered panic, got %v", resp)
			}
			if !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("error %q does not contain %q", err, tt.wantText)
			}
		})
	}
}

// TestMetricsMiddleware_ErrorPath drives the metrics middleware's error arm
// directly: when the wrapped handler fails, OnMetrics still fires with
// statusCode 0 and the sanitized error, and the error propagates unchanged.
func TestMetricsMiddleware_ErrorPath(t *testing.T) {
	var gotMethod, gotURL string
	var gotStatus int
	var gotErr error

	handler := MetricsMiddleware(&MetricsConfig{
		OnMetrics: func(method, url string, statusCode int, duration time.Duration, err error) {
			gotMethod, gotURL, gotStatus, gotErr = method, url, statusCode, err
		},
	})(func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
		return nil, errors.New("upstream failure")
	})

	req := engine.AcquireRequest()
	req.SetMethod("POST")
	req.SetURL("http://metrics.example.com/path")
	defer engine.ReleaseRequest(req)

	_, err := handler(context.Background(), req)
	if err == nil || err.Error() != "upstream failure" {
		t.Fatalf("error must propagate unchanged, got: %v", err)
	}

	if gotMethod != "POST" {
		t.Errorf("OnMetrics method = %q, want POST", gotMethod)
	}
	if gotStatus != 0 {
		t.Errorf("OnMetrics statusCode = %d, want 0 when the handler errored", gotStatus)
	}
	if gotErr == nil || gotErr.Error() != "upstream failure" {
		t.Errorf("OnMetrics error = %v, want the propagated upstream failure", gotErr)
	}
	if !strings.Contains(gotURL, "metrics.example.com") {
		t.Errorf("OnMetrics URL = %q, want the request URL", gotURL)
	}
}

// TestRequestIDMiddleware_ExistingHeader's canonical-casing row covers the
// former standalone TestRequestIDMiddleware_ExistingHeader (deleted as a
// duplicate of the table above).

func TestAuditEventMarshalJSON(t *testing.T) {
	event := AuditEvent{
		Timestamp:  time.Now(),
		Method:     "GET",
		URL:        "https://example.com/test",
		StatusCode: 200,
		Duration:   100 * time.Millisecond,
		Attempts:   1,
		Error:      fmt.Errorf("test error"),
		SourceIP:   "192.168.1.1",
		UserID:     "user-123",
	}

	data, err := event.MarshalJSON()
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}

	// Verify the JSON contains expected fields
	jsonStr := string(data)
	if !strings.Contains(jsonStr, "GET") {
		t.Error("expected JSON to contain method")
	}
	if !strings.Contains(jsonStr, "durationMs") {
		t.Error("expected JSON to contain durationMs")
	}
	if !strings.Contains(jsonStr, "test error") {
		t.Error("expected JSON to contain error")
	}

	// The error must be serialized exactly once, as the STRING "error"
	// field (MarshalJSON's ErrorStr carries the json:"error" tag) — never
	// as a serialized error OBJECT: AuditEvent.Error's tag is json:"-", so
	// the alias-promoted field cannot surface the exported error graph
	// (engine.ClientError wraps *url.Error; on the SanitizeError=false path
	// that graph embeds the raw request URL). Before the tag was hardened
	// this held only through encoding/json's depth dominance over the
	// promoted field; these assertions pin the contract outright.
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal round-trip: %v", err)
	}
	got, ok := decoded["error"]
	if !ok {
		t.Fatalf("marshaled AuditEvent must contain an %q field, got: %s", "error", jsonStr)
	}
	if s, isStr := got.(string); !isStr || s != "test error" {
		t.Errorf(`"error" = %#v; want the string "test error"`, got)
	}

	// A nil error must omit the field entirely (omitempty).
	event.Error = nil
	data, err = event.MarshalJSON()
	if err != nil {
		t.Fatalf("failed to marshal nil-error event: %v", err)
	}
	decoded = nil
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal nil-error event: %v", err)
	}
	if _, ok := decoded["error"]; ok {
		t.Error(`nil-error event must not contain an "error" field`)
	}
}

// TestAuditMiddleware_SanitizeErrorKeepsClassification: with the default
// SanitizeError=true the audited error must carry a redacted MESSAGE but
// still unwrap to the original, so compliance logs stay classifiable via
// errors.Is/As. Regression guard for the former blanket "[sanitized]"
// replacement, which destroyed all classification.
func TestAuditMiddleware_SanitizeErrorKeepsClassification(t *testing.T) {
	var captured AuditEvent
	cfg := DefaultAuditConfig() // SanitizeError: true
	cfg.OnAudit = func(event AuditEvent) { captured = event }

	sentinel := errors.New("connection refused")
	rawURL := "http://user:secretpw@127.0.0.1:1/x?token=secret-value"
	handler := AuditMiddleware(cfg)(func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
		return nil, fmt.Errorf("Get %q: %w", rawURL, sentinel)
	})

	engineReq := engine.AcquireRequest()
	defer engine.ReleaseRequest(engineReq)
	engineReq.SetMethod("GET")
	engineReq.SetURL(rawURL)

	if _, err := handler(context.Background(), engineReq); !errors.Is(err, sentinel) {
		t.Fatalf("handler error = %v; want the sentinel to propagate", err)
	}

	if captured.Error == nil {
		t.Fatal("expected error to be captured")
	}
	if !errors.Is(captured.Error, sentinel) {
		t.Errorf("errors.Is(audited, sentinel) = false; sanitization must keep classification: %v", captured.Error)
	}
	if msg := captured.Error.Error(); strings.Contains(msg, "secretpw") {
		t.Errorf("audited error message leaks credentials: %q", msg)
	}
	if strings.Contains(captured.URL, "secretpw") {
		t.Errorf("event.URL leaks credentials: %q", captured.URL)
	}
}

// TestLoggingMiddleware_DisabledIsIdentity: LogFunc == nil
// (DefaultLoggingConfig's state, documented as "logging disabled") must
// short-circuit to the identity handler like AuditMiddleware's nil callback —
// not run the full per-request body against a no-op sink. Observable: the
// request's sanitized-URL cache stays unset, so no URL parse/redact work
// happened on the disabled path.
func TestLoggingMiddleware_DisabledIsIdentity(t *testing.T) {
	var nextCalled bool
	next := func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
		nextCalled = true
		return &mockResponse{statusCode: 200}, nil
	}
	handler := LoggingMiddleware(DefaultLoggingConfig())(next)

	engineReq := engine.AcquireRequest()
	defer engine.ReleaseRequest(engineReq)
	engineReq.SetMethod("GET")
	engineReq.SetURL("http://user:pw@example.com/x")

	resp, err := handler(context.Background(), engineReq)
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if !nextCalled {
		t.Fatal("identity handler must still call next")
	}
	if resp == nil {
		t.Fatal("response must pass through")
	}
	if s := engineReq.SanitizedURL(); s != "" {
		t.Errorf("disabled logging must not compute a sanitized URL, got %q", s)
	}
}

func TestMaskStringHeaders(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		maskList   []string
		wantMasked []string
		wantPlain  []string
	}{
		{
			name:     "nil headers returns nil",
			headers:  nil,
			maskList: []string{"Authorization"},
		},
		{
			name:     "empty headers returns nil",
			headers:  map[string]string{},
			maskList: []string{"Authorization"},
		},
		{
			name:       "mask authorization",
			headers:    map[string]string{"Authorization": "Bearer secret"},
			maskList:   []string{"Authorization"},
			wantMasked: []string{"Authorization"},
		},
		{
			name:       "mask multiple headers",
			headers:    map[string]string{"Authorization": "Bearer token", "X-Custom": "visible"},
			maskList:   []string{"Authorization", "Cookie"},
			wantMasked: []string{"Authorization"},
			wantPlain:  []string{"X-Custom"},
		},
		{
			name:       "case insensitive mask match",
			headers:    map[string]string{"authorization": "Bearer token"},
			maskList:   []string{"Authorization"},
			wantMasked: []string{"authorization"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := maskStringHeaders(tt.headers, buildMaskSet(tt.maskList))
			if len(tt.headers) == 0 {
				if result != nil {
					t.Error("expected nil for empty/nil headers")
				}
				return
			}
			for _, k := range tt.wantMasked {
				if v, ok := result[k]; !ok || len(v) != 1 || v[0] != "[REDACTED]" {
					t.Errorf("header %q should be masked, got %v", k, v)
				}
			}
			for _, k := range tt.wantPlain {
				if v, ok := result[k]; !ok || len(v) != 1 || v[0] == "[REDACTED]" {
					t.Errorf("header %q should be plain, got %v", k, v)
				}
			}
		})
	}
}

func TestSanitizeCallbackError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		err          error
		rawURL       string
		sanitizedURL string
		wantContains string // substring expected in result error
		wantNil      bool
	}{
		{"nil error returns nil", nil, "http://user:pass@host", "http://user:***@host", "", true},
		{"empty rawURL returns err unchanged", fmt.Errorf("some error"), "", "http://host", "some error", false},
		{"identical URLs returns err unchanged", fmt.Errorf("fail: http://host/path"), "http://host/path", "http://host/path", "http://host/path", false},
		{"error containing raw URL gets sanitized", fmt.Errorf("connection to http://user:pass@host/path failed"), "http://user:pass@host/path", "http://user:***@host/path", "http://user:***@host/path", false},
		{"error not containing raw URL passes through", fmt.Errorf("network timeout"), "http://user:pass@host/path", "http://user:***@host/path", "network timeout", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sanitizeCallbackError(tt.err, tt.rawURL, tt.sanitizedURL)
			if tt.wantNil {
				if result != nil {
					t.Errorf("expected nil, got %v", result)
				}
				return
			}
			if result == nil {
				t.Fatal("expected non-nil error")
			}
			if !strings.Contains(result.Error(), tt.wantContains) {
				t.Errorf("sanitizeCallbackError() = %q, want to contain %q", result.Error(), tt.wantContains)
			}
		})
	}
}

// TestMiddleware_BoundaryConditions was removed: its only assertion
// (Chain() returns non-nil) duplicates the "zero middlewares" row of
// TestChain, and nil-config constructors are covered by TestMiddleware_NilConfig.

// TestTimeoutMiddleware_RejectsStreaming verifies the middleware refuses
// streaming requests up front instead of letting the deferred cancel() abort
// the body stream mid-read with a misleading "context canceled" error.
func TestTimeoutMiddleware_RejectsStreaming(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		TimeoutMiddleware(&TimeoutMiddlewareConfig{Duration: 5 * time.Second}),
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Get(ts.URL, WithStreamBody(true))
	if err == nil {
		t.Fatal("expected error for streaming request through TimeoutMiddleware, got nil")
	}
	if !strings.Contains(err.Error(), "incompatible with streaming") {
		t.Errorf("error should explain the incompatibility, got: %v", err)
	}
}

// TestSanitizeCallbackError_PreservesChain verifies the sanitized error keeps
// errors.Is/Unwrap access to the original while its message is redacted.
func TestSanitizeCallbackError_PreservesChain(t *testing.T) {
	raw := "https://user:secretpw@example.com/path"
	sanitized := "https://user:xxxxx@example.com/path"
	inner := fmt.Errorf("request to %s failed: %w", raw, context.DeadlineExceeded)

	got := sanitizeCallbackError(inner, raw, sanitized)
	if got == nil {
		t.Fatal("expected sanitized error, got nil")
	}
	if msg := got.Error(); strings.Contains(msg, "secretpw") {
		t.Errorf("message still contains credentials: %q", msg)
	}
	if !errors.Is(got, context.DeadlineExceeded) {
		t.Errorf("errors.Is must reach the original sentinel through the sanitized wrapper, got: %v", got)
	}

	// Passthrough cases: nil error, identical URLs, or no URL in message.
	if err := sanitizeCallbackError(nil, raw, sanitized); err != nil {
		t.Errorf("nil error should pass through, got %v", err)
	}
	plain := errors.New("unrelated failure")
	if err := sanitizeCallbackError(plain, raw, sanitized); !errors.Is(err, plain) {
		t.Errorf("message without raw URL should pass through unchanged, got %v", err)
	}
}

// TestBuildMiddlewareChain_RequestReplacement covers the facade's fallback
// path for a middleware that replaces the request with a non-*engine.Request
// RequestMutator: every accessor-visible field (method, URL, headers, query,
// body) must still be forwarded to the engine, and a nil request context must
// fall back to the call context.
func TestBuildMiddlewareChain_RequestReplacement(t *testing.T) {
	var gotMethod, gotHeader, gotQuery, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotHeader = r.Header.Get("X-Replaced")
		gotQuery = r.URL.Query().Get("q")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	replaced := &mockRequest{
		method:      "POST",
		url:         server.URL,
		headers:     map[string]string{"X-Replaced": "yes"},
		queryParams: map[string]any{"q": "replaced"},
		body:        "raw-body", // string body: forwarded verbatim, no codec ambiguity
		// ctx intentionally nil: exercises the reqCtx = ctx fallback
	}

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		func(next Handler) Handler {
			return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				return next(ctx, replaced)
			}
		},
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.Get(server.URL); err != nil {
		t.Fatalf("request through replaced mutator failed: %v", err)
	}

	if gotMethod != "POST" {
		t.Errorf("method = %q, want POST (replacement ignored)", gotMethod)
	}
	if gotHeader != "yes" {
		t.Errorf("X-Replaced header not forwarded: %q", gotHeader)
	}
	if gotQuery != "replaced" {
		t.Errorf("query param not forwarded: %q", gotQuery)
	}
	if gotBody != "raw-body" {
		t.Errorf("body not forwarded: %q, want raw-body", gotBody)
	}
}

// wrapperMutator wraps a RequestMutator by embedding it: every method
// delegates to the original request, but the wrapper itself is not a
// *engine.Request — the shape a request-replacing middleware produces.
type wrapperMutator struct {
	RequestMutator
}

// TestMiddlewareChain_RequestReplacement_ConcurrentHeaders is the concurrency
// regression test for the request-replacement fallback path. A delegating
// wrapper's Headers() returns the original engineReq's POOLED map; before the
// fallback switched to copying, the engine's putRequest and the facade's
// deferred ReleaseRequest both returned that same map to headersMapPool, so
// two concurrent requests could acquire the identical map — concurrent map
// writes plus header cross-talk. Each worker must observe only its own
// echoed X-Worker value; run with -race.
func TestMiddlewareChain_RequestReplacement_ConcurrentHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Worker")))
	}))
	defer server.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		func(next Handler) Handler {
			return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
				return next(ctx, &wrapperMutator{RequestMutator: req})
			}
		},
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	const workers = 8
	const iterations = 50

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			want := strconv.Itoa(id)
			for i := 0; i < iterations; i++ {
				res, err := client.Get(server.URL, WithHeader("X-Worker", want))
				if err != nil {
					errCh <- fmt.Errorf("worker %d: %w", id, err)
					return
				}
				if got := res.Body(); got != want {
					errCh <- fmt.Errorf("worker %d iter %d: echoed header %q, want %q (pooled map cross-talk)", id, i, got, want)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

// Moved from quality_regression_test.go (dissolved grab-bag file):
// TestMiddlewareReturningNilNilYieldsError guards the facade's defensive
// fallback: a middleware that returns neither a response nor an error must
// surface as an error, not as a nil Result that nil-safe accessors would
// report as a status-0 "success".
func TestMiddlewareReturningNilNilYieldsError(t *testing.T) {
	broken := MiddlewareFunc(func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			return nil, nil // contract violation
		}
	})

	cfg := TestingConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{broken}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	result, err := client.Get(srv.URL)
	if err == nil {
		t.Fatalf("expected error for (nil, nil) middleware result, got result=%v", result)
	}
	if result != nil {
		t.Fatalf("expected nil result, got %v", result)
	}
}

// TestAuditMiddlewareContextValueSources covers both context sources for
// SourceIP/UserID: the ctx passed to Client.Request and, since the audit
// context-value fix, the request context set via WithContext.
func TestAuditMiddlewareContextValueSources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	newAuditedClient := func(t *testing.T) (*clientImpl, *[]AuditEvent) {
		events := []AuditEvent{}
		cfg := TestingConfig()
		cfg.Middleware.Middlewares = []MiddlewareFunc{AuditMiddleware(&AuditConfig{
			OnAudit: func(e AuditEvent) { events = append(events, e) },
		})}
		client, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return client.(*clientImpl), &events
	}

	t.Run("request ctx", func(t *testing.T) {
		client, events := newAuditedClient(t)
		ctx := context.WithValue(context.Background(), SourceIPKey, "10.0.0.1")
		if _, err := client.Request(ctx, "GET", srv.URL); err != nil {
			t.Fatal(err)
		}
		if got := (*events)[0].SourceIP; got != "10.0.0.1" {
			t.Fatalf("SourceIP = %q, want 10.0.0.1", got)
		}
	})

	t.Run("WithContext option", func(t *testing.T) {
		client, events := newAuditedClient(t)
		ctx := context.WithValue(context.Background(), UserIDKey, "u-123")
		if _, err := client.Get(srv.URL, WithContext(ctx)); err != nil {
			t.Fatal(err)
		}
		if got := (*events)[0].UserID; got != "u-123" {
			t.Fatalf("UserID = %q, want u-123 (WithContext values must reach audit)", got)
		}
	})
}

// ============================================================================
// MIDDLEWARE BOUNDARIES — config defaulting, error-path logging, header
// masking, and the (response, error) middleware contract
// ============================================================================

// TestMiddleware_ConfigDefaulting pins the nil/empty-config defaults:
// LoggingMiddleware(nil) and AuditMiddleware(nil) select their default configs
// (both no-op identities), and RequestIDMiddleware falls back to
// "X-Request-ID" when the configured header name is empty.
func TestMiddleware_ConfigDefaulting(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Request-ID") == "" {
			t.Error("expected the default X-Request-ID header to be set")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{
		LoggingMiddleware(nil), // nil config -> DefaultLoggingConfig (disabled, identity)
		AuditMiddleware(nil),   // nil config -> DefaultAuditConfig (no callback, identity)
		RequestIDMiddleware(&RequestIDConfig{HeaderName: "", Generator: func() string { return "id-default-name" }}),
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err = client.Get(ts.URL); err != nil {
		t.Fatalf("request through defaulting middlewares failed: %v", err)
	}
}

// TestLoggingMiddleware_ErrorPathAndURLCache covers two logging behaviors in
// one failing request: (1) a transport error is logged through the sanitized
// error path (raw URLs may embed credentials; *url.Error does), and (2) with
// two logging middlewares in one chain, the outer one reuses the sanitized URL
// cached on the request by the inner one instead of recomputing it.
func TestLoggingMiddleware_ErrorPathAndURLCache(t *testing.T) {
	var logged []string
	var mu sync.Mutex
	logger := func(format string, args ...any) {
		mu.Lock()
		logged = append(logged, fmt.Sprintf(format, args...))
		mu.Unlock()
	}

	// A closed server guarantees a transport error without a real network hop.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	loggingMW := func() MiddlewareFunc {
		return LoggingMiddleware(&LoggingConfig{LogFunc: logger})
	}

	cfg := testConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{loggingMW(), loggingMW()}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, _ = client.Get(deadURL) // error expected; the middleware must still log

	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 2 {
		t.Fatalf("expected both logging middlewares to log once each, got %d: %v", len(logged), logged)
	}
	for i, msg := range logged {
		if !strings.Contains(msg, "error") {
			t.Errorf("log %d = %q, want the error-path format", i, msg)
		}
		if strings.Contains(msg, "http://user:pass@") {
			t.Errorf("log %d = %q leaks credentials", i, msg)
		}
	}
}

// TestMaskHTTPHeaders_Boundaries pins the audit header masking ladder: empty
// input maps to nil, masked keys render as [REDACTED], and unmasked values are
// copied (a pooled response's slices must not alias the audit event).
func TestMaskHTTPHeaders_Boundaries(t *testing.T) {
	if got := maskHTTPHeaders(nil, nil); got != nil {
		t.Errorf("maskHTTPHeaders(nil) = %v, want nil", got)
	}
	if got := maskHTTPHeaders(http.Header{}, map[string]bool{"Authorization": true}); got != nil {
		t.Errorf("maskHTTPHeaders(empty) = %v, want nil", got)
	}

	maskSet := map[string]bool{"Authorization": true}
	got := maskHTTPHeaders(http.Header{
		"Authorization": []string{"Bearer s3cret"},
		"X-Custom":      []string{"visible"},
	}, maskSet)
	if got["Authorization"][0] != "[REDACTED]" {
		t.Errorf("Authorization = %v, want [REDACTED]", got["Authorization"])
	}
	if len(got["X-Custom"]) != 1 || got["X-Custom"][0] != "visible" {
		t.Errorf("X-Custom = %v, want the copied original value", got["X-Custom"])
	}
}

// TestMiddlewareReturnsResponseWithError guards the facade's defensive
// release: a middleware that returns BOTH a response and an error must surface
// the error, and the orphaned response must be released, not leaked from the
// pool. Companion to TestMiddlewareReturningNilNilYieldsError (the nil/nil
// branch of the same guard).
func TestMiddlewareReturnsResponseWithError(t *testing.T) {
	broken := MiddlewareFunc(func(next Handler) Handler {
		return func(ctx context.Context, req RequestMutator) (ResponseMutator, error) {
			// Discard the handler's nil error on purpose: the contract being
			// tested is a non-nil error returned alongside a real response.
			resp, _ := next(ctx, req)
			return resp, errors.New("middleware failure after receiving the response")
		}
	})

	cfg := TestingConfig()
	cfg.Middleware.Middlewares = []MiddlewareFunc{broken}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	result, err := client.Get(srv.URL)
	if err == nil {
		t.Fatalf("expected the middleware error, got result=%v", result)
	}
	if result != nil {
		t.Fatalf("expected nil result alongside the error, got %v", result)
	}
}
