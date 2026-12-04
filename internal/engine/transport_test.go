package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
)

// ============================================================================
// TRANSPORT LAYER TESTS
// ============================================================================

// TestTransport_Creation was folded into TestNewTransport_ErrorPaths as the
// "valid config" row (the standalone test only asserted non-nil on success).

func TestTransport_HTTPRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"message":"success"}`))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true,
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
}

func TestTransport_TLSConfiguration(t *testing.T) {
	// Create HTTPS test server
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true, Connection: connection.Config{MinTLSVersion: tls.VersionTLS12,
			MaxTLSVersion:      tls.VersionTLS13,
			InsecureSkipVerify: true}, // For testing
	}

	connConfig := testConnectionConfig()
	connConfig.InsecureSkipVerify = true // For testing
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
}

func TestTransport_Timeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second) // Exceed timeout duration
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	config := &Config{
		Timeout: 500 * time.Millisecond, // Short timeout

		ValidateURL:     true,
		ValidateHeaders: true,
	}

	connConfig := testConnectionConfig()
	connConfig.DialTimeout = 500 * time.Millisecond
	connConfig.ResponseHeaderTimeout = 500 * time.Millisecond
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	start := time.Now()
	_, err = transport.RoundTrip(req)
	duration := time.Since(start)

	if err == nil {
		t.Error("Expected timeout error, got nil")
	}

	if duration > 1*time.Second {
		t.Errorf("Request took too long to timeout: %v", duration)
	}
}

// TestTransport_ConnectionReuse verifies keep-alive pooling with a REAL reuse
// assertion: a wrapping dialer counts TCP dials, and 5 sequential requests to
// the same server must produce exactly one connection (success-only checks
// previously could not distinguish reuse from five fresh connections).
func TestTransport_ConnectionReuse(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true,
	}

	connConfig := testConnectionConfig()
	connConfig.MaxIdleConns = 10
	connConfig.MaxIdleConnsPerHost = 5
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	// Wrap the underlying dialer so every TCP dial is observable. The pooled
	// http.Transport is quiescent at this point, so swapping DialContext
	// cannot race an in-flight connection.
	var dials atomic.Int32
	origDial := transport.transport.DialContext
	if origDial == nil {
		origDial = (&net.Dialer{}).DialContext
	}
	transport.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return origDial(ctx, network, addr)
	}

	// Send multiple requests to the same server
	for i := range 5 {
		req, err := http.NewRequest("GET", server.URL, nil)
		if err != nil {
			t.Fatalf("Failed to create request: %v", err)
		}

		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatalf("Request %d failed: %v", i, err)
		}
		// Drain to EOF before Close: on the early-Close path net/http
		// returns the connection to the idle pool ASYNCHRONOUSLY (the
		// readLoop drains remaining bytes within a 50ms budget, after
		// Close has already returned), so an immediately following
		// request races the readLoop for the pool slot and intermittently
		// dials a second connection — the flake this test used to show.
		// Reading to EOF takes the synchronous put-idle-first path and
		// makes reuse deterministic.
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != 200 {
			t.Errorf("Request %d: expected status 200, got %d", i, resp.StatusCode)
		}
	}

	if requestCount != 5 {
		t.Errorf("Expected 5 requests, server received %d", requestCount)
	}
	if got := dials.Load(); got != 1 {
		t.Errorf("Dials = %d, want exactly 1 (5 requests must reuse the keep-alive connection)", got)
	}
}

func TestTransport_Close(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true,
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}

	// Test close
	err = transport.Close()
	if err != nil {
		t.Errorf("Failed to close transport: %v", err)
	}

	// Test repeated close
	err = transport.Close()
	if err != nil {
		t.Errorf("Second close should not error: %v", err)
	}
}

func TestTransport_UserAgent(t *testing.T) {
	var receivedUserAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUserAgent = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true,
		UserAgent:       "TestClient/1.0",
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	// Set User-Agent
	if config.UserAgent != "" {
		req.Header.Set("User-Agent", config.UserAgent)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if receivedUserAgent != "TestClient/1.0" {
		t.Errorf("Expected User-Agent 'TestClient/1.0', got '%s'", receivedUserAgent)
	}
}

func TestTransport_Headers(t *testing.T) {
	var receivedHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true,
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	// Set custom headers
	req.Header.Set("X-Custom-Header", "test-value")
	req.Header.Set("Accept", "application/json")

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if receivedHeaders.Get("X-Custom-Header") != "test-value" {
		t.Errorf("Expected X-Custom-Header 'test-value', got '%s'", receivedHeaders.Get("X-Custom-Header"))
	}

	if receivedHeaders.Get("Accept") != "application/json" {
		t.Errorf("Expected Accept 'application/json', got '%s'", receivedHeaders.Get("Accept"))
	}
}

// ============================================================================
// Redirect Settings Tests
// ============================================================================

func TestRedirectSettings_AddAndGetChain(t *testing.T) {
	t.Run("Empty chain", func(t *testing.T) {
		s := &redirectSettings{}
		chain := s.getChain()
		if chain != nil {
			t.Errorf("Expected nil chain for empty settings, got %v", chain)
		}
	})

	t.Run("Inline chain only", func(t *testing.T) {
		s := &redirectSettings{}
		s.addRedirect("http://example.com/1")
		s.addRedirect("http://example.com/2")
		s.addRedirect("http://example.com/3")

		if s.chainLen != 3 {
			t.Errorf("Expected chain length 3, got %d", s.chainLen)
		}

		chain := s.getChain()
		if len(chain) != 3 {
			t.Fatalf("Expected chain length 3, got %d", len(chain))
		}

		expected := []string{"http://example.com/1", "http://example.com/2", "http://example.com/3"}
		for i, url := range expected {
			if chain[i] != url {
				t.Errorf("Chain[%d] = %s, expected %s", i, chain[i], url)
			}
		}
	})

	t.Run("Overflow to slice", func(t *testing.T) {
		s := &redirectSettings{}

		// Add more than maxInlineRedirects (8)
		for i := 0; i < 10; i++ {
			s.addRedirect("http://example.com/" + string(rune('0'+i)))
		}

		if s.chainLen != 10 {
			t.Errorf("Expected chain length 10, got %d", s.chainLen)
		}

		if s.overflowChain == nil {
			t.Error("Expected overflowChain to be allocated")
		}

		chain := s.getChain()
		if len(chain) != 10 {
			t.Errorf("Expected chain length 10, got %d", len(chain))
		}
	})

	t.Run("chainView mirrors getChain in both regimes", func(t *testing.T) {
		s := &redirectSettings{}
		if got := len(s.chainView()); got != 0 {
			t.Errorf("chainView on empty settings: len=%d, want 0", got)
		}

		// Adding 10 URLs crosses maxInlineRedirects (8), covering the inline
		// and overflow views in one sequence.
		urls := make([]string, 10)
		for i := range urls {
			urls[i] = fmt.Sprintf("http://example.com/%d", i)
			s.addRedirect(urls[i])
			if view := s.chainView(); len(view) != i+1 || view[i] != urls[i] {
				t.Fatalf("after %d adds: chainView[%d]=%q (len %d), want %q", i+1, i, view[i], len(view), urls[i])
			}
		}

		snapshot := s.getChain()
		view := s.chainView()
		if len(view) != len(snapshot) {
			t.Fatalf("chainView len=%d, getChain len=%d", len(view), len(snapshot))
		}
		for i := range snapshot {
			if view[i] != snapshot[i] {
				t.Errorf("chainView[%d]=%q, getChain[%d]=%q", i, view[i], i, snapshot[i])
			}
		}
	})
}

func TestRedirectSettings_Pool(t *testing.T) {
	// Get settings from pool
	s := getRedirectSettings()
	if s == nil {
		t.Fatal("Expected non-nil settings")
	}

	// Add some data
	s.addRedirect("http://example.com")
	s.followRedirects = true
	s.maxRedirects = 5

	// Return to pool
	putRedirectSettings(s)

	// Get again - should be reset
	s2 := getRedirectSettings()
	if s2.chainLen != 0 {
		t.Errorf("Expected chainLen 0, got %d", s2.chainLen)
	}
	if s2.followRedirects {
		t.Error("Expected followRedirects to be false")
	}
	if s2.maxRedirects != 0 {
		t.Errorf("Expected maxRedirects 0, got %d", s2.maxRedirects)
	}

	putRedirectSettings(s2)
	putRedirectSettings(nil) // Should not panic
}

// ============================================================================
// Redirect Validation Tests
// ============================================================================

func TestTransport_ValidateRedirectTarget(t *testing.T) {
	// Create transport with SSRF protection enabled
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: false}, // SSRF protection enabled
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	t.Run("Nil URL", func(t *testing.T) {
		err := transport.validateRedirectTarget(nil)
		if err == nil {
			t.Error("Expected error for nil URL")
		}
	})

	t.Run("Empty host", func(t *testing.T) {
		u, _ := url.Parse("http:///path")
		err := transport.validateRedirectTarget(u)
		if err == nil {
			t.Error("Expected error for empty host")
		}
	})

	t.Run("Localhost blocked", func(t *testing.T) {
		u, _ := url.Parse("http://localhost/path")
		err := transport.validateRedirectTarget(u)
		if err == nil {
			t.Error("Expected error for localhost")
		}
	})

	t.Run("Invalid scheme", func(t *testing.T) {
		u, _ := url.Parse("ftp://example.com/path")
		err := transport.validateRedirectTarget(u)
		if err == nil {
			t.Error("Expected error for invalid scheme")
		}
	})

	t.Run("Valid public URL", func(t *testing.T) {
		// Note: This test may fail if DNS resolution is not available
		// In a real test environment, you would mock the DNS lookup
		u, _ := url.Parse("http://example.com/path")
		// We can't fully test this without mocking DNS, so just verify it doesn't panic
		_ = transport.validateRedirectTarget(u)
	})
}

func TestTransport_SetRedirectPolicy(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: true},
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = transport.Close() }()

	ctx := context.Background()

	// Set redirect policy - now returns settings pointer
	_, settings := transport.SetRedirectPolicy(ctx, true, 5)
	defer putRedirectSettings(settings)

	// The chain lives on the settings object (should be empty initially —
	// GetRedirectChain was removed from the transport along with the ctx.Value
	// walk it performed; callers now read settings.getChain directly).
	chain := settings.getChain()
	if chain != nil {
		t.Errorf("Expected nil chain, got %v", chain)
	}
}

// TestTransport_SetRedirectPolicyCleanup was removed: SetRedirectPolicy has no
// cleanup function anymore (it returns *redirectSettings directly — covered by
// TestTransport_SetRedirectPolicy), and the putRedirectSettings pool contract
// is asserted by TestRedirectSettings_Pool.

// TestNewTransport_ErrorPaths covers the constructor guard clauses plus the
// valid-config success path (folded in from the former TestTransport_Creation).
func TestNewTransport_ErrorPaths(t *testing.T) {
	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	if _, err := newTransport(nil, poolManager); err == nil {
		t.Error("newTransport(nil config) should error")
	}
	if _, err := newTransport(&Config{}, nil); err == nil {
		t.Error("newTransport(nil pool) should error")
	}

	transport, err := newTransport(&Config{
		Timeout: 30 * time.Second,

		ValidateURL:     true,
		ValidateHeaders: true, Connection: connection.Config{AllowPrivateIPs: true, // Allow test server access
			EnableHTTP2: true},
	}, poolManager)
	if err != nil {
		t.Fatalf("newTransport(valid config) failed: %v", err)
	}
	defer func() { _ = transport.Close() }()

	if transport == nil {
		t.Error("Transport should not be nil")
	}
}

// TestCookieOverlayJar verifies manual cookies are layered onto (not written
// into) the shared jar: same-hostname requests receive them, other hosts do
// not, manual wins by name, and SetCookies only reaches the base jar.
func TestCookieOverlayJar(t *testing.T) {
	base, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	origin := &url.URL{Scheme: "http", Host: "api.example.com"}
	base.SetCookies(origin, []*http.Cookie{
		{Name: "jar-cookie", Value: "jar"},
		{Name: "shared-name", Value: "from-jar"},
	})

	req := &http.Request{Header: http.Header{}, URL: origin}
	req.AddCookie(&http.Cookie{Name: "manual", Value: "m1"})
	req.AddCookie(&http.Cookie{Name: "shared-name", Value: "from-manual"})
	overlay := newCookieOverlayJar(base, req, req.Cookies())

	// Same host: jar + manual, manual wins the name clash.
	sameHost := &url.URL{Scheme: "https", Host: "api.example.com"} // port/scheme differences are fine
	got := overlay.Cookies(sameHost)
	byName := map[string]string{}
	for _, c := range got {
		byName[c.Name] = c.Value
	}
	if byName["jar-cookie"] != "jar" || byName["manual"] != "m1" {
		t.Errorf("overlay merge wrong: %v", byName)
	}
	if byName["shared-name"] != "from-manual" {
		t.Errorf("manual cookie should win by name, got %q", byName["shared-name"])
	}

	// Other host: manual cookies must not leak.
	otherHost := &url.URL{Scheme: "https", Host: "other.example.net"}
	for _, c := range overlay.Cookies(otherHost) {
		if c.Name == "manual" || c.Name == "shared-name" && c.Value == "from-manual" {
			t.Errorf("manual cookie leaked to other host: %+v", c)
		}
	}

	// Manual cookies were never written into the base jar.
	for _, c := range base.Cookies(sameHost) {
		if c.Name == "manual" {
			t.Errorf("manual cookie persisted into base jar: %+v", c)
		}
	}

	// SetCookies forwards to the base jar (response cookies still stick).
	overlay.SetCookies(origin, []*http.Cookie{{Name: "resp", Value: "r1"}})
	found := false
	for _, c := range base.Cookies(origin) {
		if c.Name == "resp" {
			found = true
		}
	}
	if !found {
		t.Error("SetCookies did not forward to base jar")
	}

	// Co-located backing: each manual entry must be a distinct struct — a
	// write through one pointer may never be visible through another.
	overlay.manual[0].Value = "mutated"
	if overlay.manual[1].Value == "mutated" {
		t.Error("write through manual[0] visible in manual[1]: entries must not alias")
	}
}

// ============================================================================
// TRANSPORT INVARIANTS & ORIGIN COMPARISON
// (from the former low_batch_test.go and origin_test.go)
// ============================================================================

// TestHTTPClientNoTimeoutInvariant pins the pooled-header-poisoning defense:
// the stdlib Client wrapping the transport must NEVER carry a Timeout (a
// non-zero deadline makes Client.send fork the request, sharing the engine's
// pooled http.Header map with a Result-bound fork). See the INVARIANT comment
// in newTransport.
func TestHTTPClientNoTimeoutInvariant(t *testing.T) {
	pool, err := connection.NewPoolManager(connection.DefaultConfig())
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = pool.Close() }()
	tr, err := newTransport(&Config{}, pool)
	if err != nil {
		t.Fatalf("newTransport: %v", err)
	}
	if tr.httpClient.Timeout != 0 {
		t.Errorf("httpClient.Timeout = %v, must stay 0 (request deadlines are owned by the engine budget)", tr.httpClient.Timeout)
	}
}

// TestSameOrigin covers the RFC 6454 origin comparison used by checkRedirect
// to decide when sensitive headers are stripped: scheme, host, and effective
// port, with scheme-default ports normalized.
func TestSameOrigin(t *testing.T) {
	t.Parallel()

	parse := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return u
	}

	cases := []struct {
		name         string
		from, to     string
		sameOriginOK bool
	}{
		{"identical", "http://example.com/a", "http://example.com/b", true},
		{"default port explicit", "http://example.com", "http://example.com:80", true},
		{"https default port explicit", "https://example.com", "https://example.com:443", true},
		{"port change", "http://example.com", "http://example.com:8080", false},
		{"port change explicit to default", "https://example.com:443", "https://example.com:8443", false},
		{"https to http same host", "https://example.com", "http://example.com", false},
		{"http to https same host", "http://example.com", "https://example.com", false},
		{"hostname change", "http://example.com", "http://evil.example", false},
		{"case-insensitive host and scheme", "HTTP://EXAMPLE.com", "http://example.com", true},
		{"different host same port", "http://a.example:9000", "http://b.example:9000", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sameOrigin(parse(tc.from), parse(tc.to)); got != tc.sameOriginOK {
				t.Errorf("sameOrigin(%q, %q) = %v, want %v", tc.from, tc.to, got, tc.sameOriginOK)
			}
		})
	}
}
