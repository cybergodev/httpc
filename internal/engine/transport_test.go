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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/security"
	"github.com/cybergodev/httpc/internal/validation"
)

// ============================================================================
// TRANSPORT LAYER TESTS
// ============================================================================

// TestTransport_Creation was folded into TestNewTransport_ErrorPaths as the
// "valid config" row (the standalone test only asserted non-nil on success).

// TestTransport_RoundTrip pins header pass-through and the plain round trip
// through a real transport (consolidates the former TestTransport_HTTPRequest,
// TestTransport_UserAgent, and TestTransport_Headers — identical scaffolds
// differing only in the asserted header): whatever the request carries arrives
// verbatim at the server, and a plain GET returns its status and body.
func TestTransport_RoundTrip(t *testing.T) {
	mkTransport := func(t *testing.T) (transportManager, func()) {
		t.Helper()
		connConfig := testConnectionConfig()
		poolManager, err := connection.NewPoolManager(connConfig)
		if err != nil {
			t.Fatalf("Failed to create pool manager: %v", err)
		}
		transport, err := newTransport(&Config{
			Timeout:         30 * time.Second,
			ValidateURL:     true,
			ValidateHeaders: true,
		}, poolManager)
		if err != nil {
			_ = poolManager.Close()
			t.Fatalf("Failed to create transport: %v", err)
		}
		cleanup := func() {
			_ = transport.Close()
			_ = poolManager.Close()
		}
		return transport, cleanup
	}

	doGet := func(t *testing.T, tr transportManager, url string, setHeader func(*http.Request)) *http.Response {
		t.Helper()
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if setHeader != nil {
			setHeader(req)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		return resp
	}

	t.Run("round trip returns status and body", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"message":"success"}`))
		}))
		defer server.Close()

		tr, cleanup := mkTransport(t)
		defer cleanup()

		resp := doGet(t, tr, server.URL, nil)
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if string(body) != `{"message":"success"}` {
			t.Errorf("body = %q, want the JSON payload", body)
		}
	})

	t.Run("request headers pass through verbatim", func(t *testing.T) {
		var mu sync.Mutex
		var received http.Header
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			received = r.Header.Clone()
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		tr, cleanup := mkTransport(t)
		defer cleanup()

		resp := doGet(t, tr, server.URL, func(r *http.Request) {
			r.Header.Set("X-Custom-Header", "test-value")
			r.Header.Set("Accept", "application/json")
			r.Header.Set("User-Agent", "TestClient/1.0")
		})
		_ = resp.Body.Close()

		mu.Lock()
		defer mu.Unlock()
		for k, want := range map[string]string{
			"X-Custom-Header": "test-value",
			"Accept":          "application/json",
			"User-Agent":      "TestClient/1.0",
		} {
			if got := received.Get(k); got != want {
				t.Errorf("%s = %q, want %q", k, got, want)
			}
		}
	})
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
			if got := validation.SameOrigin(parse(tc.from), parse(tc.to)); got != tc.sameOriginOK {
				t.Errorf("SameOrigin(%q, %q) = %v, want %v", tc.from, tc.to, got, tc.sameOriginOK)
			}
		})
	}
}

// ============================================================================
// REDIRECT SECURITY (checkRedirect) — merged from transport_security_test.go
// ============================================================================

func TestCheckRedirect_CrossOriginHeaderStripping(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: true},
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	tests := []struct {
		name                 string
		originalHost         string
		redirectHost         string
		expectAuthStripped   bool
		expectCookieStripped bool
	}{
		{
			name:                 "different hosts strips sensitive headers",
			originalHost:         "api.example.com",
			redirectHost:         "evil.com",
			expectAuthStripped:   true,
			expectCookieStripped: true,
		},
		{
			name:                 "same host preserves headers",
			originalHost:         "example.com",
			redirectHost:         "example.com",
			expectAuthStripped:   false,
			expectCookieStripped: false,
		},
		{
			name:                 "different subdomain strips headers",
			originalHost:         "api.example.com",
			redirectHost:         "www.example.com",
			expectAuthStripped:   true,
			expectCookieStripped: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			redirectURL, _ := url.Parse("https://" + tt.redirectHost + "/redirected")
			redirectReq, _ := http.NewRequest("GET", redirectURL.String(), nil)
			redirectReq.Header.Set("Authorization", "Bearer secret-token")
			redirectReq.Header.Set("Proxy-Authorization", "Basic creds")
			redirectReq.Header.Set("Cookie", "session=abc")
			redirectReq.Header.Set("X-Custom", "visible")
			redirectReq.Header.Set("X-Api-Key", "sk-12345")
			redirectReq.Header.Set("X-Auth-Token", "auth-secret")

			originalURL, _ := url.Parse("https://" + tt.originalHost + "/original")
			originalReq, _ := http.NewRequest("GET", originalURL.String(), nil)

			settings := getRedirectSettings()
			settings.followRedirects = true
			settings.maxRedirects = 5
			ctx := context.WithValue(redirectReq.Context(), redirectContextKey{}, settings)
			redirectReq = redirectReq.WithContext(ctx)

			via := []*http.Request{originalReq}
			err := trans.checkRedirect(redirectReq, via)
			if err != nil {
				t.Fatalf("checkRedirect returned error: %v", err)
			}

			authStripped := redirectReq.Header.Get("Authorization") == ""
			cookieStripped := redirectReq.Header.Get("Cookie") == ""

			if authStripped != tt.expectAuthStripped {
				t.Errorf("Authorization stripped=%v, want=%v", authStripped, tt.expectAuthStripped)
			}
			if cookieStripped != tt.expectCookieStripped {
				t.Errorf("Cookie stripped=%v, want=%v", cookieStripped, tt.expectCookieStripped)
			}

			if redirectReq.Header.Get("X-Custom") != "visible" {
				t.Error("X-Custom header should never be stripped")
			}

			// Custom credential headers must follow the same cross-origin
			// stripping rule as Authorization/Cookie (M-2).
			if redirectReq.Header.Get("X-Api-Key") == "" != tt.expectAuthStripped {
				t.Errorf("X-Api-Key stripped=%v, want=%v", redirectReq.Header.Get("X-Api-Key") == "", tt.expectAuthStripped)
			}
			if redirectReq.Header.Get("X-Auth-Token") == "" != tt.expectAuthStripped {
				t.Errorf("X-Auth-Token stripped=%v, want=%v", redirectReq.Header.Get("X-Auth-Token") == "", tt.expectAuthStripped)
			}

			putRedirectSettings(settings)
		})
	}
}

// Config-declared sensitive headers join the built-in cross-origin strip set
// (SEC-001 m-3): a custom credential header configured via
// Security.SensitiveHeaders must be stripped on a cross-origin redirect and
// preserved on a same-origin one, exactly like Authorization.
func TestCheckRedirect_ConfigSensitiveHeadersStripped(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: true},
		// Mixed casing exercises canonicalization; the Authorization entry
		// exercises dedup against the built-in set.
		SensitiveHeaders: []string{"x-secret-key", "authorization"},
	}

	poolManager, err := connection.NewPoolManager(testConnectionConfig())
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	run := func(t *testing.T, originalHost, redirectHost string, wantStripped bool) {
		t.Helper()
		redirectURL, _ := url.Parse("https://" + redirectHost + "/redirected")
		redirectReq, _ := http.NewRequest("GET", redirectURL.String(), nil)
		redirectReq.Header.Set("X-Secret-Key", "k-123")
		redirectReq.Header.Set("X-Harmless", "v-1")

		originalURL, _ := url.Parse("https://" + originalHost + "/original")
		originalReq, _ := http.NewRequest("GET", originalURL.String(), nil)

		settings := getRedirectSettings()
		settings.followRedirects = true
		settings.maxRedirects = 5
		ctx := context.WithValue(redirectReq.Context(), redirectContextKey{}, settings)
		redirectReq = redirectReq.WithContext(ctx)

		if err := trans.checkRedirect(redirectReq, []*http.Request{originalReq}); err != nil {
			t.Fatalf("checkRedirect returned error: %v", err)
		}

		if got := redirectReq.Header.Get("X-Secret-Key"); (got == "") != wantStripped {
			t.Errorf("X-Secret-Key stripped=%v (got %q), want stripped=%v", got == "", got, wantStripped)
		}
		if redirectReq.Header.Get("X-Harmless") != "v-1" {
			t.Error("X-Harmless header should never be stripped")
		}
		putRedirectSettings(settings)
	}

	t.Run("cross-origin strips configured header", func(t *testing.T) {
		run(t, "api.example.com", "evil.com", true)
	})
	t.Run("same-origin preserves configured header", func(t *testing.T) {
		run(t, "example.com", "example.com", false)
	})
}

func TestClearPools(t *testing.T) {
	// Populate pools
	settings := getRedirectSettings()
	if settings == nil {
		t.Fatal("getRedirectSettings returned nil")
	}
	settings.followRedirects = true
	settings.maxRedirects = 5
	settings.addRedirect("https://example.com")
	putRedirectSettings(settings)

	// Clear pools
	clearTransportPools()

	// Verify pools are empty after clear
	cleared := getRedirectSettings()
	if cleared == nil {
		t.Fatal("getRedirectSettings returned nil after clear")
	}
	if cleared.chainLen != 0 {
		t.Errorf("redirect chain should be empty after clear, got %d entries", cleared.chainLen)
	}
}

// TestCrossOriginRedirectHostComparison was removed: it asserted Go
// stdlib url.URL.Hostname() semantics without invoking any engine code.
// Cross-origin redirect stripping is behaviorally covered by
// TestCheckRedirect_* tests below.

// TestCheckRedirect_WhitelistBlock covers the redirect-whitelist branch
// (transport.go:195-198): when a whitelist is configured, redirects to
// non-whitelisted hosts are blocked, while whitelisted hosts pass.
// AllowPrivateIPs=true disables the SSRF check so the whitelist is the only gate.
func TestCheckRedirect_WhitelistBlock(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		RedirectWhitelist: security.NewDomainWhitelist("allowed.example.com"), Connection: connection.Config{AllowPrivateIPs: true},
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	tests := []struct {
		name         string
		redirectHost string
		wantErr      string // empty = expect nil (redirect allowed)
	}{
		{"whitelisted host allowed", "allowed.example.com", ""},
		{"non-whitelisted host blocked", "evil.example.com", "redirect blocked by whitelist"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			redirectReq, _ := http.NewRequest("GET", "https://"+tt.redirectHost+"/path", nil)
			settings := getRedirectSettings()
			settings.followRedirects = true
			// Explicit default: a config-level 0 is normalized to 10 by the
			// config conversion, so settings zero means the per-request
			// WithMaxRedirects(0) disable — these tests must opt into the cap.
			settings.maxRedirects = 10
			ctx := context.WithValue(redirectReq.Context(), redirectContextKey{}, settings)
			redirectReq = redirectReq.WithContext(ctx)
			defer putRedirectSettings(settings)

			err := trans.checkRedirect(redirectReq, nil)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("expected nil error for %s, got %v", tt.redirectHost, err)
				}
			} else {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.wantErr)
				}
			}
		})
	}
}

// TestCheckRedirect_SSRFPrivateIPBlocked covers the SSRF branch
// (transport.go:210-214): with AllowPrivateIPs=false, redirects to
// private/loopback addresses and unsupported schemes are blocked.
func TestCheckRedirect_SSRFPrivateIPBlocked(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: false}, // SSRF protection active
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	tests := []struct {
		name        string
		redirectURL string
		wantErr     string // empty = expect nil (redirect allowed)
	}{
		{"public host allowed", "https://example.com/path", ""},
		{"private IP blocked", "https://192.168.1.1/path", "redirect blocked"},
		{"loopback blocked", "https://127.0.0.1/path", "redirect blocked"},
		{"unsupported scheme blocked", "ftp://example.com/x", "redirect blocked"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			redirectReq, _ := http.NewRequest("GET", tt.redirectURL, nil)
			settings := getRedirectSettings()
			settings.followRedirects = true
			// Explicit default: see TestCheckRedirect_WhitelistBlock — settings
			// zero is the per-request disable, not the config sentinel.
			settings.maxRedirects = 10
			ctx := context.WithValue(redirectReq.Context(), redirectContextKey{}, settings)
			redirectReq = redirectReq.WithContext(ctx)
			defer putRedirectSettings(settings)

			err := trans.checkRedirect(redirectReq, nil)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("expected nil error for %s, got %v", tt.redirectURL, err)
				}
			} else {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.wantErr)
				}
			}
		})
	}
}

// TestCheckRedirect_PerRequestZeroDisables pins the transport branch for the
// per-request WithMaxRedirects(0) override: CheckRedirect only runs when a
// redirect is about to be followed, so a settings cap of 0 errors on the
// first hop ("stopped after 0 redirects"), the same shape as a cap of 1. A
// config-level 0 never reaches the transport — the config conversion
// normalizes it to the default 10 — so zero in settings is unambiguously
// the explicit per-request disable.
func TestCheckRedirect_PerRequestZeroDisables(t *testing.T) {
	config := &Config{Timeout: 30 * time.Second}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	for _, limit := range []int{0, 1} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			redirectReq, _ := http.NewRequest("GET", "https://example.com/other", nil)
			settings := getRedirectSettings()
			settings.followRedirects = true
			settings.maxRedirects = limit
			ctx := context.WithValue(redirectReq.Context(), redirectContextKey{}, settings)
			redirectReq = redirectReq.WithContext(ctx)
			defer putRedirectSettings(settings)

			// via always carries the initial request by the time
			// CheckRedirect runs — model that shape exactly.
			err := trans.checkRedirect(redirectReq, []*http.Request{redirectReq})
			if err == nil {
				t.Fatalf("expected 'stopped after %d redirects' error, got nil", limit)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("stopped after %d redirects", limit)) {
				t.Errorf("error %q does not contain 'stopped after %d redirects'", err.Error(), limit)
			}
		})
	}
}

// TestCheckRedirect_PolicyArms covers the remaining redirect-policy branches:
// the disabled-redirect arm (transport.go:190-192 → http.ErrUseLastResponse),
// the no-settings default arm (:184-186 → nil), and the max-redirects arm
// (:255-257 → "stopped after N redirects").
func TestCheckRedirect_PolicyArms(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: true},
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	t.Run("disabled redirects return ErrUseLastResponse", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "https://example.com/x", nil)
		settings := getRedirectSettings()
		settings.followRedirects = false
		ctx := context.WithValue(req.Context(), redirectContextKey{}, settings)
		req = req.WithContext(ctx)
		defer putRedirectSettings(settings)

		if err := trans.checkRedirect(req, nil); err != http.ErrUseLastResponse {
			t.Errorf("expected http.ErrUseLastResponse, got %v", err)
		}
	})

	t.Run("no settings in context fails closed", func(t *testing.T) {
		// Missing settings must REJECT, not silently allow: installing
		// CheckRedirect replaces net/http's default 10-hop policy, so "allow"
		// here would mean unlimited redirects with no SSRF validation.
		// Current call paths always inject settings (SetRedirectPolicy before
		// RoundTrip); this arm guards against future context-plumbing losses.
		req, _ := http.NewRequest("GET", "https://example.com/x", nil)
		if err := trans.checkRedirect(req, nil); err == nil {
			t.Error("expected error when no redirect settings present, got nil")
		}
	})

	t.Run("max redirects exceeded is blocked", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "https://example.com/x", nil)
		settings := getRedirectSettings()
		settings.followRedirects = true
		settings.maxRedirects = 2
		ctx := context.WithValue(req.Context(), redirectContextKey{}, settings)
		req = req.WithContext(ctx)
		defer putRedirectSettings(settings)

		// Two prior hops → len(via)==2 == maxRedirects → blocked.
		via1, _ := http.NewRequest("GET", "https://example.com/1", nil)
		via2, _ := http.NewRequest("GET", "https://example.com/2", nil)
		err := trans.checkRedirect(req, []*http.Request{via1, via2})
		if err == nil || !strings.Contains(err.Error(), "stopped after 2 redirects") {
			t.Errorf("expected 'stopped after 2 redirects', got %v", err)
		}
	})
}

// TestCheckRedirect_CycleDetection pins the circular-redirect detector, which
// compares the target URL against the redirect chain stored on the settings
// object (rendered once per hop) instead of re-rendering via[i].URL.String()
// for every entry on every hop.
func TestCheckRedirect_CycleDetection(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second, Connection: connection.Config{AllowPrivateIPs: true},
	}

	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	trans, err := newTransport(config, poolManager)
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}
	defer func() { _ = trans.Close() }()

	// hop invokes checkRedirect for a redirect to targetURL after visiting
	// viaURLs. With primeChain set, the settings chain is primed exactly as
	// production would have it: every via entry except the last was added by
	// an earlier hop's checkRedirect, and the current invocation adds the
	// last one itself (addRedirect at the top of checkRedirect).
	hop := func(t *testing.T, primeChain bool, targetURL string, viaURLs ...string) error {
		t.Helper()
		settings := getRedirectSettings()
		settings.followRedirects = true
		settings.maxRedirects = 20
		defer putRedirectSettings(settings)

		if primeChain && len(viaURLs) > 0 {
			for _, u := range viaURLs[:len(viaURLs)-1] {
				settings.addRedirect(u)
			}
		}

		via := make([]*http.Request, len(viaURLs))
		for i, u := range viaURLs {
			via[i], _ = http.NewRequest("GET", u, nil)
		}
		req, _ := http.NewRequest("GET", targetURL, nil)
		ctx := context.WithValue(req.Context(), redirectContextKey{}, settings)
		req = req.WithContext(ctx)
		return trans.checkRedirect(req, via)
	}

	const a = "https://example.com/a"
	const b = "https://example.com/b"

	t.Run("A to B back to A is detected", func(t *testing.T) {
		err := hop(t, true, a, a, b)
		if err == nil || !strings.Contains(err.Error(), "circular redirect detected") {
			t.Errorf("expected circular redirect error, got %v", err)
		}
	})

	t.Run("consecutive same-URL hops are allowed", func(t *testing.T) {
		// A→A→A: same-URL repeats are excluded because the server may return
		// different responses per visit.
		if err := hop(t, true, a, a, a); err != nil {
			t.Errorf("consecutive same-URL redirect must be allowed, got %v", err)
		}
	})

	t.Run("nine-hop chain detects the cycle through the overflow view", func(t *testing.T) {
		// Nine visited URLs cross maxInlineRedirects (8), so the comparison
		// reads the overflow slice; the target A matches chain[0].
		viaURLs := []string{a, b,
			"https://example.com/c", "https://example.com/d", "https://example.com/e",
			"https://example.com/f", "https://example.com/g", "https://example.com/h",
			"https://example.com/i",
		}
		err := hop(t, true, a, viaURLs...)
		if err == nil || !strings.Contains(err.Error(), "circular redirect detected") {
			t.Errorf("expected circular redirect error, got %v", err)
		}
	})

	t.Run("unprimed chain falls back to rendering and still detects", func(t *testing.T) {
		// Direct invocation with a hand-built via (no primed chain) must not
		// panic or miss the cycle: the comparator renders on demand.
		err := hop(t, false, a, a, b)
		if err == nil || !strings.Contains(err.Error(), "circular redirect detected") {
			t.Errorf("expected circular redirect error, got %v", err)
		}
	})
}

// TestRedirectSettingsPool_PoisonedFallback pins the type-assertion fallback
// in getRedirectSettings: a wrong-typed pooled value must yield a usable
// zero-value settings instead of panicking.
func TestRedirectSettingsPool_PoisonedFallback(t *testing.T) {
	clearTransportPools()
	redirectSettingsPool.Put(42) //nolint:staticcheck // intentional wrong-type poisoning

	s := getRedirectSettings()
	if s == nil {
		t.Fatal("getRedirectSettings returned nil from a poisoned pool")
	}
	if s.followRedirects || s.maxRedirects != 0 {
		t.Errorf("fallback settings not zero-valued: %+v", s)
	}
	putRedirectSettings(s)
}

// TestTransport_TLSFingerprintPassthroughPinsAdapter pins the adapter
// construction for a TLSFingerprint value that is not a registered preset
// name: ResolvePresetName misses, the raw value passes through as the preset
// name (validated upstream), and the transport wires the fingerprint adapter
// in as the round-tripper. The former suite had no TLSFingerprint coverage at
// all.
func TestTransport_TLSFingerprintPassthroughPinsAdapter(t *testing.T) {
	connConfig := testConnectionConfig()
	poolManager, err := connection.NewPoolManager(connConfig)
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = poolManager.Close() }()

	transport, err := newTransport(&Config{
		Timeout:        30 * time.Second,
		TLSFingerprint: "custom-unregistered-fingerprint",
	}, poolManager)
	if err != nil {
		t.Fatalf("newTransport with a non-preset TLSFingerprint must pass it through: %v", err)
	}
	defer func() { _ = transport.Close() }()

	if transport.fingerprintAdapter == nil {
		t.Fatal("fingerprintAdapter must be wired for a non-empty TLSFingerprint")
	}
}
