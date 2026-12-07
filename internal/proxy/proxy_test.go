package proxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// Environment helpers
// ---------------------------------------------------------------------------

var allProxyEnvVars = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
	"NO_PROXY", "no_proxy",
}

func saveAndClearProxyEnv() map[string]string {
	saved := make(map[string]string, len(allProxyEnvVars))
	for _, v := range allProxyEnvVars {
		saved[v] = os.Getenv(v)
		_ = os.Unsetenv(v)
	}
	return saved
}

func restoreProxyEnv(env map[string]string) {
	for _, v := range allProxyEnvVars {
		if val, ok := env[v]; ok && val != "" {
			_ = os.Setenv(v, val)
		} else {
			_ = os.Unsetenv(v)
		}
	}
}

// ---------------------------------------------------------------------------
// NewDetector
// ---------------------------------------------------------------------------

func TestNewDetector(t *testing.T) {
	if d := NewDetector(); d == nil {
		t.Fatal("NewDetector() returned nil")
	}
}

// ---------------------------------------------------------------------------
// detectFromEnvironment — table-driven
// ---------------------------------------------------------------------------

func TestDetectFromEnvironment(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		wantNil    bool
		reqScheme  string
		reqHost    string
		wantProxy  string // expected proxy URL string, empty = nil proxy
		wantDirect bool   // true => proxy func should return nil for this request
	}{
		{
			name:      "no env vars",
			env:       nil,
			wantNil:   true,
			reqScheme: "https",
			reqHost:   "example.com",
		},
		{
			name:      "HTTP_PROXY set",
			env:       map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080"},
			reqScheme: "http",
			reqHost:   "example.com",
			wantProxy: "http://proxy.example.com:8080",
		},
		{
			name:      "HTTPS_PROXY used for HTTPS request",
			env:       map[string]string{"HTTPS_PROXY": "http://secure-proxy.example.com:8443"},
			reqScheme: "https",
			reqHost:   "secure.example.com",
			wantProxy: "http://secure-proxy.example.com:8443",
		},
		{
			name:       "HTTP_PROXY does not apply to HTTPS requests (net/http semantics)",
			env:        map[string]string{"HTTP_PROXY": "http://fallback.example.com:8080"},
			reqScheme:  "https",
			reqHost:    "example.com",
			wantDirect: true,
		},
		{
			name:      "lowercase http_proxy detected",
			env:       map[string]string{"http_proxy": "http://lowercase-proxy.example.com:9000"},
			reqScheme: "http",
			reqHost:   "example.com",
			wantProxy: "http://lowercase-proxy.example.com:9000",
		},
		{
			name:      "lowercase https_proxy detected",
			env:       map[string]string{"https_proxy": "http://lowercase-https.example.com:9443"},
			reqScheme: "https",
			reqHost:   "example.com",
			wantProxy: "http://lowercase-https.example.com:9443",
		},
		// The NO-cross-scheme-fallback contract in BOTH directions is pinned by
		// TestDetectFromEnvironment_NoCrossSchemeFallback below.
		{
			name:       "localhost always direct",
			env:        map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080"},
			reqScheme:  "http",
			reqHost:    "localhost",
			wantDirect: true,
		},
		{
			name:       "IPv4 loopback always direct (matches net/http)",
			env:        map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080"},
			reqScheme:  "http",
			reqHost:    "127.0.0.1",
			wantDirect: true,
		},
		{
			name:       "IPv6 loopback always direct (matches net/http)",
			env:        map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080"},
			reqScheme:  "http",
			reqHost:    "[::1]",
			wantDirect: true,
		},
		{
			name:       "NO_PROXY excludes host",
			env:        map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080", "NO_PROXY": "example.com"},
			reqScheme:  "http",
			reqHost:    "example.com",
			wantDirect: true,
		},
		{
			name:       "NO_PROXY wildcard bypasses all",
			env:        map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080", "NO_PROXY": "*"},
			reqScheme:  "http",
			reqHost:    "example.com",
			wantDirect: true,
		},
		{
			name:       "NO_PROXY domain suffix",
			env:        map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080", "NO_PROXY": ".internal.example.com"},
			reqScheme:  "http",
			reqHost:    "api.internal.example.com",
			wantDirect: true,
		},
		{
			name:      "NO_PROXY does not match unrelated host",
			env:       map[string]string{"HTTP_PROXY": "http://proxy.example.com:8080", "NO_PROXY": "internal.example.com"},
			reqScheme: "http",
			reqHost:   "external.example.com",
			wantProxy: "http://proxy.example.com:8080",
		},
		{
			name:      "bare host:port normalized with http scheme",
			env:       map[string]string{"HTTP_PROXY": "proxy:3128"},
			reqScheme: "http",
			reqHost:   "example.com",
			wantProxy: "http://proxy:3128",
		},
		{
			name:      "socks5 scheme preserved",
			env:       map[string]string{"HTTP_PROXY": "socks5://proxy.example.com:1080"},
			reqScheme: "http",
			reqHost:   "example.com",
			wantProxy: "socks5://proxy.example.com:1080",
		},
		{
			// The request URL carries no explicit port; net/http's httpproxy
			// fills in the scheme default (443) before matching NO_PROXY, so
			// the ported entry must exempt the request.
			name:       "NO_PROXY ported entry matches implicit https default port",
			env:        map[string]string{"HTTPS_PROXY": "http://proxy.example.com:8080", "NO_PROXY": "example.com:443"},
			reqScheme:  "https",
			reqHost:    "example.com",
			wantDirect: true,
		},
		{
			name:      "NO_PROXY ported entry with wrong port still proxies",
			env:       map[string]string{"HTTPS_PROXY": "http://proxy.example.com:8080", "NO_PROXY": "example.com:8080"},
			reqScheme: "https",
			reqHost:   "example.com",
			wantProxy: "http://proxy.example.com:8080",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			originalEnv := saveAndClearProxyEnv()
			defer restoreProxyEnv(originalEnv)

			for k, v := range tt.env {
				_ = os.Setenv(k, v)
			}

			d := NewDetector()
			proxyFunc := d.detectFromEnvironment()

			if tt.wantNil {
				if proxyFunc != nil {
					t.Errorf("detectFromEnvironment() = non-nil, want nil")
				}
				return
			}
			if proxyFunc == nil {
				t.Fatal("detectFromEnvironment() = nil, want non-nil")
			}

			req := &http.Request{
				URL: &url.URL{Scheme: tt.reqScheme, Host: tt.reqHost},
			}

			got, err := proxyFunc(req)
			if err != nil {
				t.Fatalf("proxyFunc returned error: %v", err)
			}

			if tt.wantDirect {
				if got != nil {
					t.Errorf("proxyFunc() = %s, want nil (direct)", got)
				}
				return
			}

			if got == nil {
				t.Fatal("proxyFunc() = nil, want non-nil proxy URL")
			}

			if tt.wantProxy != "" && got.String() != tt.wantProxy {
				t.Errorf("proxy URL = %s, want %s", got, tt.wantProxy)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// detectFromEnvironment — error and edge-case paths
// ---------------------------------------------------------------------------

func TestDetectFromEnvironment_CGIEnvironment(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)
	defer func() { _ = os.Unsetenv("REQUEST_METHOD") }() // not in allProxyEnvVars; clean up explicitly

	_ = os.Setenv("HTTP_PROXY", "http://proxy.example.com:8080")
	_ = os.Setenv("REQUEST_METHOD", "GET")

	d := NewDetector()
	proxyFunc := d.detectFromEnvironment()
	if proxyFunc == nil {
		t.Fatal("detectFromEnvironment() = nil with HTTP_PROXY set")
	}

	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	got, err := proxyFunc(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("CGI environment should bypass proxy, got %s", got)
	}
}

// TestDetectFromEnvironment_NoCrossSchemeFallback pins net/http's
// scheme-scoped proxy resolution (M10): HTTPS_PROXY never serves plain-HTTP
// requests, exactly as httpproxy.proxyForURL never falls back across schemes
// in either direction.
func TestDetectFromEnvironment_NoCrossSchemeFallback(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	// Only HTTPS_PROXY is set; a plain-HTTP request must direct-connect.
	_ = os.Setenv("HTTPS_PROXY", "http://https-proxy.example.com:8443")

	d := NewDetector()
	proxyFunc := d.detectFromEnvironment()
	if proxyFunc == nil {
		t.Fatal("detectFromEnvironment() = nil with HTTPS_PROXY set")
	}

	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	got, err := proxyFunc(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("HTTP request must direct-connect when only HTTPS_PROXY is set, got proxy %s", got)
	}
}

// ---------------------------------------------------------------------------
// GetProxyFunc caching
// ---------------------------------------------------------------------------

// TestGetProxyFunc_Caching pins repeated-detection determinism (the former
// per-Detector cache was removed: the only production caller detects once,
// and the cache froze the first result for the Detector's lifetime). Each
// call must return a working function that resolves the same proxy.
func TestGetProxyFunc_Caching(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	_ = os.Setenv("HTTP_PROXY", "http://cache-test.example.com:8080")

	d := NewDetector()

	first := d.GetProxyFunc()
	second := d.GetProxyFunc()

	if first == nil {
		t.Fatal("first GetProxyFunc() returned nil with proxy env set")
	}
	if second == nil {
		t.Fatal("second GetProxyFunc() returned nil")
	}

	// Both should return the same proxy for the same request.
	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}

	u1, err := first(req)
	if err != nil {
		t.Fatalf("first call error: %v", err)
	}
	u2, err := second(req)
	if err != nil {
		t.Fatalf("second call error: %v", err)
	}

	if u1.String() != u2.String() {
		t.Errorf("repeated detections returned different URLs: %s vs %s", u1, u2)
	}
}

// TestDetectFromEnvironment_NoProxy verifies the environment-variable path
// returns nil when no proxy variables are set. GetProxyFunc additionally
// falls back to platform detection (e.g. the Windows registry), which depends
// on machine state — asserting on it here would fail on any dev machine with
// a system proxy enabled.
func TestDetectFromEnvironment_NoProxy(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	d := NewDetector()
	if proxyFunc := d.detectFromEnvironment(); proxyFunc != nil {
		t.Errorf("detectFromEnvironment() = non-nil, want nil with no proxy env")
	}
}

// ---------------------------------------------------------------------------
// GetProxyFunc concurrent access
// ---------------------------------------------------------------------------

func TestGetProxyFunc_ConcurrentAccess(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	_ = os.Setenv("HTTP_PROXY", "http://concurrent.example.com:8080")

	d := NewDetector()

	const goroutines = 20
	var wg sync.WaitGroup
	results := make(chan func(*http.Request) (*url.URL, error), goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- d.GetProxyFunc()
		}()
	}

	wg.Wait()
	close(results)

	count := 0
	var firstFunc func(*http.Request) (*url.URL, error)
	for pf := range results {
		count++
		if firstFunc == nil {
			firstFunc = pf
		}
	}

	if count != goroutines {
		t.Errorf("expected %d results, got %d", goroutines, count)
	}
	if firstFunc == nil {
		t.Error("expected non-nil proxy function from concurrent access")
	}
}

// ---------------------------------------------------------------------------
// shouldUseProxy — NO_PROXY matching
// ---------------------------------------------------------------------------

// shouldUseProxy is the parse-and-match convenience form of
// shouldUseProxyList (tests, one-off checks). Kept beside its callers:
// production code has no use for a re-parse-per-call form — per-request
// callers parse once at detection time (detectFromEnvironment / detectWindows).
func shouldUseProxy(host, port, noProxy string) bool {
	return shouldUseProxyList(host, port, parseBypassList(noProxy))
}

func TestShouldUseProxy(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		port    string
		noProxy string
		wantUse bool // true = should use proxy (NOT bypassed)
	}{
		// Wildcard
		{"wildcard bypasses all", "example.com", "", "*", false},

		// Exact hostname
		{"exact match bypasses", "example.com", "", "example.com", false},
		{"exact match no bypass for different host", "other.com", "", "example.com", true},

		// Domain suffix
		{"dot-prefix suffix matches subdomain", "api.example.com", "", ".example.com", false},
		{"dot-prefix suffix does not match bare domain", "example.com", "", ".example.com", true},
		{"bare domain matches subdomain", "api.example.com", "", "example.com", false},
		{"bare domain matches itself", "example.com", "", "example.com", false},
		{"wildcard prefix matches subdomain", "api.example.com", "", "*.example.com", false},

		// IP literals
		{"IP exact match", "127.0.0.1", "", "127.0.0.1", false},
		{"IP no match", "192.168.1.1", "", "127.0.0.1", true},

		// CIDR
		{"CIDR match private range", "10.0.0.5", "", "10.0.0.0/8", false},
		{"CIDR no match", "192.168.1.1", "", "10.0.0.0/8", true},

		// Port-specific
		{"host:port pattern matches same port", "example.com", "8080", "example.com:8080", false},
		{"host:port pattern does not match different port", "example.com", "9090", "example.com:8080", true},

		// IPv6 boundaries
		{"IPv6 CIDR match", "fd00::1", "", "fd00::/8", false},
		{"IPv6 CIDR no match", "2001:db8::1", "", "fd00::/8", true},
		{"IPv4 CIDR matches IPv6-mapped IPv4 host", "::ffff:10.0.0.5", "", "10.0.0.0/8", false},
		{"bracketed IPv6 host:port pattern matches", "::1", "8080", "[::1]:8080", false},
		{"bracketed IPv6 host:port pattern port mismatch", "::1", "9090", "[::1]:8080", true},

		// Multiple entries
		{"comma-separated list first match", "localhost", "", "localhost,127.0.0.1,.example.com", false},
		{"comma-separated list last match", "api.example.com", "", "localhost,127.0.0.1,.example.com", false},
		{"comma-separated list no match", "other.com", "", "localhost,127.0.0.1,.example.com", true},

		// Edge cases
		{"empty noProxy uses proxy", "example.com", "", "", true},
		{"whitespace-only entries ignored", "example.com", "", "  ,  ,  ", true},
		{"IPv6 address", "::1", "", "::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shouldUseProxy(tt.host, tt.port, tt.noProxy)
			if got != tt.wantUse {
				t.Errorf("shouldUseProxy(%q, %q, %q) = %v, want %v",
					tt.host, tt.port, tt.noProxy, got, tt.wantUse)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// parseProxyURL
// ---------------------------------------------------------------------------

func TestParseProxyURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantNil bool
		wantURL string
		wantErr bool
	}{
		{"empty returns nil", "", true, "", false},
		{"http scheme", "http://proxy:8080", false, "http://proxy:8080", false},
		{"https scheme", "https://proxy:8443", false, "https://proxy:8443", false},
		{"socks5 scheme", "socks5://proxy:1080", false, "socks5://proxy:1080", false},
		{"bare host:port gets http prefix", "proxy:8080", false, "http://proxy:8080", false},
		{"bare host gets http prefix", "proxy", false, "http://proxy", false},
		{"credentials preserved", "http://user:pass@proxy:8080", false, "http://user:pass@proxy:8080", false},
		{"unsupported explicit scheme is rejected", "ftp://proxy:21", true, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := parseProxyURL(tt.input)

			if tt.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantNil {
				if u != nil {
					t.Errorf("expected nil URL, got %s", u)
				}
				return
			}
			if u == nil {
				t.Fatal("expected non-nil URL, got nil")
			}
			if tt.wantURL != "" && u.String() != tt.wantURL {
				t.Errorf("URL = %s, want %s", u, tt.wantURL)
			}
		})
	}
}

// TestParseProxyURL_RedactsCredentialsInErrors pins the M11 regression:
// url.Parse failures embed the raw URL verbatim (`parse "http://user:pass@…":
// invalid port …`), and proxy env values frequently carry credentials. The
// returned error must be redacted — it is stored per-scheme at detection time
// and reaches callers on every request, where logs capture it.
func TestParseProxyURL_RedactsCredentialsInErrors(t *testing.T) {
	const secret = "secretpw"
	// The bare "user:pass@host:port" env form (no scheme) reaches the
	// http:// fallback, where a non-numeric port fails url.Parse quoting the
	// full URL — credentials included — verbatim.
	_, err := parseProxyURL("user:" + secret + "@proxy:notaport")
	if err == nil {
		t.Fatal("expected parse error for non-numeric port")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("proxy credentials leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "invalid proxy URL") {
		t.Errorf("error should name the offending proxy: %v", err)
	}
}

// ---------------------------------------------------------------------------
// getEnvAny
// ---------------------------------------------------------------------------

func TestGetEnvAny(t *testing.T) {
	t.Run("returns first non-empty", func(t *testing.T) {
		t.Setenv("TEST_PROXY_VAR_A", "")
		t.Setenv("TEST_PROXY_VAR_B", "value-b")
		got := getEnvAny("TEST_PROXY_VAR_A", "TEST_PROXY_VAR_B")
		if got != "value-b" {
			t.Errorf("getEnvAny() = %q, want %q", got, "value-b")
		}
	})

	t.Run("returns empty when all unset", func(t *testing.T) {
		got := getEnvAny("UNSET_VAR_1", "UNSET_VAR_2")
		if got != "" {
			t.Errorf("getEnvAny() = %q, want empty", got)
		}
	})

	t.Run("prefers first", func(t *testing.T) {
		t.Setenv("TEST_FIRST", "first")
		t.Setenv("TEST_SECOND", "second")
		got := getEnvAny("TEST_FIRST", "TEST_SECOND")
		if got != "first" {
			t.Errorf("getEnvAny() = %q, want %q", got, "first")
		}
	})

	// Note: an HTTP_PROXY-vs-http_proxy precedence case cannot be written
	// portably — Windows environment variables are case-insensitive, so the
	// second Setenv overwrites the first and both reads return the same value.
	// The generic "prefers first" semantics above cover getEnvAny's ordering.
}

// ---------------------------------------------------------------------------
// Integration: GetProxyFunc with real HTTP round-trip
// ---------------------------------------------------------------------------

func TestGetProxyFunc_IntegrationWithProxy(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	// Use a local httptest server as the "proxy" — we don't need it to actually
	// proxy; we just need to verify the proxy URL resolves correctly.
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer proxyServer.Close()

	_ = os.Setenv("HTTP_PROXY", proxyServer.URL)

	d := NewDetector()
	proxyFunc := d.GetProxyFunc()

	if proxyFunc == nil {
		t.Fatal("GetProxyFunc() returned nil with proxy env set")
	}

	req := &http.Request{
		URL: &url.URL{Scheme: "http", Host: "target.example.com"},
	}

	proxyURL, err := proxyFunc(req)
	if err != nil {
		t.Fatalf("proxyFunc error: %v", err)
	}
	if proxyURL == nil {
		t.Fatal("proxyFunc returned nil proxy URL")
	}

	if proxyURL.String() != proxyServer.URL {
		t.Errorf("proxy URL = %s, want %s", proxyURL, proxyServer.URL)
	}
}

// ---------------------------------------------------------------------------
// detectPlatform
// ---------------------------------------------------------------------------

// TestDetect_NoEnvFallsToPlatform is the merged no-panic smoke for the
// platform-detection chain: with no env vars, detect() falls through to
// detectPlatform(). On a system without a configured proxy both return nil;
// with one configured they return a usable func. The result is
// machine-dependent by design, so the only portable assertion is the
// no-panic contract itself. (TestDetectPlatform_NoEnvCallsPlatform was
// retired into this test — detect() already includes detectPlatform().)
func TestDetect_NoEnvFallsToPlatform(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	d := NewDetector()
	_ = d.detectPlatform()
	_ = d.detect()
}

// TestIsLoopbackRequest covers the loopback-bypass predicate shared by the
// platform-detected proxy paths (Windows registry / macOS networksetup):
// localhost and loopback IPs must bypass the system proxy, everything else
// must not, matching the environment-variable path and net/http behavior.
func TestIsLoopbackRequest(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{"localhost", "http://localhost/api", true},
		{"loopback v4", "http://127.0.0.1:8080/health", true},
		{"loopback v4 high segment", "http://127.255.255.254/", true},
		{"loopback v6", "http://[::1]:9090/", true},
		// Known limitation: net.ParseIP rejects IPv6 zone IDs, so a zoned
		// loopback literal is NOT detected as loopback. Pinning actual
		// behavior; zone IDs cannot appear in practice for routed requests.
		{"v6 loopback with zone is not detected", "http://[::1%25eth0]/", false},
		{"public hostname", "http://example.com/", false},
		{"private but not loopback v4", "http://10.0.0.1/", false},
		{"public v6", "http://[2606:4700::1111]/", false},
		{"localhost subdomain is not loopback", "http://localhost.example.com/", false},
		{"not-an-ip hostname", "http://127.0.0.1.evil.com/", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := url.Parse(tt.url)
			if err != nil {
				t.Fatalf("url.Parse(%q) error: %v", tt.url, err)
			}
			if got := isLoopbackRequest(&http.Request{URL: parsed}); got != tt.want {
				t.Errorf("isLoopbackRequest(%q) = %v, want %v", tt.url, got, tt.want)
			}
		})
	}
}

// The registry-reading getWindowsProxySettings path is exercised in
// proxy_windows_test.go (build-tagged windows), which also covers the
// per-scheme routing of ProxyServer strings.

// ---------------------------------------------------------------------------
// detect — full chain
// ---------------------------------------------------------------------------

func TestDetect_EnvProxyTakesPriority(t *testing.T) {
	originalEnv := saveAndClearProxyEnv()
	defer restoreProxyEnv(originalEnv)

	_ = os.Setenv("HTTP_PROXY", "http://env-proxy.example.com:8080")

	d := NewDetector()
	proxyFunc := d.detect()

	if proxyFunc == nil {
		t.Fatal("detect() returned nil with HTTP_PROXY set")
	}

	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	got, err := proxyFunc(req)
	if err != nil {
		t.Fatalf("proxyFunc error: %v", err)
	}
	if got == nil || got.String() != "http://env-proxy.example.com:8080" {
		t.Errorf("proxy URL = %v, want http://env-proxy.example.com:8080", got)
	}
}

// (The former standalone TestDetect_NoEnvFallsToPlatform lived here; it is
// merged into the combined platform-chain smoke above.)

// TestMatchProxyBypassEntry pins the shared system-proxy bypass grammar used
// by the Windows ProxyOverride path and the macOS bypass-domains path.
func TestMatchProxyBypassEntry(t *testing.T) {
	tests := []struct {
		name  string
		host  string
		entry string
		want  bool
	}{
		{"exact match", "intranet.corp", "intranet.corp", true},
		{"exact case-insensitive", "Intranet.CORP", "intranet.corp", true},
		{"no exact match", "other.example", "intranet.corp", false},
		{"wildcard matches subdomain", "app.corp.example", "*.corp.example", true},
		{"wildcard case-insensitive", "APP.Corp.Example", "*.CORP.example", true},
		// The apex itself is NOT covered by "*.suffix" — list it separately,
		// mirroring the redirect-whitelist wildcard semantics.
		{"wildcard excludes apex", "corp.example", "*.corp.example", false},
		{"wildcard no partial-label match", "notcorp.example", "*.corp.example", false},
		// Non-leading wildcards (WinINET LAN-exception spellings) match as
		// anchored globs — they previously fell into the exact-match arm and
		// never matched anything.
		{"ip-prefix wildcard matches", "192.168.1.5", "192.168.*", true},
		{"ip-prefix wildcard no match", "192.169.1.5", "192.168.*", false},
		{"bare octet wildcard", "10.0.0.9", "10.*", true},
		{"mid-name wildcard matches", "proxy-1.corp", "proxy-*.corp", true},
		{"mid-name wildcard no match", "web-1.corp", "proxy-*.corp", false},
		{"lone star matches everything", "anything.example", "*", true},
		{"glob still anchored", "x192.168.1.5", "192.168.*", false},
		{"local matches dotless host", "intranethost", "<local>", true},
		{"local rejects dotted host", "intranet.corp", "<local>", false},
		{"empty host", "", "*.corp.example", false},
		{"empty entry", "host.corp", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchProxyBypassEntry(tt.host, tt.entry); got != tt.want {
				t.Errorf("matchProxyBypassEntry(%q, %q) = %v, want %v", tt.host, tt.entry, got, tt.want)
			}
		})
	}
}

// ============================================================================
// NO-PROXY EVALUATION (the applyNoProxy / shouldUseProxyList surface in proxy.go)
// (from the former noproxy_test.go)
// ============================================================================

// TestApplyNoProxy pins the platform-path NO_PROXY wrapper: NO_PROXY must be
// honored when the proxy comes from the OS (Windows registry / macOS
// networksetup), not just from HTTP(S)_PROXY — with the same canonical-port
// semantics as the environment path. Exempt hosts bypass; non-exempt hosts
// keep the platform proxy; platform bypass (fn → nil) and detection errors
// pass through unchanged.
func TestApplyNoProxy(t *testing.T) {
	proxyURL := &url.URL{Scheme: "http", Host: "proxy.corp:8080"}
	fn := func(req *http.Request) (*url.URL, error) { return proxyURL, nil }

	tests := []struct {
		name    string
		noProxy string
		url     string
		wantNil bool
	}{
		{"exempt host bypasses", "intranet.corp", "http://intranet.corp/api", true},
		{"subdomain of exempt bypasses", "intranet.corp", "http://host.intranet.corp/api", true},
		{"non-exempt host keeps proxy", "intranet.corp", "http://example.com/api", false},
		{"wildcard bypasses everything", "*", "http://anything.example/", true},
		{"canonical port: implicit https matches :443 entry", "intranet.corp:443", "https://intranet.corp/api", true},
		{"canonical port: implicit https misses :80 entry", "intranet.corp:80", "https://intranet.corp/api", false},
		// IPv6 entries: the IP-literal match compares PARSED forms and strips
		// brackets, so every spelling of loopback exempts — string equality
		// previously missed all of these and sent the excluded host through
		// the proxy (stdlib httpproxy compares IP.Equal).
		{"bracketed [::1] entry bypasses", "[::1]", "http://[::1]:8080/api", true},
		{"bare ::1 entry bypasses", "::1", "http://[::1]/api", true},
		// Full 8-group expansion (legal spelling, no "::") — string equality
		// missed it; IP.Equal matches it.
		{"full-form loopback bypasses", "0:0:0:0:0:0:0:1", "http://[::1]/api", true},
		{"::1 does not exempt another IPv6", "::1", "http://[::2]/api", false},
		{"bracketed entry with port match", "[::1]:8080", "http://[::1]:8080/api", true},
		{"bracketed entry with port mismatch", "[::1]:8080", "http://[::1]:9090/api", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrapped := applyNoProxy(fn, tt.noProxy)
			req, err := http.NewRequest(http.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			got, err := wrapped(req)
			if err != nil {
				t.Fatalf("wrapped: %v", err)
			}
			if tt.wantNil && got != nil {
				t.Errorf("got proxy %v, want direct (nil)", got)
			}
			if !tt.wantNil && got != proxyURL {
				t.Errorf("got %v, want the platform proxy", got)
			}
		})
	}

	t.Run("empty noProxy keeps the proxy for every host", func(t *testing.T) {
		wrapped := applyNoProxy(fn, "")
		req, _ := http.NewRequest(http.MethodGet, "http://intranet.corp/", nil)
		if u, err := wrapped(req); err != nil || u != proxyURL {
			t.Errorf("wrapped = %v, %v; want the platform proxy unchanged", u, err)
		}
	})

	t.Run("platform bypass passes through", func(t *testing.T) {
		bypass := func(req *http.Request) (*url.URL, error) { return nil, nil }
		wrapped := applyNoProxy(bypass, "*")
		req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
		if u, err := wrapped(req); u != nil || err != nil {
			t.Errorf("wrapped bypass = %v, %v; want nil, nil", u, err)
		}
	})

	t.Run("detection error passes through", func(t *testing.T) {
		sentinel := errors.New("platform detection failed")
		failing := func(req *http.Request) (*url.URL, error) { return nil, sentinel }
		wrapped := applyNoProxy(failing, "*")
		req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
		if _, err := wrapped(req); !errors.Is(err, sentinel) {
			t.Errorf("wrapped error = %v, want the sentinel passed through", err)
		}
	})
}

// TestShouldUseProxyListParity pins the parse-once split: verdicts through
// shouldUseProxyList(parseBypassList(...)) must equal the convenience form
// shouldUseProxy for every pattern shape — wildcard, CIDR, IP literal
// (bracketed and bare), domain suffix, apex match, and port-qualified
// entries — so detection-time parsing can never drift from the tested rule.
func TestShouldUseProxyListParity(t *testing.T) {
	tests := []struct {
		name    string
		noProxy string
		host    string
		port    string
		want    bool // false = bypass (direct)
	}{
		{"wildcard", "*", "example.com", "80", false},
		{"cidr match", "10.0.0.0/8", "10.1.2.3", "80", false},
		{"cidr no match", "10.0.0.0/8", "192.168.1.1", "80", true},
		{"cidr never matches a hostname", "10.0.0.0/8", "intranet.corp", "80", true},
		{"ip literal match", "192.168.1.1", "192.168.1.1", "80", false},
		{"ip literal with port", "192.168.1.1:8080", "192.168.1.1", "8080", false},
		{"ip literal port mismatch", "192.168.1.1:8080", "192.168.1.1", "80", true},
		{"ipv6 bare entry", "::1", "::1", "80", false},
		{"domain suffix", ".example.com", "a.example.com", "443", false},
		{"bare entry apex", "example.com", "example.com", "443", false},
		{"bare entry subdomain", "example.com", "a.example.com", "443", false},
		{"star-dot excludes apex", "*.example.com", "example.com", "443", true},
		{"port qualified domain match", "example.com:443", "example.com", "443", false},
		{"port qualified domain mismatch", "example.com:443", "example.com", "80", true},
		{"no match uses proxy", "other.net", "example.com", "80", true},
		{"empty host uses proxy", "example.com", "", "80", true},
		{"empty patterns skipped", ",,", "example.com", "80", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list := parseBypassList(tt.noProxy)
			got := shouldUseProxyList(tt.host, tt.port, list)
			if got != tt.want {
				t.Errorf("shouldUseProxyList(%q, %q, parse(%q)) = %v, want %v", tt.host, tt.port, tt.noProxy, got, tt.want)
			}
			if via := shouldUseProxy(tt.host, tt.port, tt.noProxy); via != got {
				t.Errorf("shouldUseProxy = %v, shouldUseProxyList = %v (parity broken)", via, got)
			}
		})
	}
}

// ============================================================================
// BOUNDARY TESTS — parseProxyURL / shouldUseProxy / detectFromEnvironment (from the former boundary_test.go; the windows-tagged siblings live in proxy_windows_test.go)
// ============================================================================

// Windows-only boundary tests (parseProxyOverride, windowsProxyBypass,
// parseWindowsProxyRoutes) live in proxy_windows_test.go behind the
// windows build tag: the symbols they exercise are defined in
// proxy_windows.go only, and an untagged test file broke `go test
// ./internal/proxy/` on every other platform.

// TestParseProxyURL_RejectsUnknownScheme pins the scheme allow-list arm: an
// explicitly schemed URL outside http/https/socks5/socks5h errors instead of
// silently dialing somewhere unexpected, and the error redacts any embedded
// credentials (the parse-error path quotes the sanitized form only).
func TestParseProxyURL_RejectsUnknownScheme(t *testing.T) {
	for _, raw := range []string{"httpx://proxy.example:8080", "socks4://proxy.example:1080", "ftp://proxy.example:21"} {
		u, err := parseProxyURL(raw)
		if err == nil {
			t.Errorf("parseProxyURL(%q) = %v, want scheme-rejection error", raw, u)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("error for %q leaks credential material: %v", raw, err)
		}
	}
}

// TestShouldUseProxy_Boundaries pins the remaining NO_PROXY matcher arms not
// covered by TestShouldUseProxy: CIDR entries for IP hosts, host:port entries
// with matching and mismatching ports, and entries that are only whitespace.
func TestShouldUseProxy_Boundaries(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		port    string
		noProxy string
		want    bool // true = SHOULD use proxy (no bypass)
	}{
		{name: "CIDR match bypasses", host: "10.1.2.3", port: "80", noProxy: "10.0.0.0/8", want: false},
		{name: "CIDR non-match still proxies", host: "192.168.1.1", port: "80", noProxy: "10.0.0.0/8", want: true},
		{name: "host:port exact bypasses", host: "example.com", port: "8080", noProxy: "example.com:8080", want: false},
		{name: "host:port mismatch proxies", host: "example.com", port: "9090", noProxy: "example.com:8080", want: true},
		{name: "host without port entry bypasses any port", host: "example.com", port: "9090", noProxy: "example.com", want: false},
		{name: "IP literal entry with port", host: "10.0.0.5", port: "3128", noProxy: "10.0.0.5:3128", want: false},
		{name: "whitespace-only entries ignored", host: "example.com", port: "80", noProxy: " , , ", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shouldUseProxy(tt.host, tt.port, tt.noProxy)
			if got != tt.want {
				t.Errorf("shouldUseProxy(%q, %q, %q) = %v, want %v", tt.host, tt.port, tt.noProxy, got, tt.want)
			}
		})
	}
}

// TestDetectFromEnvironment_InvalidSchemeErrors pins the fail-loud arm of the
// environment detector: a SET but INVALID proxy variable surfaces its parse
// error for the schemes it governs rather than silently direct-connecting.
func TestDetectFromEnvironment_InvalidSchemeErrors(t *testing.T) {
	t.Setenv("HTTP_PROXY", "not a valid proxy url zzz://x")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("NO_PROXY", "")

	fn := NewDetector().GetProxyFunc()
	if fn == nil {
		t.Fatal("detector returned nil proxy func with HTTP_PROXY set (invalid values must not disable detection)")
	}

	req, _ := http.NewRequest(http.MethodGet, "http://origin.example/", nil)
	if _, err := fn(req); err == nil {
		t.Error("invalid HTTP_PROXY should surface its parse error for http requests")
	}
}
