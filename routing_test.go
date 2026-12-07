package httpc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// ============================================================================
// ROUTING OPTION TESTS — WithProxy / WithSystemProxy / WithTLSFingerprint
//
// Consolidates the former with_proxy_test.go, with_system_proxy_test.go,
// with_tls_fingerprint_test.go, and routed_clients_race_test.go (one scaffold
// family: the routed-client cache, the three routing options, and their
// extraction helpers).
// ============================================================================

// ----------------------------------------------------------------------------
// End-to-end routing
// ----------------------------------------------------------------------------

// TestWithProxy_RoutesThroughProxy is the end-to-end check: a package-level
// call carrying WithProxy must route through the named forward proxy, leaving
// the shared default client (which has no proxy) untouched. Both entrypoints
// are exercised: the Get verb and the context-taking Request (the former
// TestWithProxy_RequestMethodRoutes row).
func TestWithProxy_RoutesThroughProxy(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Proxy-ID"))) // best-effort test response
	}))
	defer target.Close()

	proxy := forwardProxy("with-proxy-A")
	defer proxy.Close()

	entrypoints := []struct {
		name string
		call func() (*Result, error)
	}{
		{"Get", func() (*Result, error) {
			return Get(target.URL, WithProxy(proxy.URL), WithAllowPrivateIPs(true))
		}},
		{"Request", func() (*Result, error) {
			return Request(context.Background(), "GET", target.URL, WithProxy(proxy.URL), WithAllowPrivateIPs(true))
		}},
	}

	for _, ep := range entrypoints {
		t.Run(ep.name, func(t *testing.T) {
			// WithAllowPrivateIPs(true) lets the localhost target through SSRF;
			// it is a plain per-request option and must still pass through the
			// routed client.
			result, err := ep.call()
			if err != nil {
				t.Fatalf("%s(WithProxy) failed: %v", ep.name, err)
			}
			if got := strings.TrimSpace(result.Body()); got != "with-proxy-A" {
				t.Errorf("body = %q, want %q (request did not route through the proxy)", got, "with-proxy-A")
			}
			if result.Meta == nil || result.Meta.ProxyURL != proxy.URL {
				t.Errorf("Meta.ProxyURL = %v, want %q", result.Meta, proxy.URL)
			}
		})
	}
}

// TestWithProxy_RoutesDirectWithoutProxy confirms the default path is unchanged:
// a plain Get (no WithProxy) still uses the default client with no proxy.
func TestWithProxy_RoutesDirectWithoutProxy(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct")) // best-effort test response
	}))
	defer target.Close()

	result, err := Get(target.URL, WithAllowPrivateIPs(true))
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}
	if got := strings.TrimSpace(result.Body()); got != "direct" {
		t.Errorf("body = %q, want %q", got, "direct")
	}
	if result.Meta != nil && result.Meta.ProxyURL != "" {
		t.Errorf("Meta.ProxyURL = %q, want empty for a direct request", result.Meta.ProxyURL)
	}
}

// ----------------------------------------------------------------------------
// Option validation
// ----------------------------------------------------------------------------

// TestRoutingOption_InvalidInput verifies each routing option is validated up
// front and its error wraps the same sentinel ValidateConfig uses for the
// corresponding Config field (Connection.ProxyURL → ErrInvalidConnection,
// Security.TLSFingerprint → ErrInvalidSecurity).
func TestRoutingOption_InvalidInput(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup

	tests := []struct {
		name         string
		call         func() (*Result, error)
		wantSentinel error
	}{
		{
			name:         "WithProxy rejects an unparseable URL",
			call:         func() (*Result, error) { return Get("https://example.com", WithProxy("://not-a-url")) },
			wantSentinel: ErrInvalidConnection,
		},
		{
			name:         "WithTLSFingerprint rejects an unknown preset",
			call:         func() (*Result, error) { return Get("https://example.com", WithTLSFingerprint("not-a-browser")) },
			wantSentinel: ErrInvalidSecurity,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.call()
			if err == nil {
				t.Fatal("expected an error for an invalid routing option")
			}
			if !errors.Is(err, tt.wantSentinel) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.wantSentinel)
			}
		})
	}
}

// TestRoutingOption_OnClientInstanceErrors pins that all three routing options
// have no per-request meaning on an explicit client: each must fail loudly
// rather than be silently ignored (their apply methods return an error).
// (Formerly three parallel tests, one per option.)
func TestRoutingOption_OnClientInstanceErrors(t *testing.T) {
	tests := []struct {
		name  string
		opt   RequestOption
		label string
	}{
		{"WithProxy", WithProxy("http://127.0.0.1:7890"), "WithProxy"},
		{"WithSystemProxy", WithSystemProxy(), "WithSystemProxy"},
		{"WithTLSFingerprint", WithTLSFingerprint("chrome"), "WithTLSFingerprint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Security.AllowPrivateIPs = true
			client, err := New(cfg)
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			if _, err = client.Get("https://example.com", tt.opt); err == nil {
				t.Errorf("expected %s on a client instance to return an error", tt.label)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Routed-client cache
// ----------------------------------------------------------------------------

// TestRoutingClientCacheIdentity pins the cache-key matrix through
// getOrCreateRoutedClient: rows with same=true must resolve to ONE cached
// client instance, rows with same=false to distinct instances.
//
//   - "aliases collapse": the routing key holds the canonical resolved preset
//     name, so alias spellings of "chrome" share an entry.
//   - "combined key": fingerprint + proxy together yield a client distinct from
//     either option alone.
func TestRoutingClientCacheIdentity(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup

	proxyA := "http://proxy-a:8080"
	proxyB := "http://proxy-b:8080"

	tests := []struct {
		name string
		a, b routingKey
		same bool
	}{
		{"same proxy key reuses one client", routingKey{proxy: proxyA}, routingKey{proxy: proxyA}, true},
		{"fingerprint alias spellings collapse", routingKey{fingerprint: "chrome"}, routingKey{fingerprint: "  Chrome  "}, true},
		{"distinct proxies get distinct clients", routingKey{proxy: proxyA}, routingKey{proxy: proxyB}, false},
		{"system proxy vs explicit proxy", routingKey{systemProxy: true}, routingKey{proxy: proxyA}, false},
		{"system proxy vs system proxy + fingerprint", routingKey{systemProxy: true}, routingKey{systemProxy: true, fingerprint: "chrome"}, false},
		{"proxy+fingerprint vs fingerprint only", routingKey{proxy: proxyA, fingerprint: "chrome"}, routingKey{fingerprint: "chrome"}, false},
		{"proxy+fingerprint vs proxy only", routingKey{proxy: proxyA, fingerprint: "chrome"}, routingKey{proxy: proxyA}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca, err := getOrCreateRoutedClient(tt.a)
			if err != nil {
				t.Fatalf("getOrCreateRoutedClient(%v) failed: %v", tt.a, err)
			}
			cb, err := getOrCreateRoutedClient(tt.b)
			if err != nil {
				t.Fatalf("getOrCreateRoutedClient(%v) failed: %v", tt.b, err)
			}
			got := ca.(*clientImpl) == cb.(*clientImpl)
			if got != tt.same {
				t.Errorf("keys %v / %v resolved to %v instances, want shared=%v",
					tt.a, tt.b, map[bool]string{true: "the same", false: "distinct"}[tt.same], tt.same)
			}
		})
	}
}

// TestRoutingClient_SelfHealAfterClose pins that a directly-closed routed
// client is self-healed on the next routing call, matching getDefaultClient's
// behavior.
func TestRoutingClient_SelfHealAfterClose(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup

	key := routingKey{proxy: "http://proxy-selfheal:8080"}
	c1, err := getOrCreateRoutedClient(key)
	if err != nil {
		t.Fatalf("getOrCreateRoutedClient failed: %v", err)
	}
	if err := c1.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	c2, err := getOrCreateRoutedClient(key)
	if err != nil {
		t.Fatalf("self-heal getOrCreateRoutedClient failed: %v", err)
	}
	if c2 == c1 {
		t.Error("expected a freshly initialized client after close, got the closed one")
	}
}

// TestCloseRoutedClients verifies the cache is cleared and clients are closed.
func TestCloseRoutedClients(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup

	c1, err := getOrCreateRoutedClient(routingKey{proxy: "http://proxy-close:8080"})
	if err != nil {
		t.Fatalf("getOrCreateRoutedClient failed: %v", err)
	}
	if err := CloseRoutedClients(); err != nil {
		t.Fatalf("CloseRoutedClients failed: %v", err)
	}
	if !c1.(*clientImpl).engine.IsClosed() {
		t.Error("expected the routed client to be closed by CloseRoutedClients")
	}

	// A subsequent call must recreate the client.
	c2, err := getOrCreateRoutedClient(routingKey{proxy: "http://proxy-close:8080"})
	if err != nil {
		t.Fatalf("recreate after CloseRoutedClients failed: %v", err)
	}
	if c2 == c1 {
		t.Error("expected a fresh client after CloseRoutedClients")
	}
}

// ----------------------------------------------------------------------------
// WithSystemProxy — env-based routing
// ----------------------------------------------------------------------------

// setSystemProxyEnv installs the given proxy environment values for the test.
// t.Setenv serializes env mutation across tests, so tests that mutate
// HTTP(S)_PROXY/NO_PROXY do not race.
func setSystemProxyEnv(t *testing.T, httpProxy, httpsProxy, noProxy string) {
	t.Helper()
	t.Setenv("HTTP_PROXY", httpProxy)
	t.Setenv("HTTPS_PROXY", httpsProxy)
	t.Setenv("NO_PROXY", noProxy)
}

// fakeSystemProxy is a proxy that responds directly (without reaching the
// target). It exists because system-proxy detection bypasses loopback targets
// (matching net/http), so an end-to-end test needs a NON-loopback target that
// never actually has to be reachable — the fake proxy short-circuits.
func fakeSystemProxy(id string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied-" + id)) // best-effort test response
	}))
}

// TestWithSystemProxy_RoutesThroughEnvProxy is the end-to-end check: a
// package-level call carrying WithSystemProxy routes through a client with
// system-proxy detection enabled, which reads the HTTP_PROXY env var and
// forwards the request through the named proxy. Both entrypoints are
// exercised: the Get verb and the context-taking Request (the former
// TestWithSystemProxy_RequestMethodRoutes row).
func TestWithSystemProxy_RoutesThroughEnvProxy(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

	proxy := fakeSystemProxy("sys-a")
	defer proxy.Close()

	// Point the system proxy at our fake proxy. t.Setenv serializes env
	// mutation across tests.
	setSystemProxyEnv(t, proxy.URL, "", "")

	// example.com is non-loopback, so the detector does NOT bypass it; the fake
	// proxy short-circuits, so the target is never actually contacted.
	// WithAllowPrivateIPs(true) skips the proxied-target SSRF guard's DNS.
	entrypoints := []struct {
		name string
		call func() (*Result, error)
	}{
		{"Get", func() (*Result, error) {
			return Get("http://example.com/", WithSystemProxy(), WithAllowPrivateIPs(true))
		}},
		{"Request", func() (*Result, error) {
			return Request(context.Background(), "GET", "http://example.com/", WithSystemProxy(), WithAllowPrivateIPs(true))
		}},
	}

	for _, ep := range entrypoints {
		t.Run(ep.name, func(t *testing.T) {
			result, err := ep.call()
			if err != nil {
				t.Fatalf("%s(WithSystemProxy) failed: %v", ep.name, err)
			}
			if got := strings.TrimSpace(result.Body()); got != "proxied-sys-a" {
				t.Errorf("body = %q, want %q (request did not route through the system proxy)", got, "proxied-sys-a")
			}
		})
	}
}

// TestWithSystemProxy_NoProxyConfigured verifies that WithSystemProxy degrades
// to a direct connection when no system proxy is configured — the request must
// still succeed without an error.
func TestWithSystemProxy_NoProxyConfigured(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct")) // best-effort test response
	}))
	defer target.Close()

	// Clear proxy env vars so detection finds nothing.
	setSystemProxyEnv(t, "", "", "")

	result, err := Get(target.URL, WithSystemProxy(), WithAllowPrivateIPs(true))
	if err != nil {
		t.Fatalf("Get(WithSystemProxy, no proxy) failed: %v", err)
	}
	if got := strings.TrimSpace(result.Body()); got != "direct" {
		t.Errorf("body = %q, want %q (direct connection when no system proxy)", got, "direct")
	}
}

// TestWithSystemProxy_ExplicitProxyPrecedence pins that WithProxy takes
// precedence over WithSystemProxy: a call carrying both routes through the
// explicit proxy (and collapses onto the explicit-proxy cache key, asserted by
// the identity matrix in TestRoutingClientCacheIdentity).
func TestWithSystemProxy_ExplicitProxyPrecedence(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Proxy-ID"))) // best-effort test response
	}))
	defer target.Close()

	explicit := forwardProxy("explicit-proxy")
	defer explicit.Close()
	sysProxy := forwardProxy("sys-proxy")
	defer sysProxy.Close()

	// The system proxy points at sys-proxy, but WithProxy must win.
	setSystemProxyEnv(t, sysProxy.URL, "", "")

	result, err := Get(target.URL,
		WithProxy(explicit.URL),
		WithSystemProxy(),
		WithAllowPrivateIPs(true),
	)
	if err != nil {
		t.Fatalf("Get(WithProxy + WithSystemProxy) failed: %v", err)
	}
	if got := strings.TrimSpace(result.Body()); got != "explicit-proxy" {
		t.Errorf("body = %q, want %q (WithProxy must take precedence over WithSystemProxy)", got, "explicit-proxy")
	}
}

// ----------------------------------------------------------------------------
// WithTLSFingerprint — fingerprinted routing
// ----------------------------------------------------------------------------

// fingerprintHandler responds with the browser preset's User-Agent so the test
// can assert the fingerprinted client actually impersonated the browser (the
// fingerprint path replaces the httpc/1.0 default UA with the preset's).
func fingerprintHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.UserAgent())) // best-effort test response
	}
}

// TestWithTLSFingerprint_Chrome verifies a package-level Get carrying
// WithTLSFingerprint routes through a fingerprinted client: the User-Agent seen
// by the server is the Chrome preset's, not the httpc/1.0 default.
func TestWithTLSFingerprint_Chrome(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

	srv := httptest.NewServer(fingerprintHandler())
	defer srv.Close()

	result, err := Get(srv.URL, WithTLSFingerprint("chrome"), WithAllowPrivateIPs(true))
	if err != nil {
		t.Fatalf("Get(WithTLSFingerprint) failed: %v", err)
	}
	ua := result.Body()
	if strings.Contains(ua, "httpc/1.0") {
		t.Errorf("User-Agent = %q, want the Chrome preset UA (not the httpc/1.0 default)", ua)
	}
	if !strings.Contains(ua, "Chrome/") {
		t.Errorf("User-Agent = %q, want a Chrome/ token from the preset", ua)
	}
}

// ----------------------------------------------------------------------------
// Option extraction / stripping helpers
// ----------------------------------------------------------------------------

// TestRoutingOption_Extractors pins the static option extraction helpers
// (former TestExtractProxyOption / TestExtractSystemProxyOption /
// TestExtractFingerprintOption) and stripRoutingOptions (former
// TestStripRoutingOptions / TestStripRoutingOptions_SystemProxy) in one place.
func TestRoutingOption_Extractors(t *testing.T) {
	po := WithProxy("http://proxy:8080").(*proxyOption)
	fo := WithTLSFingerprint("firefox").(*fingerprintOption)
	h := WithHeader("A", "B")

	t.Run("extractProxyOption", func(t *testing.T) {
		if got := extractProxyOption(nil); got != nil {
			t.Errorf("extractProxyOption(nil) = %v, want nil", got)
		}
		if got := extractProxyOption([]RequestOption{WithHeader("A", "B")}); got != nil {
			t.Errorf("extractProxyOption without WithProxy = %v, want nil", got)
		}
		if got := extractProxyOption([]RequestOption{WithHeader("A", "B"), po}); got != po {
			t.Errorf("extractProxyOption = %v, want the proxyOption", got)
		}
	})

	t.Run("extractSystemProxyOption", func(t *testing.T) {
		if got := extractSystemProxyOption(nil); got {
			t.Error("extractSystemProxyOption(nil) = true, want false")
		}
		if got := extractSystemProxyOption([]RequestOption{WithHeader("A", "B")}); got {
			t.Error("extractSystemProxyOption without WithSystemProxy = true, want false")
		}
		if got := extractSystemProxyOption([]RequestOption{WithHeader("A", "B"), WithSystemProxy()}); !got {
			t.Error("extractSystemProxyOption with WithSystemProxy = false, want true")
		}
	})

	t.Run("extractFingerprintOption", func(t *testing.T) {
		if got := extractFingerprintOption(nil); got != nil {
			t.Errorf("extractFingerprintOption(nil) = %v, want nil", got)
		}
		if got := extractFingerprintOption([]RequestOption{WithHeader("A", "B")}); got != nil {
			t.Errorf("extractFingerprintOption without WithTLSFingerprint = %v, want nil", got)
		}
		if got := extractFingerprintOption([]RequestOption{WithHeader("A", "B"), fo}); got != fo {
			t.Errorf("extractFingerprintOption = %v, want the fingerprintOption", got)
		}
	})

	t.Run("stripRoutingOptions", func(t *testing.T) {
		if got := stripRoutingOptions(nil); got != nil {
			t.Errorf("stripRoutingOptions(nil) = %v, want nil", got)
		}
		if got := stripRoutingOptions([]RequestOption{h}); len(got) != 1 || got[0] != h {
			t.Errorf("stripRoutingOptions without routing options = %v, want the original option", got)
		}
		// Every routing option kind must be stripped: proxy, system-proxy
		// marker, and fingerprint together leave only the plain option.
		got := stripRoutingOptions([]RequestOption{h, po, WithSystemProxy(), WithTLSFingerprint("chrome")})
		if len(got) != 1 || got[0] != h {
			t.Errorf("stripRoutingOptions = %v, want [headerOption]", got)
		}
	})
}

// ----------------------------------------------------------------------------
// Cache-key rendering & race safety
// ----------------------------------------------------------------------------

func TestRoutingKeyStringRedactsProxyCredentials(t *testing.T) {
	// CloseRoutedClients interpolates the key into a returned error, which
	// apps typically log; the raw proxy URL must never reach that string.
	k := routingKey{
		proxy:       "http://user:supersecret@proxy.example.com:8080",
		systemProxy: true,
		fingerprint: "chrome",
	}
	s := k.String()
	if strings.Contains(s, "supersecret") {
		t.Errorf("routingKey.String() leaks the proxy password: %s", s)
	}
	if !strings.Contains(s, "proxy.example.com:8080") {
		t.Errorf("routingKey.String() should keep the dial address for debugging: %s", s)
	}
	if !strings.Contains(s, "chrome") {
		t.Errorf("routingKey.String() should keep the fingerprint: %s", s)
	}

	// An unparseable URL must render as a placeholder, never echo raw input.
	bad := routingKey{proxy: "http://u:p@%zz[invalid"}
	if strings.Contains(bad.String(), "u:p@") {
		t.Errorf("routingKey.String() leaked credentials from an unparseable URL: %s", bad.String())
	}

	// Zero key stays recognizable.
	if z := (routingKey{}).String(); !strings.Contains(z, "systemProxy:false") {
		t.Errorf("zero key rendering unexpected: %s", z)
	}
}

// TestRoutedClientsCacheBoundedByMaxRoutedClients pins the FIFO eviction contract:
// the package-level routed-client cache never exceeds Config.MaxRoutedClients,
// the OLDEST entries go first, and re-requesting an evicted key recreates it.
// Without the bound, per-user proxy routing pinned one live client (transport +
// connection pool) per distinct proxy URL for the process lifetime.
func TestRoutedClientsCacheBoundedByMaxRoutedClients(t *testing.T) {
	// Reset the global cache for a clean count, and restore the global cap.
	if err := CloseRoutedClients(); err != nil {
		t.Fatalf("CloseRoutedClients: %v", err)
	}
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	t.Cleanup(func() { routedClientsCap.Store(DefaultMaxRoutedClients) })

	// Adopt a tiny cap through the supported surface: New with the config field.
	client, err := New(func() Config {
		cfg := DefaultConfig()
		cfg.MaxRoutedClients = 2
		return cfg
	}())
	if err != nil {
		t.Fatalf("New with MaxRoutedClients=2: %v", err)
	}
	defer func() { _ = client.Close() }()

	keys := []routingKey{
		{proxy: "http://cap-proxy-1:8080"},
		{proxy: "http://cap-proxy-2:8080"},
		{proxy: "http://cap-proxy-3:8080"},
	}
	for i, k := range keys {
		if _, err := getOrCreateRoutedClient(k); err != nil {
			t.Fatalf("create routed client %d: %v", i, err)
		}
	}

	count := 0
	routedClients.Range(func(_, _ any) bool { count++; return true })
	if count != 2 {
		t.Errorf("cache size = %d, want 2 (cap enforced)", count)
	}
	if _, ok := routedClients.Load(keys[0]); ok {
		t.Error("oldest entry survived eviction")
	}
	for _, k := range keys[len(keys)-2:] {
		if _, ok := routedClients.Load(k); !ok {
			t.Errorf("recent entry %v evicted out of order", k)
		}
	}

	// Re-requesting an evicted key recreates it and evicts the next-oldest.
	if _, err := getOrCreateRoutedClient(keys[0]); err != nil {
		t.Fatalf("recreate evicted key: %v", err)
	}
	if _, ok := routedClients.Load(keys[0]); !ok {
		t.Error("evicted key not recreated")
	}
	if _, ok := routedClients.Load(keys[1]); ok {
		t.Error("next-oldest entry should have been evicted by the recreation")
	}
	if len(routedClientsOrder) != 2 {
		t.Errorf("FIFO order slice length = %d, want 2 (order stays in sync with the cache)", len(routedClientsOrder))
	}
}

// TestRoutedClientsRaceNeverReturnsSelfClosedClient stresses the routed-client
// cache creation path against an external closer. Invariant: a client returned
// by getOrCreateRoutedClient may only be dead at the caller if the test's own
// closer closed it. A dead client the closer never touched can only have been
// closed by the resolution path itself — the getOrCreateRoutedClient loser
// branch previously closed its own client BEFORE checking whether the raced-in
// winner was usable, then returned that same (now closed) client when the
// winner turned out dead.
func TestRoutedClientsRaceNeverReturnsSelfClosedClient(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup

	const goroutines = 8
	const iterations = 300
	key := routingKey{proxy: "http://race-proxy:8080"}

	// externallyClosed records every client instance the closer has closed.
	// Guarded by mu; the closer records BEFORE closing so a concurrent
	// dead-at-return observation always finds the instance registered.
	var mu sync.Mutex
	externallyClosed := make(map[*clientImpl]bool)

	stop := make(chan struct{})
	var closerDone sync.WaitGroup
	closerDone.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Close cached entries WITHOUT deleting them: a closed entry left
			// in the map is exactly the state that drives creators into the
			// race-resolution branch.
			routedClients.Range(func(_, v any) bool {
				e := v.(*routingClientEntry)
				mu.Lock()
				externallyClosed[e.client] = true
				mu.Unlock()
				_ = e.client.Close()
				return true
			})
			runtime.Gosched()
		}
	})

	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for range goroutines {
		wg.Go(func() {
			for j := range iterations {
				c, err := getOrCreateRoutedClient(key)
				if err != nil {
					errs <- fmt.Errorf("getOrCreateRoutedClient: %w", err)
					return
				}
				impl := c.(*clientImpl)
				if impl.engine.IsClosed() {
					mu.Lock()
					known := externallyClosed[impl]
					mu.Unlock()
					if !known {
						errs <- fmt.Errorf("iteration %d: returned a closed client the test never closed (self-closed by the race-resolution path)", j)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	closerDone.Wait()

	select {
	case err := <-errs:
		t.Error(err)
	default:
	}
}
