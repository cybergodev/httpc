package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/security"
)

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

func TestCheckRedirect_SameOriginHeadersPreserved(t *testing.T) {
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

	redirectURL, _ := url.Parse("https://example.com/new-path")
	redirectReq, _ := http.NewRequest("GET", redirectURL.String(), nil)
	redirectReq.Header.Set("Authorization", "Bearer secret-token")

	originalURL, _ := url.Parse("https://example.com/old-path")
	originalReq, _ := http.NewRequest("GET", originalURL.String(), nil)

	settings := getRedirectSettings()
	settings.followRedirects = true
	settings.maxRedirects = 5
	ctx := context.WithValue(redirectReq.Context(), redirectContextKey{}, settings)
	redirectReq = redirectReq.WithContext(ctx)

	err = trans.checkRedirect(redirectReq, []*http.Request{originalReq})
	if err != nil {
		t.Fatalf("checkRedirect returned error: %v", err)
	}

	if redirectReq.Header.Get("Authorization") != "Bearer secret-token" {
		t.Error("Authorization should be preserved on same-origin redirect")
	}
	putRedirectSettings(settings)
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
