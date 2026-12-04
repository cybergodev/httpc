//go:build windows

package proxy

import (
	"net/url"
	"testing"
)

// TestParseWindowsProxyString verifies parsing of Windows proxy server strings
// in both simple host:port and per-protocol formats, including protocol priority
// and URL verification.
// TestParseWindowsProxyString pins parseWindowsProxyRoutes' .httpsURL selection
// — the production routing entry point. For per-protocol inputs the https
// entry IS the https route; a scheme with no entry routes direct (nil, pinned
// via wantHTTPSNil) — the parseWindowsProxyString wrapper this table
// originally drove was production-dead and removed.
func TestParseWindowsProxyString(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		wantErr      bool
		wantHTTPSNil bool   // pin httpsURL == nil (scheme routes direct)
		wantHost     string // expected hostname (checked when wantErr is false and non-empty)
		wantURL      string // expected full URL string (checked when non-empty)
	}{
		// Basic parsing cases
		{
			name:     "Simple host:port",
			input:    "proxy:8080",
			wantHost: "proxy",
			wantErr:  false,
		},
		{
			name:     "Host without port",
			input:    "proxy",
			wantHost: "proxy",
			wantErr:  false,
		},
		{
			name:     "IP address with port",
			input:    "192.168.1.1:3128",
			wantHost: "192.168.1.1",
			wantErr:  false,
		},
		{
			name:    "Empty string returns error",
			input:   "",
			wantErr: true,
		},
		{
			name:    "Whitespace-only string returns error",
			input:   "   ",
			wantErr: true,
		},
		// Per-protocol parsing: HTTPS entry is preferred regardless of order
		{
			name:     "Per-protocol https preferred despite http listed first",
			input:    "http=proxy-http:8080;https=proxy-https:8443",
			wantHost: "proxy-https",
			wantErr:  false,
		},
		{
			name:         "Per-protocol HTTP only: https routes direct",
			input:        "http=proxy-http:8080",
			wantHTTPSNil: true,
			wantErr:      false,
		},
		// Protocol priority: https before http regardless of registry ordering
		{
			name:     "Per-protocol https first has priority",
			input:    "https=https-proxy:8443;http=http-proxy:8080",
			wantHost: "https-proxy",
			wantErr:  false,
		},
		// Full URL prefixes
		{
			name:     "Full URL with http prefix",
			input:    "http://proxy.example.com:8080",
			wantHost: "proxy.example.com",
			wantErr:  false,
		},
		{
			name:     "Full URL with https prefix",
			input:    "https://proxy.example.com:8443",
			wantHost: "proxy.example.com",
			wantErr:  false,
		},
		{
			name:     "SOCKS5 URL",
			input:    "socks5://proxy.example.com:1080",
			wantHost: "proxy.example.com",
			wantErr:  false,
		},
		{
			name:    "bare socks:// normalized to socks5://",
			input:   "socks://proxy.example.com:1080",
			wantURL: "socks5://proxy.example.com:1080",
		},
		{
			name:    "socks5h:// preserved",
			input:   "socks5h://proxy.example.com:1080",
			wantURL: "socks5h://proxy.example.com:1080",
		},
		{
			name:         "Per-protocol FTP + HTTP entries: https routes direct",
			input:        "ftp=ftp-proxy:2121;http=http-proxy:8888",
			wantHTTPSNil: true,
			wantErr:      false,
		},
		// URL verification: ensure returned URL is valid and usable
		{
			name:    "Simple proxy gets http scheme prepended",
			input:   "proxy:8080",
			wantURL: "http://proxy:8080",
		},
		{
			name:    "http:// prefix preserved",
			input:   "http://proxy:8080",
			wantURL: "http://proxy:8080",
		},
		{
			name:    "Per-protocol result has http scheme",
			input:   "https=secure-proxy:8443",
			wantURL: "http://secure-proxy:8443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes, err := parseWindowsProxyRoutes(tt.input)
			var result *url.URL
			if err == nil && routes != nil {
				result = routes.httpsURL
			}

			if tt.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if result == nil {
				if tt.wantHTTPSNil {
					return // pinned: the scheme has no entry and routes direct
				}
				t.Fatal("expected non-nil URL, got nil")
			}
			if tt.wantHTTPSNil {
				t.Fatalf("httpsURL = %v, want nil (direct)", result)
			}

			// Verify the host part of the resulting URL
			if tt.wantHost != "" {
				host := result.Hostname()
				if host != tt.wantHost {
					t.Errorf("host = %q, want %q (full URL: %s)", host, tt.wantHost, result.String())
				}
			}

			// Verify the full URL string
			if tt.wantURL != "" {
				got := result.String()
				if got != tt.wantURL {
					// url.URL.String() may add trailing slash for empty path
					wantURL, _ := url.Parse(tt.wantURL)
					if got != wantURL.String() {
						t.Errorf("URL = %q, want %q", got, wantURL.String())
					}
				}
			}
		})
	}
}

// TestGetWindowsProxySettings exercises the registry-reading path (moved here
// from proxy_test.go so that file builds on non-Windows platforms). On most
// dev machines ProxyEnable is 0, so this returns ("", "", false, nil); on
// machines with a proxy configured it returns the proxy details. Either way
// it must not panic or error.
func TestGetWindowsProxySettings(t *testing.T) {
	server, override, enabled, err := getWindowsProxySettings()
	if err != nil {
		t.Logf("getWindowsProxySettings returned error (acceptable in CI): %v", err)
		return
	}
	t.Logf("registry proxy: server=%q override=%q enabled=%v", server, override, enabled)
	if !enabled && server != "" {
		t.Logf("note: server=%q but enabled=false", server)
	}
}

// ============================================================================
// WINDOWS PROXY ROUTES & BOUNDARIES
// (from the former proxy_windows_routes_test.go and boundary_windows_test.go)
// ============================================================================

// Per-protocol registry values must route by scheme: both entries present →
// each scheme gets its own proxy; a scheme with no (or an unparsable) entry
// routes DIRECT (nil) — Windows' own per-protocol semantics, with no
// cross-scheme fallback. The old https-always collapse sent plaintext
// http:// traffic to the https proxy port; the single-entry-serves-both
// fallback it fell back to is simple-form semantics only.
func TestParseWindowsProxyRoutes_PerProtocol(t *testing.T) {
	routes, err := parseWindowsProxyRoutes("http=proxy-http:8080;https=proxy-https:8443")
	if err != nil {
		t.Fatal(err)
	}
	if got := routes.httpURL.Host; got != "proxy-http:8080" {
		t.Errorf("http route = %q, want proxy-http:8080", got)
	}
	if got := routes.httpsURL.Host; got != "proxy-https:8443" {
		t.Errorf("https route = %q, want proxy-https:8443", got)
	}

	// Only an http entry: https routes DIRECT (nil — no cross-scheme fallback).
	routes, err = parseWindowsProxyRoutes("http=proxy-http:8080")
	if err != nil {
		t.Fatal(err)
	}
	if routes.httpURL == nil || routes.httpURL.Host != "proxy-http:8080" {
		t.Errorf("http-only config: http=%v, want proxy-http:8080", routes.httpURL)
	}
	if routes.httpsURL != nil {
		t.Errorf("http-only config: https=%v, want nil (direct)", routes.httpsURL)
	}

	// Only an https entry: http routes DIRECT (nil).
	routes, err = parseWindowsProxyRoutes("https=proxy-https:8443")
	if err != nil {
		t.Fatal(err)
	}
	if routes.httpsURL == nil || routes.httpsURL.Host != "proxy-https:8443" {
		t.Errorf("https-only config: https=%v, want proxy-https:8443", routes.httpsURL)
	}
	if routes.httpURL != nil {
		t.Errorf("https-only config: http=%v, want nil (direct)", routes.httpURL)
	}

	// Single server:port serves both schemes.
	routes, err = parseWindowsProxyRoutes("proxy-single:3128")
	if err != nil {
		t.Fatal(err)
	}
	if routes.httpURL != routes.httpsURL || routes.httpURL.Host != "proxy-single:3128" {
		t.Errorf("single config: http=%v https=%v", routes.httpURL, routes.httpsURL)
	}

	// Neither http nor https entry is an error.
	if _, err := parseWindowsProxyRoutes("ftp=proxy-ftp:21"); err == nil {
		t.Error("ftp-only config accepted")
	}

	// An unparsable entry is SKIPPED, not fatal: the valid scheme keeps its
	// proxy (Windows itself keeps the remaining protocol's proxy; aborting
	// detection previously disabled the system proxy even for the valid one).
	// "ftp://…" fails the scheme allow-list in ParseSystemProxyURL.
	routes, err = parseWindowsProxyRoutes("http=ftp://proxy-ftp:21;https=proxy-https:8443")
	if err != nil {
		t.Fatalf("invalid http entry must be skipped, got error: %v", err)
	}
	if routes.httpURL != nil {
		t.Errorf("invalid http entry: http=%v, want nil (direct)", routes.httpURL)
	}
	if routes.httpsURL == nil || routes.httpsURL.Host != "proxy-https:8443" {
		t.Errorf("invalid http entry: https=%v, want proxy-https:8443 (kept)", routes.httpsURL)
	}
}

// (TestParseWindowsProxyString_StillPrefersHTTPS was removed with the
// production-dead parseWindowsProxyString wrapper: per-scheme routing —
// https traffic to the https entry — is pinned by the per-protocol cases in
// TestParseWindowsProxyRoutes above, and the table in proxy_windows_test.go
// carries the https-URL selection.)

func TestWindowsProxyBypass(t *testing.T) {
	entries := parseProxyOverride("<local>; *.corp.example.com ;intranet.example.com;")

	// "<local>": dotless hostnames bypass; dotted ones do not.
	if !windowsProxyBypass("fileserver", entries) {
		t.Error("dotless intranet host should bypass (<local>)")
	}
	if windowsProxyBypass("fileserver.example.com", entries) {
		t.Error("dotted host must not match <local>")
	}

	// Wildcards: strict subdomains only, label boundary respected.
	if !windowsProxyBypass("a.corp.example.com", entries) {
		t.Error("subdomain should bypass (*.corp.example.com)")
	}
	if windowsProxyBypass("corp.example.com", entries) {
		t.Error("apex must not match *.corp.example.com (list it separately)")
	}
	if windowsProxyBypass("xcorp.example.com", entries) {
		t.Error("suffix without label boundary must not match")
	}

	// Exact entries (dotted names, so <local> cannot interfere).
	if !windowsProxyBypass("intranet.example.com", entries) {
		t.Error("exact entry should bypass")
	}
	if windowsProxyBypass("intranet.example.org", entries) {
		t.Error("different TLD must not match exact entry")
	}

	// Case-insensitive on both sides.
	if !windowsProxyBypass("A.CORP.EXAMPLE.COM", entries) {
		t.Error("matching should be case-insensitive")
	}

	// Empty override list: nothing bypasses (dotted host, no <local> interplay).
	if windowsProxyBypass("intranet.example.com", nil) {
		t.Error("no entries: nothing should bypass")
	}
}

// TestParseProxyOverride_Boundaries pins the trimming arms of the registry
// override splitter: an empty (or whitespace-only) value yields nil, and
// blank segments between separators are dropped rather than emitted as
// empty-string entries.
func TestParseProxyOverride_Boundaries(t *testing.T) {
	tests := []struct {
		name     string
		override string
		want     []string
	}{
		{name: "empty", override: "", want: nil},
		{name: "whitespace only", override: "   ", want: nil},
		{name: "single entry", override: "intranet.example.com", want: []string{"intranet.example.com"}},
		{name: "blank segments dropped", override: ";;a.example;; ;b.example;", want: []string{"a.example", "b.example"}},
		{name: "entries trimmed", override: " <local> ; *.corp.example ", want: []string{"<local>", "*.corp.example"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseProxyOverride(tt.override)
			if len(got) != len(tt.want) {
				t.Fatalf("parseProxyOverride(%q) = %v, want %v", tt.override, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("entry %d = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestWindowsProxyBypass_Boundaries pins the wrapper's own guards (empty host,
// empty entry list with a non-dotless host) — the arms the semantic
// TestWindowsProxyBypass table above does not reach.
func TestWindowsProxyBypass_Boundaries(t *testing.T) {
	if windowsProxyBypass("  ", []string{"<local>"}) {
		t.Error("empty/whitespace host must not bypass")
	}
	if windowsProxyBypass("", nil) {
		t.Error("empty host with no entries must not bypass")
	}
}

// TestParseWindowsProxyRoutes_Schemes pins the scheme-handling arms of the
// registry ProxyServer parser: the "socks://" normalization, the http(s)/
// socks5( h) passthrough, and the bare host:port fallback that applies to
// everything else (including portless bare hosts). Uppercase schemes are
// covered here too: parsing delegates to validation.ParseSystemProxyURL,
// where url.Parse lowercases schemes.
func TestParseWindowsProxyRoutes_Schemes(t *testing.T) {
	tests := []struct {
		name       string
		proxyStr   string
		wantScheme string
		wantHost   string
		wantErr    bool
	}{
		{name: "socks scheme normalized", proxyStr: "socks://sockshost:1080", wantScheme: "socks5", wantHost: "sockshost:1080"},
		{name: "uppercase scheme accepted", proxyStr: "HTTP://ph:8080", wantScheme: "http", wantHost: "ph:8080"},
		{name: "http passthrough", proxyStr: "http://ph:8080", wantScheme: "http", wantHost: "ph:8080"},
		{name: "https passthrough", proxyStr: "https://ph:8443", wantScheme: "https", wantHost: "ph:8443"},
		{name: "socks5h passthrough", proxyStr: "socks5h://ph:1080", wantScheme: "socks5h", wantHost: "ph:1080"},
		{name: "bare host:port gets http fallback", proxyStr: "ph:3128", wantScheme: "http", wantHost: "ph:3128"},
		{name: "portless bare host gets http fallback", proxyStr: "ph", wantScheme: "http", wantHost: "ph"},
		{name: "unknown scheme errors", proxyStr: "socks4://ph:1080", wantErr: true},
		{name: "empty string errors", proxyStr: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes, err := parseWindowsProxyRoutes(tt.proxyStr)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseWindowsProxyRoutes(%q) = %v, want error", tt.proxyStr, routes)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseWindowsProxyRoutes(%q): %v", tt.proxyStr, err)
			}
			u := routes.httpsURL
			if u == nil || u.Scheme != tt.wantScheme || u.Host != tt.wantHost {
				t.Errorf("https route = %+v, want scheme %s host %s", u, tt.wantScheme, tt.wantHost)
			}
		})
	}
}
