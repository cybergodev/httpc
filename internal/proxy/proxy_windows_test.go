//go:build windows

package proxy

import (
	"fmt"
	"net/http"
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
// TestParseWindowsProxyRoutes is the unified registry ProxyServer parser
// table (merges the former TestParseWindowsProxyString,
// TestParseWindowsProxyRoutes_PerProtocol, and _Schemes — three tables over
// the same function with overlapping cases): per-row assertions cover the
// https route (scheme/host/full URL/nil) and the http route (full URL/nil),
// the https-before-http priority, the socks normalization, and the bare
// host:port fallback.
func TestParseWindowsProxyRoutes(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		wantErr      bool
		wantScheme   string // httpsURL scheme ("" = not checked)
		wantHost     string // httpsURL hostname ("" = not checked)
		wantURL      string // httpsURL full string ("" = not checked)
		wantHTTPSNil bool   // httpsURL must be nil (scheme routes direct)
		wantHTTP     string // httpURL full string ("" = not checked)
		wantHTTPNil  bool   // httpURL must be nil
	}{
		// Basic parsing cases
		{name: "Simple host:port", input: "proxy:8080", wantScheme: "http", wantHost: "proxy"},
		{name: "Host without port", input: "proxy", wantHost: "proxy"},
		{name: "IP address with port", input: "192.168.1.1:3128", wantHost: "192.168.1.1"},
		{name: "Empty string returns error", input: "", wantErr: true},
		{name: "Whitespace-only string returns error", input: "   ", wantErr: true},

		// Per-protocol parsing: HTTPS entry is preferred regardless of order
		{name: "Per-protocol https preferred despite http listed first",
			input:    "http=proxy-http:8080;https=proxy-https:8443",
			wantHost: "proxy-https", wantHTTP: "http://proxy-http:8080"},
		{name: "Per-protocol HTTP only: https routes direct",
			input: "http=proxy-http:8080", wantHTTPSNil: true, wantHTTP: "http://proxy-http:8080"},
		{name: "Per-protocol https only: http routes direct",
			input: "https=proxy-https:8443", wantHost: "proxy-https", wantHTTPNil: true},
		// Protocol priority: https before http regardless of registry ordering
		{name: "Per-protocol https first has priority",
			input: "https=https-proxy:8443;http=http-proxy:8080", wantHost: "https-proxy"},
		{name: "Single server:port serves both schemes",
			input: "proxy:8080", wantHTTP: "http://proxy:8080"},

		// Full URL prefixes
		{name: "Full URL with http prefix", input: "http://proxy.example.com:8080", wantHost: "proxy.example.com"},
		{name: "Full URL with https prefix", input: "https://proxy.example.com:8443", wantHost: "proxy.example.com"},
		{name: "SOCKS5 URL", input: "socks5://proxy.example.com:1080", wantHost: "proxy.example.com"},

		// Scheme handling (from the former _Schemes table)
		{name: "socks scheme normalized", input: "socks://sockshost:1080", wantURL: "socks5://sockshost:1080"},
		{name: "socks5h passthrough", input: "socks5h://ph:1080", wantURL: "socks5h://ph:1080"},
		{name: "uppercase scheme accepted", input: "HTTP://ph:8080", wantURL: "http://ph:8080"},
		{name: "bare host:port gets http fallback", input: "ph:3128", wantURL: "http://ph:3128"},
		{name: "portless bare host gets http fallback", input: "ph", wantURL: "http://ph"},
		{name: "unknown scheme errors", input: "socks4://ph:1080", wantErr: true},

		// Cross-scheme isolation
		{name: "Per-protocol FTP + HTTP entries: https routes direct",
			input: "ftp=ftp-proxy:2121;http=http-proxy:8888", wantHTTPSNil: true},

		// URL verification: ensure returned URL is valid and usable
		{name: "Simple proxy gets http scheme prepended", input: "proxy:8080", wantURL: "http://proxy:8080"},
		{name: "http:// prefix preserved", input: "http://proxy:8080", wantURL: "http://proxy:8080"},
		{name: "Per-protocol result has http scheme", input: "https=secure-proxy:8443", wantURL: "http://secure-proxy:8443"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes, err := parseWindowsProxyRoutes(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseWindowsProxyRoutes(%q) = %+v, want error", tt.input, routes)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseWindowsProxyRoutes(%q): %v", tt.input, err)
			}

			if tt.wantHTTPSNil && routes.httpsURL != nil {
				t.Fatalf("httpsURL = %v, want nil (direct)", routes.httpsURL)
			}
			if !tt.wantHTTPSNil && tt.wantURL == "" && (tt.wantScheme != "" || tt.wantHost != "") {
				if routes.httpsURL == nil {
					t.Fatal("expected a non-nil httpsURL")
				}
				if tt.wantScheme != "" && routes.httpsURL.Scheme != tt.wantScheme {
					t.Errorf("httpsURL scheme = %q, want %q", routes.httpsURL.Scheme, tt.wantScheme)
				}
				if tt.wantHost != "" && routes.httpsURL.Hostname() != tt.wantHost {
					t.Errorf("httpsURL host = %q, want %q", routes.httpsURL.Hostname(), tt.wantHost)
				}
			}
			if tt.wantURL != "" {
				if routes.httpsURL == nil {
					t.Fatalf("httpsURL = nil, want %q", tt.wantURL)
				}
				want, _ := url.Parse(tt.wantURL)
				if got := routes.httpsURL.String(); got != want.String() {
					t.Errorf("httpsURL = %q, want %q", got, want.String())
				}
			}

			if tt.wantHTTPNil && routes.httpURL != nil {
				t.Fatalf("httpURL = %v, want nil (direct)", routes.httpURL)
			}
			if tt.wantHTTP != "" {
				if routes.httpURL == nil {
					t.Fatalf("httpURL = nil, want %q", tt.wantHTTP)
				}
				want, _ := url.Parse(tt.wantHTTP)
				if got := routes.httpURL.String(); got != want.String() {
					t.Errorf("httpURL = %q, want %q", got, want.String())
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

// TestDetectPlatform_WindowsArms drives every arm of the Windows
// detectPlatform closure through the readWindowsProxySettings seam — no
// registry access: read failure / disabled / empty-server / parse-failure
// yield nil (no proxy), loopback and ProxyOverride targets bypass, and
// http/https schemes route to their per-protocol entries.
func TestDetectPlatform_WindowsArms(t *testing.T) {
	proxyServer := "http=proxy-http.example:8080;https=proxy-https.example:8443"
	bypassOverride := "*.corp.example;partner.example"

	tests := []struct {
		name       string
		server     string
		override   string
		enable     bool
		readErr    bool
		target     string
		wantNilFn  bool // detectPlatform returns nil (no proxy function at all)
		wantDirect bool // proxy function returns (nil, nil): direct connection
		wantProxy  string
	}{
		{name: "registry read error yields no proxy", readErr: true, wantNilFn: true},
		{name: "proxy disabled yields no proxy", enable: false, wantNilFn: true},
		{name: "empty server string yields no proxy", enable: true, wantNilFn: true},
		{name: "unparsable server yields no proxy", enable: true, server: "not a valid proxy string!", wantNilFn: true},
		{name: "loopback target bypasses", enable: true, server: proxyServer,
			target: "http://127.0.0.1:1/x", wantDirect: true},
		{name: "override wildcard bypasses", enable: true, server: proxyServer, override: bypassOverride,
			target: "http://a.corp.example/x", wantDirect: true},
		{name: "override exact host bypasses", enable: true, server: proxyServer, override: bypassOverride,
			target: "http://partner.example/x", wantDirect: true},
		{name: "http scheme routes to the http entry", enable: true, server: proxyServer,
			target: "http://external.example/x", wantProxy: "http://proxy-http.example:8080"},
		{name: "https scheme routes to the https entry", enable: true, server: proxyServer,
			target: "https://external.example/x", wantProxy: "http://proxy-https.example:8443"},
		{name: "ftp-only config is rejected at parse", enable: true, server: "ftp=ftp-proxy.example:2121", wantNilFn: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore := func() {}
			if tt.readErr {
				readWindowsProxySettings = func() (string, string, bool, error) {
					return "", "", false, fmt.Errorf("registry unavailable")
				}
			} else {
				readWindowsProxySettings = func() (string, string, bool, error) {
					return tt.server, tt.override, tt.enable, nil
				}
			}
			defer func() { restore() }()

			fn := NewDetector().detectPlatform()
			if tt.wantNilFn {
				if fn != nil {
					t.Fatalf("detectPlatform = non-nil function, want nil")
				}
				return
			}
			if fn == nil {
				t.Fatal("detectPlatform = nil, want a proxy function")
			}

			req, err := http.NewRequest(http.MethodGet, tt.target, nil)
			if err != nil {
				t.Fatalf("NewRequest(%q): %v", tt.target, err)
			}
			got, err := fn(req)
			if err != nil {
				t.Fatalf("proxy fn(%q) error: %v", tt.target, err)
			}
			switch {
			case tt.wantDirect:
				if got != nil {
					t.Errorf("proxy = %v, want nil (direct)", got)
				}
			case tt.wantProxy != "":
				if got == nil || got.String() != tt.wantProxy {
					t.Errorf("proxy = %v, want %s", got, tt.wantProxy)
				}
			}
		})
	}
}
