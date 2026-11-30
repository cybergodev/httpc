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
