package proxy

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
)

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
