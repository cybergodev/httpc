package validation

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIsPrivateOrReservedIP(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		// IPv4 private addresses
		{"IPv4 loopback", "127.0.0.1", true},
		{"IPv4 private A", "10.0.0.1", true},
		{"IPv4 private B", "172.16.0.1", true},
		{"IPv4 private C", "192.168.1.1", true},
		{"IPv4 link-local", "169.254.1.1", true},
		{"IPv4 multicast", "224.0.0.1", true},
		{"IPv4 unspecified", "0.0.0.0", true},

		// IPv4 reserved ranges
		{"IPv4 Class E", "240.0.0.1", true},
		{"IPv4 This network", "0.1.2.3", true},
		{"IPv4 CGNAT (RFC 6598) blocked", "100.64.0.1", true},
		{"IPv4 Benchmarking (allowed - Clash/Surge fake-IP)", "198.18.0.1", false},

		// IPv4 public addresses
		{"IPv4 public Google DNS", "8.8.8.8", false},
		{"IPv4 public Cloudflare", "1.1.1.1", false},
		{"IPv4 public", "93.184.216.34", false},

		// IPv6 addresses
		{"IPv6 loopback", "::1", true},
		{"IPv6 unspecified", "::", true},
		{"IPv6 private fc00", "fc00::1", true},
		{"IPv6 private fd00", "fd00::1", true},
		{"IPv6 link-local", "fe80::1", true},
		{"IPv6 documentation", "2001:db8::1", true},

		// IPv6 public addresses
		{"IPv6 public Google", "2001:4860:4860::8888", false},
		{"IPv6 public Cloudflare", "2606:4700:4700::1111", false},

		// IPv4-mapped IPv6 addresses (SSRF bypass prevention)
		{"IPv4-mapped loopback", "::ffff:127.0.0.1", true},
		{"IPv4-mapped private A", "::ffff:10.0.0.1", true},
		{"IPv4-mapped private B", "::ffff:172.16.0.1", true},
		{"IPv4-mapped private C", "::ffff:192.168.1.1", true},
		{"IPv4-mapped public", "::ffff:8.8.8.8", false},
		{"IPv4-mapped link-local", "::ffff:169.254.1.1", true},
		{"IPv4-mapped CGNAT (RFC 6598) blocked", "::ffff:100.64.0.1", true},

		// NAT64 well-known prefix (RFC 6052)
		{"NAT64 mapped loopback", "64:ff9b::7f00:1", true},
		{"NAT64 mapped metadata", "64:ff9b::a9fe:a9fe", true},
		{"NAT64 mapped private", "64:ff9b::a00:1", true},
		{"NAT64 mapped public", "64:ff9b::808:808", false},

		// Local-Use NAT64 prefix (RFC 8215): blocked wholesale — it may carry
		// translations of RFC 1918 addresses at non-fixed offsets.
		{"RFC 8215 local-use NAT64 private target", "64:ff9b:1::a00:1", true},
		{"RFC 8215 local-use NAT64 public target", "64:ff9b:1::808:808", true},

		// Remaining SSRF bypass literals (formerly TestSSRFBypassPrevention,
		// retired as a strict subset of this table)
		{"IPv4-mapped loopback variant", "::ffff:127.0.0.2", true},
		{"IPv4-mapped unspecified", "::ffff:0.0.0.0", true},
		{"IPv4-mapped public Cloudflare", "::ffff:1.1.1.1", false},
		{"IPv6 unique local max", "fdff:ffff:ffff:ffff::1", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("Failed to parse IP: %s", tt.ip)
			}
			result := isPrivateOrReservedIP(ip, false)
			if result != tt.expected {
				t.Errorf("isPrivateOrReservedIP(%s) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

// parseExemptCIDRs is a test-only helper that parses CIDR strings into net.IPNet
// slices. It mirrors the CIDR parsing performed by the public Config layer
// (Config.parseSSRFExemptCIDRs) so the validation tests below can build exempt
// ranges without importing the httpc package.
func parseExemptCIDRs(cidrs []string) ([]*net.IPNet, error) {
	if len(cidrs) == 0 {
		return nil, nil
	}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

func TestIsLocalhost(t *testing.T) {
	tests := []struct {
		name     string
		hostname string
		expected bool
	}{
		// Standard localhost
		{"localhost lowercase", "localhost", true},
		{"localhost uppercase", "LOCALHOST", true},
		{"localhost mixed case", "LocalHost", true},

		// IP addresses
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.2", "127.0.0.2", true},
		{"127.1.1.1", "127.1.1.1", true},
		{"::1", "::1", true},
		{"0.0.0.0", "0.0.0.0", true},
		{"::", "::", true},

		// Known local DNS names (still blocked)
		{"localhost.localdomain", "localhost.localdomain", true},
		{"LOCALHOST.LOCALDOMAIN", "LOCALHOST.LOCALDOMAIN", true},
		{"localhost.localdomain.", "localhost.localdomain.", true},
		{"LOCALHOST.LOCALDOMAIN.", "LOCALHOST.LOCALDOMAIN.", true},

		// Legitimate localhost.* public domains (no longer blocked at this layer;
		// if they resolve to loopback IPs, the dialer will still block them)
		{"localhost.local", "localhost.local", false},
		{"localhost.example.com", "localhost.example.com", false},
		{"localhost.dev.mycompany.com", "localhost.dev.mycompany.com", false},

		// Non-localhost
		{"example.com", "example.com", false},
		{"192.168.1.1", "192.168.1.1", false},
		{"mylocalhost.com", "mylocalhost.com", false}, // "localhost" not at start
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isLocalhost(tt.hostname)
			if result != tt.expected {
				t.Errorf("isLocalhost(%s) = %v, want %v", tt.hostname, result, tt.expected)
			}
		})
	}
}

// TestSSRFBypassPrevention is retired: every row was a strict subset of
// TestIsPrivateOrReservedIP (same function, same equivalence classes); the
// rows not already present there were folded into its table.

// TestCanonicalProxyAddr verifies the host:port canonicalization against
// net/http's dial-time address, including default-port application, explicit
// empty port ("http://proxy:"), and the nil short-circuit.
func TestCanonicalProxyAddr(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		want    string
		wantNil bool
	}{
		{"nil URL", "", "", true},
		{"http with explicit port", "http://proxy:8080", "proxy:8080", false},
		{"http default port applied", "http://proxy", "proxy:80", false},
		{"https default port applied", "https://proxy", "proxy:443", false},
		{"socks5 default port applied", "socks5://proxy", "proxy:1080", false},
		{"socks5h default port applied", "socks5h://proxy", "proxy:1080", false},
		// url.Port() returns "" for a present-but-empty port, so the scheme
		// default must still apply (mirrors net/http canonicalAddr).
		{"http empty port gets default", "http://proxy:", "proxy:80", false},
		{"unknown scheme no default", "gopher://proxy", "proxy:", false},
		{"ipv6 literal with port", "http://[::1]:3128", "[::1]:3128", false},
		{"ipv6 literal default port", "http://[::1]", "[::1]:80", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var u *url.URL
			if !tt.wantNil {
				parsed, err := url.Parse(tt.rawURL)
				if err != nil {
					t.Fatalf("url.Parse(%q) error: %v", tt.rawURL, err)
				}
				u = parsed
			}

			got := CanonicalProxyAddr(u)
			if got != tt.want {
				t.Errorf("CanonicalProxyAddr(%q) = %q, want %q", tt.rawURL, got, tt.want)
			}
		})
	}
}

func Test_parseExemptCIDRs(t *testing.T) {
	tests := []struct {
		name    string
		cidrs   []string
		wantLen int
		wantErr bool
	}{
		{"nil input", nil, 0, false},
		{"empty input", []string{}, 0, false},
		{"single valid", []string{"10.0.0.0/8"}, 1, false},
		{"multiple valid", []string{"10.0.0.0/8", "172.16.0.0/12"}, 2, false},
		{"invalid CIDR", []string{"not-a-cidr"}, 0, true},
		{"mixed valid and invalid", []string{"10.0.0.0/8", "bad"}, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nets, err := parseExemptCIDRs(tt.cidrs)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if len(nets) != tt.wantLen {
				t.Errorf("got %d nets, want %d", len(nets), tt.wantLen)
			}
		})
	}
}

func TestIsIPExempted(t *testing.T) {
	nets, err := parseExemptCIDRs([]string{"10.0.0.0/8", "100.64.0.0/10"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"exempt 10.x", "10.0.0.1", true},
		{"exempt 10.255.255.255", "10.255.255.255", true},
		{"exempt CGNAT", "100.64.0.1", true},
		{"not exempt 192.168", "192.168.1.1", false},
		{"not exempt public", "8.8.8.8", false},
		{"not exempt 127", "127.0.0.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("Failed to parse IP: %s", tt.ip)
			}
			result := isIPExempted(ip, nets)
			if result != tt.expected {
				t.Errorf("isIPExempted(%s) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestValidateIPWithExemptions(t *testing.T) {
	nets, err := parseExemptCIDRs([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		ip      string
		wantErr bool
	}{
		{"public IP no error", "8.8.8.8", false},
		{"exempt private IP no error", "10.0.0.1", false},
		{"non-exempt private IP error", "192.168.1.1", true},
		{"loopback error", "127.0.0.1", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("Failed to parse IP: %s", tt.ip)
			}
			err := ValidateIPWithExemptions(ip, nets, false)
			if tt.wantErr && err == nil {
				t.Errorf("ValidateIPWithExemptions(%s) expected error, got nil", tt.ip)
			}
			if !tt.wantErr && err != nil {
				t.Errorf("ValidateIPWithExemptions(%s) unexpected error: %v", tt.ip, err)
			}
		})
	}
}

func TestValidateSSRFHost(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		exemptNets []string
		wantErr    bool
		errContain string
	}{
		{"localhost blocked", "localhost", nil, true, "localhost"},
		{"localhost with port blocked", "localhost:8080", nil, true, "localhost"},
		{"127.0.0.1 blocked", "127.0.0.1", nil, true, "private/reserved"},
		{"private IP blocked", "192.168.1.1", nil, true, "private/reserved"},
		{"public IP allowed", "8.8.8.8", nil, false, ""},
		{"public IP with port allowed", "8.8.8.8:443", nil, false, ""},
		{"exempt private IP allowed", "10.0.0.1", []string{"10.0.0.0/8"}, false, ""},
		{"non-exempt private IP blocked", "192.168.1.1", []string{"10.0.0.0/8"}, true, "private/reserved"},
		{"normal hostname allowed", "api.example.com", nil, false, ""},
		// Loopback IP literals honor exemptNets exactly like the dial-layer IP
		// checks (the pre-check previously hard-blocked them ahead of the
		// exemption lookup, disagreeing with the execution layers); the bare
		// "localhost" NAME stays hard-blocked regardless of exemptions.
		{"exempt loopback literal allowed", "127.0.0.1", []string{"127.0.0.0/8"}, false, ""},
		{"exempt IPv6 loopback literal allowed", "::1", []string{"::1/128"}, false, ""},
		{"exempt bracketed IPv6 loopback allowed", "[::1]", []string{"::1/128"}, false, ""},
		{"loopback literal under other exemption blocked", "127.0.0.1", []string{"10.0.0.0/8"}, true, "private/reserved"},
		// Unspecified addresses rode isLocalhost's switch before the literal
		// path moved ahead of it — pin that the exemption-aware path still
		// classifies them as reserved (IsUnspecified / 0.0.0.0/8).
		{"unspecified IPv4 blocked", "0.0.0.0", nil, true, "private/reserved"},
		{"unspecified IPv6 blocked", "::", nil, true, "private/reserved"},
		{"localhost name with exemption still blocked", "localhost", []string{"127.0.0.0/8"}, true, "localhost"},
		// Zoned literals must reach the same verdict as their unzoned
		// spelling: net.ParseIP rejects zones, so they previously skipped
		// the literal branch entirely.
		{"zoned link-local IPv6 blocked", "fe80::1%eth0", nil, true, "private/reserved"},
		{"zoned loopback IPv6 blocked", "::1%eth0", nil, true, "private/reserved"},
		{"zoned public IPv4 allowed", "8.8.8.8%eth0", nil, false, ""},
		{"percent mid-name is not a zone", "a%b.example.com", nil, false, ""},
		// Double-'%' spellings split at the FIRST '%', matching the
		// resolver's zone handling (LookupIPAddr resolves the host part
		// before the first '%' with the rest as the zone).
		{"double-percent zone blocked at pre-check", "fe80::1%eth0%1", nil, true, "private/reserved"},
		// Short-form inet_aton literals must be blocked: proxied requests
		// resolve the host remotely where libc resolvers still accept them.
		{"short-form two-part IP blocked", "10.1", nil, true, "legacy"},
		{"short-form three-part IP blocked", "192.168.1", nil, true, "legacy"},
		{"out-of-range octet blocked", "1.2.3.256", nil, true, "legacy"},
		{"short-form with port blocked", "10.1:8080", nil, true, "legacy"},
		// Trailing-dot FQDN spellings must not bypass hostname checks;
		// multi-dot spellings are trimmed too.
		{"trailing-dot localhost blocked", "localhost.", nil, true, "localhost"},
		{"trailing-dot loopback blocked", "127.0.0.1.", nil, true, "private/reserved"},
		{"trailing-dot private IP blocked", "10.0.0.1.", nil, true, "private/reserved"},
		{"trailing-dot loopback literal exempt allowed", "127.0.0.1.", []string{"127.0.0.0/8"}, false, ""},
		{"multi-dot localhost blocked", "localhost..", nil, true, "localhost"},
		// UTS-46 folds full-width spellings to the ASCII name before the checks.
		{"full-width localhost blocked", "ｌｏｃａｌｈｏｓｔ", nil, true, "localhost"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nets []*net.IPNet
			if len(tt.exemptNets) > 0 {
				var err error
				nets, err = parseExemptCIDRs(tt.exemptNets)
				if err != nil {
					t.Fatalf("parseExemptCIDRs error: %v", err)
				}
			}
			err := ValidateSSRFHost(tt.host, nets, false)
			if tt.wantErr && err == nil {
				t.Errorf("ValidateSSRFHost(%q) expected error, got nil", tt.host)
			}
			if !tt.wantErr && err != nil {
				t.Errorf("ValidateSSRFHost(%q) unexpected error: %v", tt.host, err)
			}
			if tt.wantErr && err != nil && tt.errContain != "" {
				if !strings.Contains(err.Error(), tt.errContain) {
					t.Errorf("ValidateSSRFHost(%q) error %q should contain %q", tt.host, err.Error(), tt.errContain)
				}
			}
		})
	}
}

func TestIsPrivateOrReservedIP_BoundaryConditions(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		// IPv4 boundary addresses
		{"IPv4 broadcast 255.255.255.255", "255.255.255.255", true},
		{"IPv4 private A network boundary", "10.0.0.0", true},
		{"IPv4 private A network end", "10.255.255.255", true},
		{"IPv4 private B start", "172.16.0.0", true},
		{"IPv4 private B end", "172.31.255.255", true},
		{"IPv4 private B just before", "172.15.255.255", false},
		{"IPv4 private B just after", "172.32.0.0", false},
		{"IPv4 private C start", "192.168.0.0", true},
		{"IPv4 private C end", "192.168.255.255", true},
		{"IPv4 link-local start", "169.254.0.0", true},
		{"IPv4 link-local end", "169.254.255.255", true},
		// CGNAT (RFC 6598) 100.64.0.0/10 boundaries
		{"IPv4 CGNAT start", "100.64.0.0", true},
		{"IPv4 CGNAT end", "100.127.255.255", true},
		{"IPv4 CGNAT just before", "100.63.255.255", false},
		{"IPv4 CGNAT just after", "100.128.0.0", false},

		// IPv6 boundary
		{"IPv6 multicast", "ff00::1", true},
		{"IPv6 documentation end", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"IPv6 public just past documentation", "2001:db9::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("Failed to parse IP: %s", tt.ip)
			}
			result := isPrivateOrReservedIP(ip, false)
			if result != tt.expected {
				t.Errorf("isPrivateOrReservedIP(%s) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestFilterAllowedIPs(t *testing.T) {
	exemptNets, _ := parseExemptCIDRs([]string{"10.0.0.0/8"})

	tests := []struct {
		name     string
		ips      []string
		exempt   []*net.IPNet
		expected int
	}{
		{
			name:     "All public IPs",
			ips:      []string{"8.8.8.8", "1.1.1.1"},
			exempt:   nil,
			expected: 2,
		},
		{
			name:     "All private IPs no exemption",
			ips:      []string{"192.168.1.1", "10.0.0.1"},
			exempt:   nil,
			expected: 0,
		},
		{
			name:     "Mixed public and private - filters to public only",
			ips:      []string{"10.0.0.1", "8.8.8.8", "192.168.1.1"},
			exempt:   nil,
			expected: 1,
		},
		{
			name:     "Private IPs with exemption - exempted ones pass",
			ips:      []string{"10.0.0.1", "192.168.1.1"},
			exempt:   exemptNets,
			expected: 1,
		},
		{
			name:     "Split-Horizon DNS: private and public",
			ips:      []string{"10.0.0.5", "93.184.216.34", "192.168.1.1"},
			exempt:   nil,
			expected: 1,
		},
		{
			name:     "Empty input",
			ips:      []string{},
			exempt:   nil,
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips := make([]net.IP, 0, len(tt.ips))
			for _, s := range tt.ips {
				ip := net.ParseIP(s)
				if ip == nil {
					t.Fatalf("Failed to parse IP: %s", s)
				}
				ips = append(ips, ip)
			}

			result := FilterAllowedIPs(ips, tt.exempt, false)
			if len(result) != tt.expected {
				t.Errorf("FilterAllowedIPs returned %d IPs, want %d", len(result), tt.expected)
			}
		})
	}
}

func TestValidateAndParseURL_BoundaryConditions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		url         string
		wantErr     bool
		errContains string
	}{
		{"empty URL", "", true, "cannot be empty"},
		{"URL too long", "https://example.com/" + strings.Repeat("a", 30000), true, "too long"},
		{"invalid URL parse", "http://[::1:bad", true, "invalid URL"},
		{"missing scheme", "example.com/path", true, "scheme is required"},
		{"missing host", "http://", true, "host is required"},
		// Host=":8080" is non-empty but Hostname() is "" — must fail closed.
		{"empty hostname with port", "http://:8080/x", true, "host is required"},
		{"unsupported scheme ftp", "ftp://example.com/file", true, "unsupported URL scheme"},
		{"valid HTTP", "http://example.com/path", false, ""},
		{"valid HTTPS", "https://example.com/path?q=1", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ValidateAndParseURL(tt.url)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error")
				} else if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("error = %q, want to contain %q", err.Error(), tt.errContains)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if u == nil {
					t.Error("expected non-nil URL")
				}
			}
		})
	}
}

// TestValidateAndParseURL_RedactsCredentialsOnParseError pins the fix for a
// credential leak: url.Parse errors embed the raw input verbatim, so a
// malformed URL carrying userinfo (user:pass@…) must not surface the password
// up the error chain into application logs.
func TestValidateAndParseURL_RedactsCredentialsOnParseError(t *testing.T) {
	t.Parallel()
	// Both inputs parse-fail (malformed IPv6 host / invalid port) and carry a
	// userinfo password that the pre-fix error echoed verbatim.
	inputs := []string{
		"http://user:secret@[::1",   // unterminated IPv6 literal
		"http://user:secret@:bad80", // invalid port
		"http://user:secret@%zz",    // invalid escape in host
	}
	for _, raw := range inputs {
		t.Run(raw, func(t *testing.T) {
			_, err := ValidateAndParseURL(raw)
			if err == nil {
				t.Fatal("expected parse error, got nil")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("credentials leaked in parse error: %v", err)
			}
			if !strings.Contains(err.Error(), "invalid URL") {
				t.Fatalf("error lost its classification: %v", err)
			}
		})
	}
}

func TestValidateProxyURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		proxyURL    string
		wantErr     bool
		errContains string
		wantScheme  string
		wantHost    string
	}{
		{"empty", "", true, "cannot be empty", "", ""},
		{"valid http", "http://proxy.example.com:8080", false, "", "http", "proxy.example.com:8080"},
		{"valid https", "https://proxy.example.com:8443", false, "", "https", "proxy.example.com:8443"},
		{"valid socks5", "socks5://127.0.0.1:1080", false, "", "socks5", "127.0.0.1:1080"},
		{"valid socks5h", "socks5h://127.0.0.1:1080", false, "", "socks5h", "127.0.0.1:1080"},
		// Userinfo is preserved on the parsed URL (used by http.ProxyURL) but is
		// NOT part of u.Host, so it must not leak into proxyAddrs.
		{"keeps userinfo out of host", "http://user:pass@proxy.example.com:8080", false, "", "http", "proxy.example.com:8080"},
		{"missing host", "http://", true, "missing host", "", ""},
		// Empty-hostname spellings: u.Host is ":3128" (non-empty), but net.Dial
		// connects to loopback — rejected via the Hostname() accessor.
		{"port-only host", "http://:3128", true, "missing host", "", ""},
		{"port-only socks5", "socks5://:1080", true, "missing host", "", ""},
		{"missing scheme", "//proxy.example.com:8080", true, "missing scheme", "", ""},
		{"bad scheme ftp", "ftp://proxy.com", true, "unsupported proxy URL scheme", "", ""},
		// socks5 is supported; socks4 is not — guards the accepted scheme set.
		{"socks4 not supported", "socks4://proxy.com", true, "unsupported proxy URL scheme", "", ""},
		{"garbage url", "://", true, "invalid proxy URL", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ValidateProxyURL(tt.proxyURL)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("error = %q, want to contain %q", err.Error(), tt.errContains)
				}
				if u != nil {
					t.Errorf("expected nil URL on error, got %+v", u)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if u == nil {
				t.Fatalf("expected non-nil URL")
			}
			if u.Scheme != tt.wantScheme {
				t.Errorf("scheme = %q, want %q", u.Scheme, tt.wantScheme)
			}
			if u.Host != tt.wantHost {
				t.Errorf("host = %q, want %q", u.Host, tt.wantHost)
			}
		})
	}
}

func TestValidateSSRFHost_BoundaryConditions(t *testing.T) {
	t.Parallel()
	t.Run("host with port", func(t *testing.T) {
		err := ValidateSSRFHost("example.com:8080", nil, false)
		if err != nil {
			t.Errorf("public host with port should pass: %v", err)
		}
	})
	t.Run("domain without DNS resolution", func(t *testing.T) {
		// ValidateSSRFHost no longer resolves DNS: hostname strings pass the
		// pre-check, and the dialer validates the resolved IPs.
		err := ValidateSSRFHost("example.com", nil, false)
		if err != nil {
			t.Errorf("domain should pass pre-check without DNS resolution: %v", err)
		}
	})
}

// TestEqualFold directly exercises the ASCII case-insensitive equality helper
// (netutil.go) beside ContainsFold's tests — it was previously covered only
// indirectly, via isLocalhost and ContainsFold's internal calls.
func TestEqualFold(t *testing.T) {
	tests := []struct {
		name string
		s    string
		t    string
		want bool
	}{
		{"both empty", "", "", true},
		{"equal strings", "localhost", "localhost", true},
		{"case differs", "LOCALHOST", "localhost", true},
		{"mixed case both sides", "LocalHost", "localHOst", true},
		{"single char case differs", "A", "a", true},
		{"digits and dots unaffected", "127.0.0.1", "127.0.0.1", true},
		{"case around digits", "A1B2", "a1b2", true},
		{"different lengths", "localhosts", "localhost", false},
		{"empty vs non-empty", "", "a", false},
		{"same length different letters", "abc", "abd", false},
		{"case differs and letter differs", "ABC", "abd", false},
		{"no match", "example", "sample", false},
		// ASCII-only folding: bytes outside A-Z fold as themselves, so
		// non-ASCII sequences with case pairs in Unicode do not match.
		{"non-ASCII umlaut not folded", "Ä", "ä", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EqualFold(tt.s, tt.t)
			if got != tt.want {
				t.Errorf("EqualFold(%q, %q) = %v, want %v", tt.s, tt.t, got, tt.want)
			}
		})
	}
}

func TestContainsFold(t *testing.T) {
	tests := []struct {
		name   string
		s      string
		substr string
		want   bool
	}{
		{"empty substring matches", "hello", "", true},
		{"both empty", "", "", true},
		{"substr longer than string", "hi", "hello", false},
		{"exact match", "hello", "hello", true},
		{"case insensitive match", "HELLO WORLD", "hello", true},
		{"case insensitive match 2", "Hello World", "WORLD", true},
		{"no match", "hello", "xyz", false},
		{"partial match at start", "HelloWorld", "hello", true},
		{"partial match at end", "HelloWorld", "world", true},
		{"partial match in middle", "xxHELLOxx", "hello", true},
		{"single char match", "abc", "B", true},
		{"overlapping match", "aaa", "aa", true},
		{"unicode case fold", "straße", "STRASSE", false},
		{"empty string non-empty substr", "", "a", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ContainsFold(tt.s, tt.substr)
			if got != tt.want {
				t.Errorf("ContainsFold(%q, %q) = %v, want %v", tt.s, tt.substr, got, tt.want)
			}
		})
	}
}

func TestValidateSSRFHost_IPv6WithPort(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		wantErr bool
	}{
		{"IPv6 localhost with port", "[::1]:8080", true},
		{"IPv6 documentation with port", "[2001:db8::1]:443", true},
		{"IPv6 public with port", "[2001:4860:4860::8888]:443", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSSRFHost(tt.host, nil, false)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSSRFHost(%q) err = %v, wantErr %v", tt.host, err, tt.wantErr)
			}
		})
	}
}

// TestValidateSSRFHost_BareBracketedIPv6 pins the C1 regression: bracketed
// IPv6 literals without a port — exactly as url.Parse preserves them in
// URL.Host — must be blocked. SplitHostPort only strips the brackets together
// with a port, so before the explicit bracket strip these sailed past every
// check in ValidateSSRFHost. With a proxy configured, dialer-level SSRF
// validation of the target is skipped entirely (pool.go dials the proxy
// address instead), making this pre-check the only line of defense.
func TestValidateSSRFHost_BareBracketedIPv6(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		wantErr bool
	}{
		{"IPv6 loopback", "[::1]", true},
		{"IPv4-mapped loopback", "[::ffff:127.0.0.1]", true},
		{"IPv4-mapped link-local metadata endpoint", "[::ffff:169.254.169.254]", true},
		{"unique-local", "[fd00::1]", true},
		{"public IPv6 allowed", "[2606:4700::1111]", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSSRFHost(tt.host, nil, false)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSSRFHost(%q) err = %v, wantErr %v", tt.host, err, tt.wantErr)
			}
		})
	}
}

// TestValidateSSRFHost_EmbeddedIPv4Notation pins the M9 regression: the
// deprecated IPv4-compatible ::/96 (::a.b.c.d) and IPv4-translated
// ::ffff:0:0/96 (::ffff:0:a.b.c.d) forms embed an IPv4 target that To4 does
// not unwrap — the embedded address is now validated with the same policy
// the NAT64/6to4 blocks already apply, instead of passing as global unicast.
func TestValidateSSRFHost_EmbeddedIPv4Notation(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		wantErr bool
	}{
		{"IPv4-compatible loopback blocked", "::127.0.0.1", true},
		{"IPv4-compatible private blocked", "::10.0.0.1", true},
		{"IPv4-compatible public allowed", "::8.8.8.8", false},
		{"IPv4-translated loopback blocked", "::ffff:0:127.0.0.1", true},
		{"IPv4-translated metadata endpoint blocked", "::ffff:0:169.254.169.254", true},
		{"IPv4-translated public allowed", "::ffff:0:8.8.8.8", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSSRFHost(tt.host, nil, false)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSSRFHost(%q) err = %v, wantErr %v", tt.host, err, tt.wantErr)
			}
		})
	}
}

// TestLooksLikeLegacyIPLiteral exercises the obfuscation vectors that
// looksLikeLegacyIPLiteral must flag so SSRF protection cannot be bypassed by
// encoding a private address as a decimal integer, hex, or octal literal.
func TestLooksLikeLegacyIPLiteral(t *testing.T) {
	tests := []struct {
		name string
		host string
		want bool
	}{
		// Hex (whole-address or per-octet prefix)
		{"hex whole address", "0x7f000001", true},
		{"hex uppercase prefix", "0X7f000001", true},
		{"hex dotted", "0x7f.0.0.1", true},
		{"hex per-octet", "192.0x00.0.1", true},
		// Pure decimal integer (no dots)
		{"decimal integer localhost", "2130706433", true},
		{"decimal zero", "0", true},
		// Octal via leading-zero octets
		{"octal localhost", "0177.0.0.1", true},
		{"octal leading octet", "010.0.0.1", true},
		// Short-form inet_aton literals ("a.b" → a.b.0.1... family) and
		// out-of-range octets: the final label is all digits.
		{"short-form two parts", "10.1", true},
		{"short-form three parts", "192.168.1", true},
		{"short-form public", "1.2", true},
		{"out-of-range octet", "1.2.3.256", true},
		{"hex last octet", "192.168.0x1", true},

		// --- Not legacy literals ---
		{"empty string", "", false},
		{"normal dotted decimal", "192.168.1.1", false},
		{"public dotted decimal", "1.2.3.4", false},
		{"max dotted decimal", "255.255.255.255", false},
		{"hostname", "example.com", false},
		{"single zero octet is not octal", "0.0.0.0", false},
		{"hostname with digits in label", "x123.example.com", false},
		{"trailing dot hostname", "example.com.", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := looksLikeLegacyIPLiteral(tt.host); got != tt.want {
				t.Errorf("looksLikeLegacyIPLiteral(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

// TestCanonicalProxyAddr_IDNA pins the IDNA alignment with net/http's dial
// form: non-ASCII proxy hostnames are punycoded before the port is appended,
// on both the explicit-port and default-port paths (previously documented as
// a limitation — an IDN proxy never matched its own dial address).
func TestCanonicalProxyAddr_IDNA(t *testing.T) {
	u, err := url.Parse("http://münchen.example:8080")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := CanonicalProxyAddr(u); got != "xn--mnchen-3ya.example:8080" {
		t.Errorf("explicit port: CanonicalProxyAddr = %q, want xn--mnchen-3ya.example:8080", got)
	}

	u2, err := url.Parse("socks5://münchen.example")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := CanonicalProxyAddr(u2); got != "xn--mnchen-3ya.example:1080" {
		t.Errorf("default port: CanonicalProxyAddr = %q, want xn--mnchen-3ya.example:1080", got)
	}

	// ASCII hosts pass through unchanged (both port forms).
	u3, _ := url.Parse("http://proxy.internal:3128")
	if got := CanonicalProxyAddr(u3); got != "proxy.internal:3128" {
		t.Errorf("ascii explicit port: got %q", got)
	}
	u4, _ := url.Parse("http://proxy.internal")
	if got := CanonicalProxyAddr(u4); got != "proxy.internal:80" {
		t.Errorf("ascii default port: got %q", got)
	}
}

// TestASCIIFromIDN pins the shared IDNA conversion contract: ASCII passes
// through untouched, IDNs punycode via idna.Lookup (the form net/http dials),
// and conversion failure returns the input verbatim — the fail-verbatim rule
// both CanonicalProxyAddr and the redirect whitelist rely on.
func TestASCIIFromIDN(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"ascii passthrough", "proxy.internal", "proxy.internal"},
		{"idn punycodes", "münchen.de", "xn--mnchen-3ya.de"},
		{"already punycode stays", "xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		// U+FFFD (the replacement rune) is disallowed by IDNA2008: Lookup
		// rejects the label and the input must come back unchanged — never
		// emptied, never partially converted.
		{"unconvertible keeps verbatim", "�.example", "�.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ASCIIFromIDN(tc.in); got != tc.want {
				t.Errorf("ASCIIFromIDN(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestParseSystemProxyURL_SOCKSCaseInsensitive pins the case-insensitive
// socks:// normalization: "SOCKS://host:1080" previously missed the
// case-sensitive prefix match, reached validation with scheme "socks"
// (outside the allow-list) and silently yielded no proxy.
func TestParseSystemProxyURL_SOCKSCaseInsensitive(t *testing.T) {
	for _, raw := range []string{"socks://gw.corp:1080", "SOCKS://gw.corp:1080", "Socks://gw.corp:1080"} {
		u, err := ParseSystemProxyURL(raw)
		if err != nil {
			t.Fatalf("ParseSystemProxyURL(%q): %v", raw, err)
		}
		if u.Scheme != "socks5" {
			t.Errorf("ParseSystemProxyURL(%q) scheme = %q, want socks5", raw, u.Scheme)
		}
	}
}

// ============================================================================
// LEGACY HOST PARSING (from the former netutil_legacy_host_test.go)
// ============================================================================

// Legal public hostnames whose labels merely LOOK like legacy IP notation
// must not be blocked: inet_aton-family resolvers reinterpret a dotted name
// as an address only when every label is numeric (or 0x-hex). A single
// alphabetic label makes re-interpretation impossible, so flagging them
// rejects real sites (0x.org, 007.com) on the default validation path.
func TestLooksLikeLegacyIPLiteral_LegalHostnames(t *testing.T) {
	legal := []string{
		"0x.org",           // whole-string "0x" prefix, alphabetic TLD
		"007.com",          // leading-zero label, alphabetic TLD
		"0day.example.com", // leading-zero label mid-name
		"0800.example.com", // multi-digit leading-zero label
		"0.0.0.0.e.164.cn", // numeric labels + alphabetic labels (real TLD shape)
		"www.0x.org",       // hex-looking label inside a hostname
	}
	for _, host := range legal {
		if looksLikeLegacyIPLiteral(host) {
			t.Errorf("looksLikeLegacyIPLiteral(%q) = true, want false (legal hostname)", host)
		}
	}

	// True positives stay blocked.
	blocked := []string{
		"2130706433", // pure decimal integer
		"0x7f000001", // whole-string hex
		"0x7f.0.0.1", // per-octet hex
		"0177.0.0.1", // octal leading zero
		"10.1",       // short form
		"192.168.1",  // short form
		"1.2.3.256",  // out-of-range octet
		"1.2.3.4.5",  // all-numeric, wrong arity
		"0x.1.2.3",   // bare 0x octet
	}
	for _, host := range blocked {
		if !looksLikeLegacyIPLiteral(host) {
			t.Errorf("looksLikeLegacyIPLiteral(%q) = false, want true (legacy IP literal)", host)
		}
	}
}

// The hostname-level gate must accept the legal forms end to end.
func TestValidateSSRFHost_LegalNumericPrefixedHostnames(t *testing.T) {
	for _, host := range []string{"0x.org", "007.com", "0day.example.com"} {
		if err := ValidateSSRFHost(host, nil, false); err != nil {
			t.Errorf("ValidateSSRFHost(%q) = %v, want nil", host, err)
		}
	}
}

// ============================================================================
// VALIDATED CANDIDATES — host:port to SSRF-validated ip:port dial candidates (from the former validated_candidates_test.go; ValidatedCandidates lives in netutil.go)
// ============================================================================

func stubLookup(ips ...string) func(context.Context, string) ([]net.IPAddr, error) {
	return func(_ context.Context, host string) ([]net.IPAddr, error) {
		out := make([]net.IPAddr, len(ips))
		for i, s := range ips {
			out[i] = net.IPAddr{IP: net.ParseIP(s)}
		}
		return out, nil
	}
}

// TestValidatedCandidates pins the shared SSRF split→validate→candidate
// sequence consumed by the standard dialer, its DoH variant, and the
// fingerprint validating dialer: IP literals validate without DNS, mixed
// records yield only the allowed literal, portless addresses fail closed
// (the old pool copy silently assumed port 443), and the error message
// shapes callers rely on stay stable.
func TestValidatedCandidates(t *testing.T) {
	t.Run("public IP literal passes through", func(t *testing.T) {
		got, err := ValidatedCandidates(context.Background(), "93.184.216.34:443", nil, false, 0, nil)
		if err != nil || len(got) != 1 || got[0] != "93.184.216.34:443" {
			t.Fatalf("got %v, %v", got, err)
		}
	})

	t.Run("blocked IP literal rejected", func(t *testing.T) {
		_, err := ValidatedCandidates(context.Background(), "10.0.0.8:443", nil, false, 0, nil)
		if err == nil || !strings.Contains(err.Error(), "blocked IP address") {
			t.Errorf("err = %v, want blocked-IP message", err)
		}
	})

	t.Run("exempt CIDR admits private literal", func(t *testing.T) {
		_, exempt, err := net.ParseCIDR("10.0.0.0/8")
		if err != nil {
			t.Fatalf("parse CIDR: %v", err)
		}
		got, err := ValidatedCandidates(context.Background(), "10.0.0.8:9443", []*net.IPNet{exempt}, false, 0, nil)
		if err != nil || len(got) != 1 || got[0] != "10.0.0.8:9443" {
			t.Fatalf("got %v, %v", got, err)
		}
	})

	t.Run("mixed records yield only the allowed literal", func(t *testing.T) {
		got, err := ValidatedCandidates(context.Background(), "mixed.example:8080", nil, false, 0,
			stubLookup("93.184.216.34", "10.0.0.8"))
		if err != nil || len(got) != 1 || got[0] != "93.184.216.34:8080" {
			t.Fatalf("got %v, %v; want only the public literal with the caller's port", got, err)
		}
	})

	t.Run("all records blocked", func(t *testing.T) {
		_, err := ValidatedCandidates(context.Background(), "blocked.example:443", nil, false, 0,
			stubLookup("10.0.0.8"))
		if err == nil || !strings.Contains(err.Error(), "resolves only to blocked addresses") {
			t.Errorf("err = %v, want blocked-domain message", err)
		}
	})

	t.Run("DNS failure", func(t *testing.T) {
		lookup := func(context.Context, string) ([]net.IPAddr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "nx.example"}
		}
		_, err := ValidatedCandidates(context.Background(), "nx.example:443", nil, false, 0, lookup)
		if err == nil || !strings.Contains(err.Error(), "DNS resolution failed") {
			t.Errorf("err = %v, want DNS-failure message", err)
		}
	})

	t.Run("portless address fails closed", func(t *testing.T) {
		_, err := ValidatedCandidates(context.Background(), "localhost", nil, false, time.Second, nil)
		if err == nil || !strings.Contains(err.Error(), "must be host:port") {
			t.Errorf("err = %v, want host:port failure (not a silent 443)", err)
		}
	})
}

// TestEffectivePort pins the origin-caliber port policy: explicit port wins,
// scheme defaults normalize (https/wss→443, http/ws→80), and an unrecognized
// scheme fails closed to "" rather than defaulting to 80.
func TestEffectivePort(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"explicit port", "http://example.com:8080/", "8080"},
		{"http default", "http://example.com/", "80"},
		{"https default", "https://example.com/", "443"},
		{"ws default", "ws://example.com/", "80"},
		{"wss default", "wss://example.com/", "443"},
		{"uppercase scheme folded", "HTTPS://example.com/", "443"},
		{"unknown scheme fails closed", "ftp://example.com/", ""},
		{"no scheme no port", "//example.com/", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatalf("parse %q: %v", tt.raw, err)
			}
			if got := EffectivePort(u); got != tt.want {
				t.Errorf("EffectivePort(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
	if got := EffectivePort(nil); got != "" {
		t.Errorf("EffectivePort(nil) = %q, want \"\" (fail-closed)", got)
	}
}

// TestSameOrigin pins RFC 6454 origin equality in-package: default-port
// normalization, case folding of scheme and host, and the nil-operand
// fail-closed contract shared with the engine and fingerprint consumers.
func TestSameOrigin(t *testing.T) {
	parse := func(t *testing.T, raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return u
	}
	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{"identical", "https://example.com/a", "https://example.com/b", true},
		{"default port normalized", "http://example.com/", "http://example.com:80/", true},
		{"https default vs explicit 443", "https://example.com/", "https://example.com:443/", true},
		{"scheme differs", "http://example.com/", "https://example.com/", false},
		{"port differs", "http://example.com:8080/", "http://example.com/", false},
		{"host differs", "https://a.example/", "https://b.example/", false},
		{"host case folded", "https://EXAMPLE.com/", "https://example.com/", true},
		{"scheme case folded", "HTTP://example.com/", "http://example.com/", true},
		{"path ignored", "https://example.com/x/y?q=1", "https://example.com/", true},
		{"userinfo ignored", "https://user:pw@example.com/", "https://example.com/", true},
		{"mixed default-port mismatch", "http://example.com/", "http://example.com:443/", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := parse(t, tt.a), parse(t, tt.b)
			if got := SameOrigin(a, b); got != tt.want {
				t.Errorf("SameOrigin(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
			// Symmetry: origin equality must not depend on argument order.
			if got := SameOrigin(b, a); got != tt.want {
				t.Errorf("SameOrigin(%q, %q) = %v, want %v (symmetry)", tt.b, tt.a, got, tt.want)
			}
		})
	}
	if SameOrigin(nil, parse(t, "https://example.com/")) {
		t.Error("SameOrigin(nil, url) must be false (fail-closed)")
	}
	if SameOrigin(parse(t, "https://example.com/"), nil) {
		t.Error("SameOrigin(url, nil) must be false (fail-closed)")
	}
	if SameOrigin(nil, nil) {
		t.Error("SameOrigin(nil, nil) must be false")
	}
}

// TestIsPrivateOrReservedIP_BlockBenchmarkMode pins the dual-mode policy for
// 198.18.0.0/15 (RFC 2544): allowed by default (Clash/Surge fake-IP pools),
// blocked when blockBenchmark is set, with exact /15 boundaries and the
// exemption list still able to re-admit the range.
func TestIsPrivateOrReservedIP_BlockBenchmarkMode(t *testing.T) {
	tests := []struct {
		ip       string
		isBench  bool // inside 198.18.0.0/15
		privDflt bool // isPrivateOrReservedIP(_, false)
		privBlk  bool // isPrivateOrReservedIP(_, true)
	}{
		{"198.18.0.0", true, false, true},        // range start
		{"198.18.1.42", true, false, true},       // interior
		{"198.19.255.254", true, false, true},    // interior, high
		{"198.19.255.255", true, false, true},    // range end (broadcast)
		{"198.17.255.255", false, false, false},  // just below the range
		{"198.20.0.1", false, false, false},      // just above the range
		{"::ffff:198.18.2.9", true, false, true}, // IPv4-mapped form unwraps to the range
		{"10.0.0.1", false, true, true},          // ordinary private: blocked in both modes
		{"93.184.216.34", false, false, false},   // public in both modes
	}
	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		if ip == nil {
			t.Fatalf("parse %s", tt.ip)
		}
		if got := IsBenchmarkIP(ip); got != tt.isBench {
			t.Errorf("IsBenchmarkIP(%s) = %v, want %v", tt.ip, got, tt.isBench)
		}
		if got := isPrivateOrReservedIP(ip, false); got != tt.privDflt {
			t.Errorf("isPrivateOrReservedIP(%s, false) = %v, want %v", tt.ip, got, tt.privDflt)
		}
		if got := isPrivateOrReservedIP(ip, true); got != tt.privBlk {
			t.Errorf("isPrivateOrReservedIP(%s, true) = %v, want %v", tt.ip, got, tt.privBlk)
		}
	}

	t.Run("exemption re-admits the range under block mode", func(t *testing.T) {
		_, bench, err := net.ParseCIDR("198.18.0.0/15")
		if err != nil {
			t.Fatalf("parse CIDR: %v", err)
		}
		ip := net.ParseIP("198.18.5.5")
		if err := ValidateIPWithExemptions(ip, []*net.IPNet{bench}, true); err != nil {
			t.Errorf("exempted benchmark IP must pass under block mode: %v", err)
		}
		if err := ValidateIPWithExemptions(ip, nil, true); err == nil {
			t.Error("unexempted benchmark IP must be blocked under block mode")
		}
	})

	t.Run("ValidateSSRFHost honors the flag for literals", func(t *testing.T) {
		if err := ValidateSSRFHost("198.18.0.9:80", nil, false); err != nil {
			t.Errorf("default mode must allow the benchmark literal: %v", err)
		}
		if err := ValidateSSRFHost("198.18.0.9:80", nil, true); err == nil {
			t.Error("block mode must reject the benchmark literal")
		}
	})

	t.Run("ValidatedCandidates honors the flag for literals", func(t *testing.T) {
		if _, err := ValidatedCandidates(context.Background(), "198.18.0.9:443", nil, false, 0, nil); err != nil {
			t.Errorf("default mode must allow the benchmark literal: %v", err)
		}
		if _, err := ValidatedCandidates(context.Background(), "198.18.0.9:443", nil, true, 0, nil); err == nil {
			t.Error("block mode must reject the benchmark literal")
		}
	})
}

// TestValidateResolvedHost pins the shared proxied-target sequence directly:
// fold, empty-host, IP-literal fast path, cached-or-fresh resolve-filter, and
// the exact per-stage/policy prefix placement the two call sites
// (connection.validateProxiedTarget, fingerprint.preflightSSRF) rely on to
// keep their established error wording.
func TestValidateResolvedHost(t *testing.T) {
	ctx := context.Background()

	t.Run("empty host uses the stage prefix", func(t *testing.T) {
		err := ValidateResolvedHost(ctx, "", nil, false, 0, nil, nil, "POL", "STAGE")
		if err == nil || err.Error() != "STAGE: empty request host" {
			t.Errorf("err = %v, want staged empty-host message", err)
		}
	})

	t.Run("IDN host folds before the literal fast path", func(t *testing.T) {
		if err := ValidateResolvedHost(ctx, "10.0.0.8", nil, false, 0, nil, nil, "POL", "STAGE"); err == nil {
			t.Error("private literal must be rejected without DNS")
		} else if err.Error() != "POL: blocked IP address" {
			t.Errorf("err = %v, want policy-prefixed literal message", err)
		}
		// A Unicode host must fold to punycode before resolution, not fail as raw.
		lookup := stubLookup("93.184.216.34")
		if err := ValidateResolvedHost(ctx, "münchen.example", nil, false, 0, lookup, nil, "POL", "STAGE"); err != nil {
			t.Errorf("IDN host: %v", err)
		}
	})

	t.Run("public literal passes without DNS", func(t *testing.T) {
		// lookup fails the test if consulted: the literal path must not resolve.
		fail := func(context.Context, string) ([]net.IPAddr, error) {
			t.Error("literal fast path must not consult DNS")
			return nil, nil
		}
		if err := ValidateResolvedHost(ctx, "93.184.216.34", nil, false, 0, fail, nil, "POL", "STAGE"); err != nil {
			t.Errorf("public literal: %v", err)
		}
	})

	t.Run("DNS failure uses the stage prefix", func(t *testing.T) {
		lookup := func(context.Context, string) ([]net.IPAddr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "nx.example"}
		}
		err := ValidateResolvedHost(ctx, "nx.example", nil, false, 0, lookup, nil, "POL", "STAGE")
		if err == nil || !strings.Contains(err.Error(), "STAGE: DNS resolution failed for nx.example") {
			t.Errorf("err = %v, want staged DNS-failure message", err)
		}
	})

	t.Run("all-blocked resolution uses the policy prefix", func(t *testing.T) {
		err := ValidateResolvedHost(ctx, "blocked.example", nil, false, 0, stubLookup("10.0.0.8"), nil, "POL", "STAGE")
		if err == nil || err.Error() != "POL: domain blocked.example resolves only to blocked addresses" {
			t.Errorf("err = %v, want policy-prefixed all-blocked message", err)
		}
	})

	t.Run("mixed records pass with the allowed set", func(t *testing.T) {
		if err := ValidateResolvedHost(ctx, "mixed.example", nil, false, 0, stubLookup("10.0.0.8", "93.184.216.34"), nil, "POL", "STAGE"); err != nil {
			t.Errorf("mixed records: %v", err)
		}
	})
}
