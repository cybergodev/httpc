package security

import (
	"testing"
)

// TestNewDomainWhitelist pins construction semantics through the matcher
// surface: normalization (whitespace, case), empty-entry skipping, and the
// exact-vs-wildcard split (strict subdomains only, apex denied).
func TestNewDomainWhitelist(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
		allowed []string
		denied  []string
	}{
		{
			name:    "empty whitelist",
			domains: nil,
			allowed: nil,
			denied:  []string{"example.com", "sub.example.com"},
		},
		{
			name:    "single exact domain",
			domains: []string{"example.com"},
			allowed: []string{"example.com", "EXAMPLE.com"},
			denied:  []string{"other.com", "sub.example.com"},
		},
		{
			name:    "single wildcard domain",
			domains: []string{"*.example.com"},
			allowed: []string{"a.example.com", "deep.a.example.com"},
			denied:  []string{"example.com"},
		},
		{
			name:    "mixed domains",
			domains: []string{"example.com", "*.test.org", "api.example.com", "*.example.com"},
			allowed: []string{"example.com", "api.example.com", "sub.test.org", "x.example.com"},
			denied:  []string{"test.org", "example.net", "notexample.com"},
		},
		{
			name:    "domains with whitespace",
			domains: []string{"  example.com  ", "  *.test.org  "},
			allowed: []string{"example.com", "a.test.org"},
			denied:  []string{"other.com"},
		},
		{
			name:    "case insensitive",
			domains: []string{"EXAMPLE.com", "*.TEST.org"},
			allowed: []string{"example.com", "sub.test.org"},
			denied:  []string{"test.org"},
		},
		{
			name:    "empty strings are ignored",
			domains: []string{"", "example.com", ""},
			allowed: []string{"example.com"},
			denied:  []string{""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wl := NewDomainWhitelist(tt.domains...)
			if wl == nil {
				t.Fatal("expected non-nil whitelist")
			}

			for _, host := range tt.allowed {
				if !wl.IsAllowed(host) {
					t.Errorf("IsAllowed(%q) = false, want true", host)
				}
			}
			for _, host := range tt.denied {
				if wl.IsAllowed(host) {
					t.Errorf("IsAllowed(%q) = true, want false", host)
				}
			}
		})
	}
}

func TestDomainWhitelist_IsAllowed(t *testing.T) {
	wl := NewDomainWhitelist(
		"example.com",
		"api.example.com",
		"*.test.org",
		"*.example.net",
	)

	tests := []struct {
		hostname string
		want     bool
	}{
		// Exact matches
		{"example.com", true},
		{"api.example.com", true},
		{"EXAMPLE.com", true}, // case insensitive
		{"API.EXAMPLE.COM", true},

		// Wildcard matches (strict subdomains only — NOT the bare apex)
		{"test.org", false},         // *.test.org does NOT match apex test.org
		{"sub.test.org", true},      // *.test.org matches sub.test.org
		{"deep.sub.test.org", true}, // *.test.org matches deep.sub.test.org
		{"example.net", false},      // *.example.net does NOT match apex example.net
		{"sub.example.net", true},   // *.example.net matches sub.example.net

		// Empty-label spellings are not subdomains: "*.tld" must not widen to
		// the apex via a leading, doubled, or interior empty label
		{".test.org", false},
		{"..test.org", false},
		{"a..test.org", false},
		{".example.net", false},
		{"sub..example.net", false},

		// Non-matches
		{"other.com", false},
		{"notexample.com", false},
		{"example.com.evil.org", false},
		{"test.org.evil.org", false},
		{"", false},

		// Wildcard doesn't match different TLD
		{"test.com", false},
		{"example.org", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			got := wl.IsAllowed(tt.hostname)
			if got != tt.want {
				t.Errorf("IsAllowed(%q) = %v, want %v", tt.hostname, got, tt.want)
			}
		})
	}
}

func TestDomainWhitelist_Nil(t *testing.T) {
	var wl *DomainWhitelist

	// Nil whitelist allows all domains
	if !wl.IsAllowed("example.com") {
		t.Error("nil whitelist should allow all domains")
	}
}

// ============================================================================
// BENCHMARKS
// ============================================================================

func BenchmarkNewDomainWhitelist(b *testing.B) {
	domains := []string{
		"example.com",
		"api.example.com",
		"*.test.org",
		"*.example.net",
		"trusted.com",
		"*.cdn.example.com",
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = NewDomainWhitelist(domains...)
	}
}

func BenchmarkNewDomainWhitelist_Large(b *testing.B) {
	// Create a larger list of domains (100 domains)
	domains := make([]string, 100)
	for i := 0; i < 100; i++ {
		if i%4 == 0 {
			domains[i] = "*.example" + string(rune('0'+i%10)) + ".com"
		} else {
			domains[i] = "domain" + string(rune('0'+i%10)) + ".example.com"
		}
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = NewDomainWhitelist(domains...)
	}
}

func BenchmarkDomainWhitelist_IsAllowed(b *testing.B) {
	wl := NewDomainWhitelist(
		"example.com",
		"api.example.com",
		"*.test.org",
		"*.example.net",
		"trusted.com",
		"*.cdn.example.com",
	)

	testCases := []struct {
		name     string
		hostname string
	}{
		{"exact_match", "example.com"},
		{"wildcard_match", "sub.test.org"},
		{"no_match", "other.com"},
		{"uppercase", "EXAMPLE.COM"},
		{"with_whitespace", "  example.com  "},
	}

	for _, tc := range testCases {
		b.Run(tc.name, func(b *testing.B) {
			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				_ = wl.IsAllowed(tc.hostname)
			}
		})
	}
}

func BenchmarkDomainWhitelist_IsAllowed_Parallel(b *testing.B) {
	wl := NewDomainWhitelist(
		"example.com",
		"api.example.com",
		"*.test.org",
		"*.example.net",
	)

	b.ResetTimer()
	b.ReportAllocs()

	b.RunParallel(func(pb *testing.PB) {
		hostnames := []string{
			"example.com",
			"sub.test.org",
			"other.com",
			"api.example.com",
		}
		i := 0
		for pb.Next() {
			_ = wl.IsAllowed(hostnames[i%len(hostnames)])
			i++
		}
	})
}

func BenchmarkNormalizeDomain(b *testing.B) {
	testCases := []struct {
		name   string
		domain string
	}{
		{"already_normalized", "example.com"},
		{"uppercase", "EXAMPLE.COM"},
		{"with_whitespace", "  example.com  "},
		{"complex", "  API.Example.COM  "},
		{"empty", ""},
	}

	for _, tc := range testCases {
		b.Run(tc.name, func(b *testing.B) {
			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				_ = normalizeDomain(tc.domain)
			}
		})
	}
}

// TestDomainWhitelist_BoundaryConditions pins matcher edge cases that were
// previously untested: empty non-nil whitelist, trailing-dot hosts,
// host:port inputs, and IPv6 literals (which never suffix-match domains).
func TestDomainWhitelist_BoundaryConditions(t *testing.T) {
	t.Run("empty non-nil whitelist denies everything", func(t *testing.T) {
		w := NewDomainWhitelist()
		if w.IsAllowed("example.com") {
			t.Error("empty whitelist must not allow any host")
		}
	})

	t.Run("trailing dot host matches", func(t *testing.T) {
		w := NewDomainWhitelist("example.com")
		if !w.IsAllowed("example.com.") {
			t.Error("trailing-dot FQDN should match its domain entry")
		}
	})

	t.Run("host with port does not match", func(t *testing.T) {
		w := NewDomainWhitelist("example.com")
		if w.IsAllowed("example.com:8080") {
			t.Error("host:port input must not match a bare domain entry")
		}
	})

	t.Run("IPv6 literal does not match domain entry", func(t *testing.T) {
		w := NewDomainWhitelist("example.com")
		if w.IsAllowed("[::1]") {
			t.Error("IPv6 literal must not match a domain entry")
		}
	})
}

// ============================================================================
// WHITELIST IDNA / PUNYCODE MATCHING (from the former domain_whitelist_idna_test.go)
// ============================================================================

// A Unicode whitelist entry must match the punycode (xn--) form servers emit
// in Location headers; before IDNA normalization the two spellings never
// matched and allowed redirects were denied with no hint why.
func TestDomainWhitelist_IDNAMatching(t *testing.T) {
	// münchen.de ⇄ xn--mnchen-3ya.de (a well-known punycode pair).
	w := NewDomainWhitelist("münchen.de")

	if !w.IsAllowed("xn--mnchen-3ya.de") {
		t.Error("punycode form of a Unicode entry must be allowed")
	}
	if !w.IsAllowed("münchen.de") {
		t.Error("Unicode form of its own entry must be allowed")
	}
	if w.IsAllowed("other.de") {
		t.Error("unrelated domain must stay denied")
	}

	// Wildcards normalize their label too: *.bücher.example matches
	// subdomains of xn--bcher-kva.example, but not the apex.
	ww := NewDomainWhitelist("*.bücher.example")
	if !ww.IsAllowed("shop.xn--bcher-kva.example") {
		t.Error("punycode subdomain of Unicode wildcard entry must be allowed")
	}
	if ww.IsAllowed("xn--bcher-kva.example") {
		t.Error("apex must not match a *.wildcard (unchanged semantics)")
	}

	// All-ASCII behavior is byte-identical to before.
	aw := NewDomainWhitelist("example.com", "*.trusted.org")
	if !aw.IsAllowed("example.com") || !aw.IsAllowed("a.trusted.org") {
		t.Error("ASCII entries must keep matching")
	}
	if aw.IsAllowed("trusted.org") || aw.IsAllowed("evil.com") {
		t.Error("ASCII denials must keep denying")
	}
}
