package validation

import (
	"strings"
	"testing"
)

func TestSanitizeURL(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		// Basic cases
		{
			name:     "Empty string",
			input:    "",
			expected: "",
		},
		{
			name:     "No credentials",
			input:    "https://example.com/path",
			expected: "https://example.com/path",
		},
		{
			name:     "No credentials with query",
			input:    "https://example.com/path?q=1",
			expected: "https://example.com/path?q=1",
		},
		{
			name:     "No credentials with fragment",
			input:    "https://example.com/path#section",
			expected: "https://example.com/path",
		},

		// Username only
		{
			name:     "Username only",
			input:    "https://user@example.com/path",
			expected: "https://***@example.com/path",
		},
		{
			name:     "Username with port",
			input:    "https://user@example.com:8080/path",
			expected: "https://***@example.com:8080/path",
		},

		// Username and password
		{
			name:     "Username and password",
			input:    "https://user:pass@example.com/path",
			expected: "https://***:***@example.com/path",
		},
		{
			name:     "Password with special characters",
			input:    "https://user:p@ss:word@example.com/path",
			expected: "https://***:***@example.com/path",
		},
		{
			name:     "URL encoded password",
			input:    "https://user:pass%40word@example.com/path",
			expected: "https://***:***@example.com/path",
		},
		{
			name:     "Credentials with query and fragment",
			input:    "https://user:pass@example.com/path?q=1#section",
			expected: "https://***:***@example.com/path?q=1",
		},
		{
			name:     "Credentials with port",
			input:    "https://user:pass@example.com:8443/api",
			expected: "https://***:***@example.com:8443/api",
		},

		// Different schemes
		{
			name:     "HTTP scheme with credentials",
			input:    "http://user:pass@example.com/path",
			expected: "http://***:***@example.com/path",
		},
		{
			name:     "FTP scheme with credentials",
			input:    "ftp://user:pass@ftp.example.com/file",
			expected: "ftp://***:***@ftp.example.com/file",
		},

		// Edge cases
		{
			name:     "Empty password",
			input:    "https://user:@example.com/path",
			expected: "https://***:***@example.com/path",
		},
		{
			name:     "Invalid URL",
			input:    "://invalid",
			expected: "://invalid",
		},
		{
			name:     "Relative URL without scheme",
			input:    "/path/to/resource",
			expected: "/path/to/resource",
		},
		{
			name:     "Domain only",
			input:    "example.com",
			expected: "example.com",
		},
		{
			name:     "IP address with credentials",
			input:    "https://user:pass@192.168.1.1/admin",
			expected: "https://***:***@192.168.1.1/admin",
		},
		{
			name:     "IPv6 address with credentials",
			input:    "https://user:pass@[::1]:8080/path",
			expected: "https://***:***@[::1]:8080/path",
		},
		{
			name:     "Long path",
			input:    "https://user:pass@example.com/a/b/c/d/e/f",
			expected: "https://***:***@example.com/a/b/c/d/e/f",
		},

		// Security edge cases
		{
			name:     "Sensitive query params are redacted",
			input:    "https://example.com/api?token=secret123",
			expected: "https://example.com/api?token=[REDACTED]",
		},
		{
			name:     "Special characters in username",
			input:    "https://user%40domain:pass@example.com/path",
			expected: "https://***:***@example.com/path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SanitizeURL(tt.input)
			if result != tt.expected {
				t.Errorf("SanitizeURL(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestSanitizeURL_NilUserCheck was removed: passthrough URLs without
// credentials are rows of TestSanitizeURL ("No credentials*" rows).

// TestSanitizeURL_CredentialRemoval was removed: credential masking is
// asserted with exact expected outputs by TestSanitizeURL
// ("Username and password", "Password with special characters" rows).

func TestSanitizeURL_BoundaryConditions(t *testing.T) {
	t.Run("IPv6 with zone ID", func(t *testing.T) {
		result := SanitizeURL("https://user:pass@[fe80::1%25eth0]:8080/path")
		if !strings.Contains(result, "***:***@") {
			t.Errorf("Credentials not masked: %q", result)
		}
	})

	t.Run("Double URL encoding", func(t *testing.T) {
		result := SanitizeURL("https://example.com/api?q=%25xx")
		if result != "https://example.com/api?q=%25xx" {
			t.Errorf("Expected unchanged, got: %q", result)
		}
	})

	t.Run("Very long hostname", func(t *testing.T) {
		input := "https://" + strings.Repeat("a", 253) + ".com/path"
		result := SanitizeURL(input)
		if len(result) == 0 {
			t.Error("Expected non-empty result for long hostname")
		}
	})

	t.Run("Multiple sensitive params", func(t *testing.T) {
		result := SanitizeURL("https://example.com?token=secretvalue&api_key=mykey123&password=mypass")
		if !strings.Contains(result, "REDACTED") {
			t.Errorf("Expected sensitive params to be redacted, got: %q", result)
		}
		// Verify the sensitive values are not present
		if strings.Contains(result, "secretvalue") || strings.Contains(result, "mykey123") || strings.Contains(result, "mypass") {
			t.Errorf("Sensitive values leaked in URL: %q", result)
		}
	})
}

func TestIsSensitiveQueryParamCI(t *testing.T) {
	tests := []struct {
		name     string
		param    string
		expected bool
	}{
		// Sensitive params
		{"token", "token", true},
		{"access_token", "access_token", true},
		{"api_key", "api_key", true},
		{"password", "password", true},
		{"secret", "secret", true},
		{"jwt", "jwt", true},
		{"session_id", "session_id", true},

		// Hyphen spellings of the families above (api-key already matched;
		// the rest were missing while their underscore forms matched).
		{"access-token", "access-token", true},
		{"refresh-token", "refresh-token", true},
		{"id-token", "id-token", true},
		{"auth-token", "auth-token", true},
		{"client-id", "client-id", true},
		{"session-id", "session-id", true},
		{"secret-key", "secret-key", true},

		// Concatenated spellings join their hyphen/underscore siblings.
		{"refreshtoken", "refreshtoken", true},
		{"secretkey", "secretkey", true},

		// Case insensitive
		{"TOKEN uppercase", "TOKEN", true},
		{"Token mixed", "Token", true},
		{"API_KEY upper", "API_KEY", true},

		// Non-sensitive params
		{"page not sensitive", "page", false},
		{"limit not sensitive", "limit", false},
		{"id not sensitive", "id", false},
		{"q not sensitive", "q", false},
		{"empty not sensitive", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isSensitiveQueryParamCI(tt.param)
			if result != tt.expected {
				t.Errorf("isSensitiveQueryParamCI(%q) = %v, want %v", tt.param, result, tt.expected)
			}
		})
	}
}

// TestSensitiveQueryParamDetection was removed: strict subset of
// TestIsSensitiveQueryParamCI (same keys plus the case-insensitivity row).

// TestSanitizeURL_FailClosed verifies the fail-closed contract: malformed or
// opaque inputs that url.Parse cannot fully structure must still have their
// credentials redacted instead of being returned verbatim. Returning the raw
// string would leak user:pass@... into logs and error messages — exactly the
// leak SanitizeURL exists to prevent — and malformed URLs are the inputs most
// likely to originate from untrusted sources.
func TestSanitizeURL_FailClosed(t *testing.T) {
	tests := []struct {
		name           string
		input          string
		mustNotContain []string // substrings that must NOT appear (leaks)
		mustContain    []string // substrings that MUST appear (redaction markers)
	}{
		{
			name:           "unparseable URL with credentials",
			input:          "http://user:pass@host/\x01",
			mustNotContain: []string{"user", "pass"},
			mustContain:    []string{"***@"},
		},
		{
			name:           "opaque URL hides userinfo in Opaque",
			input:          "user:pass@host/path",
			mustNotContain: []string{"user:pass", ":pass@"},
			mustContain:    []string{"***@"},
		},
		{
			name:           "scheme-less URL with credentials",
			input:          "//u:p@h/p",
			mustNotContain: []string{"u:p"},
			mustContain:    []string{"***@"},
		},
		{
			name:           "unparseable URL with sensitive query param",
			input:          "http://a:b@h/p?api-key=SK123\x02",
			mustNotContain: []string{"a:b", "SK123"},
			mustContain:    []string{"***@", "api-key=[REDACTED]"},
		},
		// SEC-001 M-2 regressions: an '@' after the first '/' used to make the
		// old LastIndex-based scan return the string verbatim.
		{
			name:           "path '@' must not mask real credentials",
			input:          "http://user:pass@host/p%zz@th?token=SK123",
			mustNotContain: []string{"user", "pass", "SK123"},
			mustContain:    []string{"***@", "token=[REDACTED]"},
		},
		{
			name:           "query '@' must not disable query redaction",
			input:          "http://host/ap%zzi?token=SK123&email=a@b.com",
			mustNotContain: []string{"SK123"},
			mustContain:    []string{"token=[REDACTED]", "email=a@b.com"},
		},
		// AD-002: a '?' inside the password (before the '@') used to end the
		// userinfo scan early, so the credential never registered and the raw
		// URL was returned verbatim — the fail-closed contract inverted.
		{
			name:           "password containing '?' must still redact",
			input:          "http://user:hunter2?x@example.com/",
			mustNotContain: []string{"hunter2", "user"},
			mustContain:    []string{"***@example.com"},
		},
		{
			name:           "password '?' then port, no trailing slash",
			input:          "http://user:pa$$w0rd?9@proxy:8080",
			mustNotContain: []string{"pa$$w0rd", "user"},
			mustContain:    []string{"***@proxy:8080"},
		},
		// AD-002: the unparseable path used to return OAuth implicit-grant
		// fragments verbatim — the parseable path clears Fragment unconditionally,
		// so redactUnparseableURL must not become the leak path for "#access_token=...".
		{
			name:           "unparseable URL with OAuth fragment",
			input:          "http://h/p%zz#access_token=SK123",
			mustNotContain: []string{"SK123", "access_token"},
			mustContain:    []string{"http://h/p%zz"},
		},
		{
			name:           "fragment on opaque URL with credentials",
			input:          "user:pass@host/path#access_token=SK123",
			mustNotContain: []string{"SK123", "user:pass", "access_token"},
			mustContain:    []string{"***@"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeURL(tt.input)
			for _, leak := range tt.mustNotContain {
				if strings.Contains(got, leak) {
					t.Errorf("SanitizeURL(%q) = %q leaks %q", tt.input, got, leak)
				}
			}
			for _, marker := range tt.mustContain {
				if !strings.Contains(got, marker) {
					t.Errorf("SanitizeURL(%q) = %q missing %q", tt.input, got, marker)
				}
			}
		})
	}
}

// TestSanitizeURL_APiKeyVariant covers the hyphenated spellings added to the
// sensitive-parameter list (previously only api_key/apikey matched, so
// "api-key=..." values reached logs unredacted; the same gap existed for the
// token/session families — access-token, refresh-token, id-token, auth-token,
// client-id, session-id, secret-key).
func TestSanitizeURL_APiKeyVariant(t *testing.T) {
	got := SanitizeURL("https://example.com/v1?api-key=SK123")
	if !strings.Contains(got, "api-key=[REDACTED]") {
		t.Errorf("hyphenated api-key not redacted: %q", got)
	}
	if strings.Contains(got, "SK123") {
		t.Errorf("api-key value leaked: %q", got)
	}

	got = SanitizeURL("https://api.example.com/v1/me?access-token=eyJhbGciOiJIUzI1NiJ9&user=bob")
	if !strings.Contains(got, "access-token=[REDACTED]") {
		t.Errorf("hyphenated access-token not redacted: %q", got)
	}
	if strings.Contains(got, "eyJhbGciOiJIUzI1NiJ9") {
		t.Errorf("access-token value leaked: %q", got)
	}
	if !strings.Contains(got, "user=bob") {
		t.Errorf("non-sensitive neighbor dropped: %q", got)
	}
}

// TestSanitizeURL_PercentEncodedSensitiveKey pins the fix for a redaction
// bypass: a key obfuscated by percent-encoding ("%74oken" = "token") must
// still be recognized as sensitive, otherwise its value would leak.
func TestSanitizeURL_PercentEncodedSensitiveKey(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"percent-encoded token key", "https://example.com/a?%74oken=SECRET"},
		{"percent-encoded api_key key", "https://example.com/a?api%5Fkey=SECRET"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeURL(tt.input)
			if !strings.Contains(got, "[REDACTED]") {
				t.Errorf("sensitive key not redacted: %q", got)
			}
			if strings.Contains(got, "SECRET") {
				t.Errorf("sensitive value leaked: %q", got)
			}
		})
	}
}

// TestSanitizeURL_UnparseableQueryOnly pins the SEC-001 M-1 fail-closed fix: a
// URL that url.Parse rejects (no userinfo, but a sensitive query parameter)
// must still have the parameter redacted. url.Parse errors quote the raw URL,
// so an intact return would leak the value the parseable path redacts. The
// invalid escape is in the path — url.Parse does not validate query escapes.
func TestSanitizeURL_UnparseableQueryOnly(t *testing.T) {
	got := SanitizeURL("http://host.invalid/ap%zzi?token=SECRETVALUE")
	if !strings.Contains(got, "token=[REDACTED]") {
		t.Errorf("sensitive parameter not redacted on the unparseable path: %q", got)
	}
	if strings.Contains(got, "SECRETVALUE") {
		t.Errorf("sensitive value leaked on the unparseable path: %q", got)
	}
}

// ============================================================================
// MESSAGE REDACTION — URL scrubbing in error messages (redact.go)
// (from the former redact_message_test.go; same sanitization surface)
// ============================================================================

// TestRedactURLInMessage locks the escaped-form redaction: net/url renders
// *url.Error and parse errors with %q, so a URL containing a character %q
// escapes (", \, control characters) reaches the message in ESCAPED form —
// a plain substring match misses it and the credential/sensitive value leaks
// (this exact shape silently defeated the SEC-001 M-1 redaction before the
// quoted form was matched too).
func TestRedactURLInMessage(t *testing.T) {
	const sensitive = `https://host/p?token=a"b` // quote in the value: %q-escaped on render
	quoted := `"https://host/p?token=a\"b": dial tcp: connection refused`

	tests := []struct {
		name      string
		msg       string
		rawURL    string
		want      string
		wantFound bool
	}{
		{
			name:      "quoted form (url.Error rendering) is redacted",
			msg:       `Get ` + quoted,
			rawURL:    sensitive,
			want:      `Get "https://host/p?token=[REDACTED]": dial tcp: connection refused`,
			wantFound: true,
		},
		{
			name:      "raw form is redacted",
			msg:       `failed to fetch https://host/p?token=xyz (attempt 1)`,
			rawURL:    `https://host/p?token=xyz`,
			want:      `failed to fetch https://host/p?token=[REDACTED] (attempt 1)`,
			wantFound: true,
		},
		{
			name:      "raw and quoted forms in one message",
			msg:       `get ` + quoted + ` for https://host/p?token=a"b`,
			rawURL:    sensitive,
			want:      `get "https://host/p?token=[REDACTED]": dial tcp: connection refused for https://host/p?token=[REDACTED]`,
			wantFound: true,
		},
		{
			name:      "nothing sensitive in the URL: unchanged, not found",
			msg:       `Get "https://host/p?x=1": fine`,
			rawURL:    `https://host/p?x=1`,
			want:      `Get "https://host/p?x=1": fine`,
			wantFound: false,
		},
		{
			name:      "URL absent from the message: unchanged, not found",
			msg:       `dial tcp: connection refused`,
			rawURL:    sensitive,
			want:      `dial tcp: connection refused`,
			wantFound: false,
		},
		{
			name:      "backslash in value is redacted through the quoted form",
			msg:       `Get "https://host/p?token=a\\b": refused`,
			rawURL:    `https://host/p?token=a\b`,
			want:      `Get "https://host/p?token=[REDACTED]": refused`,
			wantFound: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found := RedactURLInMessage(tt.msg, tt.rawURL)
			if got != tt.want || found != tt.wantFound {
				t.Errorf("RedactURLInMessage(%q, %q) = (%q, %v), want (%q, %v)",
					tt.msg, tt.rawURL, got, found, tt.want, tt.wantFound)
			}
			if found && strings.Contains(got, "a\"b") {
				t.Errorf("redacted message still leaks the raw sensitive value: %q", got)
			}
		})
	}
}

// TestValidateProxyURLQuotedPasswordNotLeaked pins the M-1 end-to-end path: a
// proxy URL whose password contains a quote is rejected by url.Parse with the
// URL embedded %q-escaped in the parse error; the redaction must scrub the
// password from that escaped rendering too (it leaked verbatim before).
func TestValidateProxyURLQuotedPasswordNotLeaked(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		leakSub string // must NOT appear in the returned error text
	}{
		{"quote in password", `http://user:pa"ss@host:8080`, `pa"ss`},
		{"backslash in password", `http://user:pa\ss@host:8080`, `pa\ss`},
		{"control char in password", "http://user:pa\x01ss@host:8080", "pa\x01ss"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateProxyURL(tt.rawURL)
			if err == nil {
				t.Fatalf("URL %q should fail validation", tt.rawURL)
			}
			msg := err.Error()
			if strings.Contains(msg, tt.leakSub) {
				t.Errorf("error leaks the password verbatim: %q", msg)
			}
			// The escaped rendering (%q) must not leak it either.
			if idx := strings.Index(msg, "pa"); idx >= 0 && strings.Contains(msg[idx:], "ss") && !strings.Contains(msg, "***") {
				t.Errorf("error appears to carry unredacted password material: %q", msg)
			}
		})
	}
}

// ============================================================================
// SEMICOLON REDACTION (from the former semicolon_redaction_test.go)
// ============================================================================

// TestSanitizeURL_SemicolonSeparatedParams pins the legacy-separator fix:
// ';' is treated as a parameter separator alongside '&' (legacy PHP/servlet
// configurations parse it as one), so sensitive values riding in
// ;-separated parameters are redacted too. Non-sensitive values are
// byte-identical after redaction — separators are preserved as written.
func TestSanitizeURL_SemicolonSeparatedParams(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			"semicolon-separated sensitive param",
			"https://h/p?a=1;password=hunter2",
			"https://h/p?a=1;password=[REDACTED]",
		},
		{
			"mixed separators",
			"https://h/p?a=1;token=x&b=2",
			"https://h/p?a=1;token=[REDACTED]&b=2",
		},
		{
			"semicolon param with no equals (keyless sensitive)",
			"https://h/p?a=1;secret",
			"https://h/p?a=1;secret=[REDACTED]",
		},
		{
			"non-sensitive semicolon value stays verbatim",
			"https://h/p?msg=hello;world&x=1",
			"https://h/p?msg=hello;world&x=1",
		},
		{
			"ampersand-only unchanged (regression guard)",
			"https://h/p?a=1&password=hunter2",
			"https://h/p?a=1&password=[REDACTED]",
		},
		{
			// A ';' inside a sensitive VALUE is indistinguishable from a
			// separator: the redaction must extend to the end of the
			// &-segment or the value's tail (";b") leaks readable
			// ("token=[REDACTED];b" — caught in re-review).
			"semicolon inside a sensitive value does not leak the tail",
			"https://h/p?token=a;b&x=1",
			"https://h/p?token=[REDACTED]&x=1",
		},
		{
			// Ambiguous neighbor behind a sensitive key: over-redacted
			// (dropped) rather than risked.
			"possible neighbor after sensitive key is dropped",
			"https://h/p?a=1;token=x;b=2",
			"https://h/p?a=1;token=[REDACTED]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SanitizeURL(tt.in); got != tt.want {
				t.Errorf("SanitizeURL(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	if !HasSensitiveQueryParams("a=1;password=x") {
		t.Error("HasSensitiveQueryParams must detect ;-separated sensitive keys")
	}
}
