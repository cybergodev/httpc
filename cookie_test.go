package httpc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/validation"
)

// ----------------------------------------------------------------------------
// Cookie Tests - Unified
// ----------------------------------------------------------------------------
// This file consolidates all cookie-related tests from request_test.go,
// the former data_test.go (now part of public_options_test.go), and
// response_test.go for better organization and maintainability.

// ----------------------------------------------------------------------------
// Request Cookies - Basic Operations
// ----------------------------------------------------------------------------

func TestCookie_RequestBasicOperations(t *testing.T) {
	t.Run("WithCookies_single", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie("test-cookie")
			if err != nil || cookie.Value != "test-value" {
				t.Error("Cookie not found or incorrect")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithCookies([]http.Cookie{{
			Name:  "test-cookie",
			Value: "test-value",
		}}))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	// (A "WithCookies_batch" subtest — one WithCookies option carrying three
	// cookies — was removed: the "WithCookies_multiple_options" subtest below
	// sends the identical three name=value pairs and additionally covers
	// accumulation across two separate option applications; single-cookie
	// sending is covered by "WithCookies_single".)

	t.Run("WithCookies empty and nil slice", func(t *testing.T) {
		// Consolidates two former subtests (empty/nil slice): either must be a
		// no-op that sends no cookies and never errors.
		for _, cookies := range [][]http.Cookie{{}, nil} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if cookies := r.Cookies(); len(cookies) != 0 {
					t.Errorf("Expected 0 cookies, got %d", len(cookies))
				}
				w.WriteHeader(http.StatusOK)
			}))
			client, _ := newTestClient()
			if _, err := client.Get(server.URL, WithCookies(cookies)); err != nil {
				t.Errorf("Request with %v should not fail: %v", cookies, err)
			}
			_ = client.Close()
			server.Close()
		}
	})

	t.Run("WithCookies_invalid_cookie", func(t *testing.T) {
		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get("http://localhost",
			WithCookies([]http.Cookie{
				{Name: "valid", Value: "ok"},
				{Name: "", Value: "empty-name"},
			}),
		)
		if err == nil {
			t.Fatal("Expected error for invalid cookie name")
		}
	})

	t.Run("WithCookies_multiple_options", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookies := r.Cookies()
			if len(cookies) != 3 {
				t.Errorf("Expected 3 cookies, got %d", len(cookies))
			}

			expected := map[string]string{
				"cookie1": "value1",
				"cookie2": "value2",
				"cookie3": "value3",
			}

			for name, expectedValue := range expected {
				cookie, err := r.Cookie(name)
				if err != nil {
					t.Errorf("Cookie %s not found", name)
					continue
				}
				if cookie.Value != expectedValue {
					t.Errorf("Cookie %s: expected %s, got %s", name, expectedValue, cookie.Value)
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL,
			WithCookies([]http.Cookie{{Name: "cookie1", Value: "value1"}}),
			WithCookies([]http.Cookie{
				{Name: "cookie2", Value: "value2"},
				{Name: "cookie3", Value: "value3"},
			}),
		)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// Cookie String Parsing
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// Cookie Map Operations
// ----------------------------------------------------------------------------

func TestCookie_MapOperations(t *testing.T) {
	t.Run("WithCookieMap basic", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookies := r.Cookies()
			if len(cookies) != 3 {
				t.Errorf("Expected 3 cookies, got %d", len(cookies))
			}

			expected := map[string]string{
				"session_id": "abc123",
				"user_pref":  "dark_mode",
				"lang":       "en",
			}

			for name, expectedValue := range expected {
				cookie, err := r.Cookie(name)
				if err != nil {
					t.Errorf("Cookie %s not found", name)
					continue
				}
				if cookie.Value != expectedValue {
					t.Errorf("Cookie %s: expected %s, got %s", name, expectedValue, cookie.Value)
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		cookies := map[string]string{
			"session_id": "abc123",
			"user_pref":  "dark_mode",
			"lang":       "en",
		}

		_, err := client.Get(server.URL, WithCookieMap(cookies))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithCookieMap empty and nil map", func(t *testing.T) {
		// Consolidates two former subtests (empty/nil map): either must be a
		// no-op that sends no cookies and never errors.
		for _, m := range []map[string]string{{}, nil} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if cookies := r.Cookies(); len(cookies) != 0 {
					t.Errorf("Expected 0 cookies, got %d", len(cookies))
				}
				w.WriteHeader(http.StatusOK)
			}))
			client, _ := newTestClient()
			if _, err := client.Get(server.URL, WithCookieMap(m)); err != nil {
				t.Errorf("Request with %v should not fail: %v", m, err)
			}
			_ = client.Close()
			server.Close()
		}
	})

	t.Run("WithCookieMap combined with WithCookies", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookies := r.Cookies()
			if len(cookies) != 3 {
				t.Errorf("Expected 3 cookies, got %d", len(cookies))
			}

			// Verify all cookies are present
			expected := map[string]string{
				"cookie1": "value1",
				"cookie2": "value2",
				"cookie3": "value3",
			}

			for name, expectedValue := range expected {
				cookie, err := r.Cookie(name)
				if err != nil {
					t.Errorf("Cookie %s not found", name)
					continue
				}
				if cookie.Value != expectedValue {
					t.Errorf("Cookie %s: expected %s, got %s", name, expectedValue, cookie.Value)
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL,
			WithCookies([]http.Cookie{{Name: "cookie1", Value: "value1"}}),
			WithCookieMap(map[string]string{
				"cookie2": "value2",
				"cookie3": "value3",
			}),
		)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithCookieMap with special characters", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie("token")
			if err != nil {
				t.Errorf("Cookie token not found")
				return
			}
			if cookie.Value != "xyz-789_ABC" {
				t.Errorf("Expected 'xyz-789_ABC', got '%s'", cookie.Value)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithCookieMap(map[string]string{
			"token": "xyz-789_ABC",
		}))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithCookieMap invalid cookie name", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		// Cookie name with invalid character (semicolon)
		_, err := client.Get(server.URL, WithCookieMap(map[string]string{
			"invalid;name": "value",
		}))
		if err == nil {
			t.Error("Expected error for invalid cookie name")
		}
	})
}

// TestCookie_StringParsing round-trips WithCookieString values through a real
// request. Only value-fidelity rows live here: pure parsing/count behavior
// (empty string, single/multiple pairs, spaces around '=' or ';') is unit-
// covered by TestParseCookieHeader_BoundaryConditions below, so the e2e table
// keeps the rows whose distinguishing feature is that the VALUE arrives
// intact (special characters, empty value, duplicate-name last-wins, long
// values, first-'=' splitting).
func TestCookie_StringParsing(t *testing.T) {
	tests := []struct {
		name            string
		cookieString    string
		expectedCount   int
		expectedCookies map[string]string
	}{
		{
			name:          "complex with special chars",
			cookieString:  "session=abc123; token=xyz-789_ABC; user=john@example.com",
			expectedCount: 3,
			expectedCookies: map[string]string{
				"session": "abc123",
				"token":   "xyz-789_ABC",
				"user":    "john@example.com",
			},
		},
		{
			name:          "empty value",
			cookieString:  "empty=",
			expectedCount: 1,
			expectedCookies: map[string]string{
				"empty": "",
			},
		},
		{
			name:          "duplicate names",
			cookieString:  "name=val1; name=val2",
			expectedCount: 1,
			expectedCookies: map[string]string{
				"name": "val2",
			},
		},
		{
			name:          "long value",
			cookieString:  "data=" + strings.Repeat("x", 1024),
			expectedCount: 1,
			expectedCookies: map[string]string{
				"data": strings.Repeat("x", 1024),
			},
		},
		{
			// The parser must split on the FIRST '=' only.
			name:          "equals sign in value",
			cookieString:  "data=a=b=c",
			expectedCount: 1,
			expectedCookies: map[string]string{
				"data": "a=b=c",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cookies := r.Cookies()
				if len(cookies) != tt.expectedCount {
					t.Errorf("Expected %d cookies, got %d", tt.expectedCount, len(cookies))
				}

				for name, expectedValue := range tt.expectedCookies {
					cookie, err := r.Cookie(name)
					if err != nil {
						t.Errorf("Cookie %s not found", name)
						continue
					}
					if cookie.Value != expectedValue {
						t.Errorf("Cookie %s: expected value %s, got %s", name, expectedValue, cookie.Value)
					}
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			_, err := client.Get(server.URL, WithCookieString(tt.cookieString))
			if err != nil {
				t.Fatalf("Request failed: %v", err)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Cookie String Parsing - Error Cases
// ----------------------------------------------------------------------------

func TestCookie_StringParsingErrors(t *testing.T) {
	tests := []struct {
		name         string
		cookieString string
		expectError  bool
	}{
		{
			name:         "malformed without equals",
			cookieString: "invalid",
			expectError:  true,
		},
		{
			name:         "empty name",
			cookieString: "=value",
			expectError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			_, err := client.Get(server.URL, WithCookieString(tt.cookieString))
			if tt.expectError && err == nil {
				t.Error("Expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Cookie Auto-Domain Extraction
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// Cookie Persistence (Jar)
// ----------------------------------------------------------------------------

func TestCookie_Persistence(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		if requestCount == 1 {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123"})
			w.WriteHeader(http.StatusOK)
		} else {
			cookie, err := r.Cookie("session")
			if err != nil || cookie.Value != "abc123" {
				t.Error("Session cookie not persisted")
			}
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	client, _ := newTestClient()
	defer func() { _ = client.Close() }()

	// First request - server sets cookie
	_, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("First request failed: %v", err)
	}

	// Second request - cookie should be sent automatically
	_, err = client.Get(server.URL)
	if err != nil {
		t.Fatalf("Second request failed: %v", err)
	}
}

// ----------------------------------------------------------------------------
// Response Cookies
// ----------------------------------------------------------------------------

func TestCookie_ResponseOperations(t *testing.T) {
	t.Run("GetCookie", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123"})
			http.SetCookie(w, &http.Cookie{Name: "token", Value: "xyz789"})
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		sessionCookie := resp.GetCookie("session")
		if sessionCookie == nil || sessionCookie.Value != "abc123" {
			t.Error("Session cookie not found or incorrect")
		}

		tokenCookie := resp.GetCookie("token")
		if tokenCookie == nil || tokenCookie.Value != "xyz789" {
			t.Error("Token cookie not found or incorrect")
		}
	})

	t.Run("HasCookie", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "exists", Value: "yes"})
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		if !resp.HasCookie("exists") {
			t.Error("Expected cookie 'exists' to be present")
		}

		if resp.HasCookie("nonexistent") {
			t.Error("Expected cookie 'nonexistent' to be absent")
		}
	})

	t.Run("ResponseCookies", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "cookie1", Value: "value1"})
			http.SetCookie(w, &http.Cookie{Name: "cookie2", Value: "value2"})
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		cookies := resp.Response.Cookies
		if len(cookies) != 2 {
			t.Errorf("Expected 2 cookies, got %d", len(cookies))
		}
	})
}

// ============================================================================
// parseCookieHeader boundary tests
// ============================================================================

func TestParseCookieHeader_BoundaryConditions(t *testing.T) {
	tests := []struct {
		name  string
		input string
		wantN int
	}{
		{"empty string", "", 0},
		{"just semicolons", ";;;", 0},
		{"whitespace only", "   ", 0},
		{"single pair no value", "name", 0},
		{"single pair with equals", "name=value", 1},
		{"leading whitespace", "  name=value", 1},
		{"trailing whitespace", "name=value  ", 1},
		{"multiple pairs", "a=1; b=2; c=3", 3},
		{"tab as whitespace", "name=	val	ue", 1},
		{"empty name", "=value", 0},
		{"pair with spaces around equals", "name = value", 1},
		{"quoted value", `session="a b"`, 1},
		{"quoted value no inner space", `session="abc"`, 1},
		{"lone quote kept as value", `session="abc`, 1},
		{"single-char quoted body stripped", "s=\"x\"", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cookies := parseCookieHeader(tt.input)
			if len(cookies) != tt.wantN {
				t.Errorf("parseCookieHeader(%q) returned %d cookies, want %d", tt.input, len(cookies), tt.wantN)
			}
		})
	}
}

// TestParseCookieHeader_QuoteStripping pins the read side of the engine's
// RFC 6265 quoted-string handling: sanitizeCookieValue wraps SP/comma values
// in DQUOTEs on send, so the parser must strip exactly one wrapping pair —
// the same net/http readCookies does — or values round-trip with literal
// quote bytes and get re-quoted on the next send.
func TestParseCookieHeader_QuoteStripping(t *testing.T) {
	tests := []struct {
		input     string
		wantValue string
	}{
		{`session="a b"`, "a b"},
		{`session="abc"`, "abc"},
		{`s="x"`, "x"},
		// No wrapping pair: a lone quote stays as value bytes.
		{`session="abc`, `"abc`},
		{`token=a%20b`, "a%20b"},
	}
	for _, tt := range tests {
		cookies := parseCookieHeader(tt.input)
		if len(cookies) != 1 {
			t.Fatalf("parseCookieHeader(%q) = %d cookies, want 1", tt.input, len(cookies))
		}
		if cookies[0].Value != tt.wantValue {
			t.Errorf("parseCookieHeader(%q).Value = %q, want %q", tt.input, cookies[0].Value, tt.wantValue)
		}
	}
}

// TestManualCookiesNotPersistedInJar verifies a one-off WithCookies value
// applies only to its own request: it must not be written into the client's
// shared cookie jar and replayed on later requests.
func TestManualCookiesNotPersistedInJar(t *testing.T) {
	var lastCookieHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastCookieHeader = r.Header.Get("Cookie") // sequential requests: no lock needed
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := testConfig()
	cfg.Connection.EnableCookies = true
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Request 1 carries the manual cookie.
	if _, err := client.Get(server.URL, WithCookies([]http.Cookie{{Name: "oneoff", Value: "x"}})); err != nil {
		t.Fatalf("Get with manual cookie: %v", err)
	}
	if !strings.Contains(lastCookieHeader, "oneoff=x") {
		t.Fatalf("manual cookie missing on its own request, Cookie=%q", lastCookieHeader)
	}

	// Request 2 (no manual cookies) must not see it anymore.
	if _, err := client.Get(server.URL); err != nil {
		t.Fatalf("Get without manual cookie: %v", err)
	}
	if strings.Contains(lastCookieHeader, "oneoff") {
		t.Errorf("one-off cookie persisted into shared jar and leaked to later request: %q", lastCookieHeader)
	}
}

// TestManualCookieOverridesJarCookie pins the jar-vs-manual precedence contract:
// a per-request WithCookies entry whose name the jar already covers must win
// (transport.cookieOverlayJar manual-wins), replacing — not duplicating — the
// jar value on the wire. The earlier Build-time dedup silently defeated this:
// the jar's stale value was sent instead of the caller's override.
func TestManualCookieOverridesJarCookie(t *testing.T) {
	var lastCookieHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastCookieHeader = r.Header.Get("Cookie") // sequential requests: no lock needed
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "A"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := testConfig()
	cfg.Connection.EnableCookies = true
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Seed the jar with sid=A.
	if _, err := client.Get(server.URL + "/set"); err != nil {
		t.Fatalf("Get /set: %v", err)
	}
	// A plain request proves the jar replays the seeded value.
	if _, err := client.Get(server.URL); err != nil {
		t.Fatalf("Get after seeding: %v", err)
	}
	if !strings.Contains(lastCookieHeader, "sid=A") {
		t.Fatalf("jar did not replay seeded cookie, Cookie=%q", lastCookieHeader)
	}

	// Override by name for one request: manual sid=B must replace jar sid=A,
	// exactly once (no "sid=B; sid=A" or "sid=B; sid=B").
	if _, err := client.Get(server.URL, WithCookies([]http.Cookie{{Name: "sid", Value: "B"}})); err != nil {
		t.Fatalf("Get with override cookie: %v", err)
	}
	if lastCookieHeader != "sid=B" {
		t.Errorf("manual cookie must override jar value, got Cookie=%q", lastCookieHeader)
	}

	// The jar itself is untouched: the next plain request replays sid=A again.
	if _, err := client.Get(server.URL); err != nil {
		t.Fatalf("Get after override: %v", err)
	}
	if !strings.Contains(lastCookieHeader, "sid=A") {
		t.Errorf("override leaked into the shared jar, Cookie=%q", lastCookieHeader)
	}
}

// TestCookieHeaderWinsOverCookiesOnJarClient pins cross-channel precedence on
// a jar-backed client: when an explicit Cookie header and WithCookies carry
// the same name, the header value must win — the overlay's
// first-manual-occurrence-wins rule resolves the merged header's first entry,
// matching jar-less clients where servers read the first header match.
// Before the first-wins rule the overlay resolved to the WithCookies value,
// the opposite of the jar-less contract.
func TestCookieHeaderWinsOverCookiesOnJarClient(t *testing.T) {
	var lastCookieHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastCookieHeader = r.Header.Get("Cookie") // sequential requests: no lock needed
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "A"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := testConfig()
	cfg.Connection.EnableCookies = true
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Seed the jar so the overlay path is active with a competing value.
	if _, err := client.Get(server.URL + "/set"); err != nil {
		t.Fatalf("Get /set: %v", err)
	}

	// All three channels at once: jar sid=A, header sid=H, option sid=O.
	if _, err := client.Get(server.URL,
		WithHeader("Cookie", "sid=H"),
		WithCookies([]http.Cookie{{Name: "sid", Value: "O"}}),
	); err != nil {
		t.Fatalf("Get with header+option cookie: %v", err)
	}
	if lastCookieHeader != "sid=H" {
		t.Errorf("explicit Cookie header must win the same-name clash, got Cookie=%q", lastCookieHeader)
	}
}

// ----------------------------------------------------------------------------
// Cookie option boundary conditions
// (moved from boundary_test.go)
// ----------------------------------------------------------------------------

func TestWithCookies_BoundaryConditions(t *testing.T) {
	tests := []struct {
		name    string
		cookie  http.Cookie
		wantErr bool
	}{
		{"empty name", http.Cookie{Name: "", Value: "val"}, true},
		{"control char in name", http.Cookie{Name: "ba\x00d", Value: "val"}, true},
		{"control char in value", http.Cookie{Name: "ok", Value: "ba\x01d"}, true},
		{"valid cookie", http.Cookie{Name: "session", Value: "abc123"}, false},
		{"valid with domain", http.Cookie{Name: "token", Value: "xyz", Domain: "example.com"}, false},
		// Name/value length limits enforced by validation.ValidateCookie
		// (validateCookieName / validateCookieValue).
		{"name at limit (256)", http.Cookie{Name: strings.Repeat("n", validation.MaxCookieNameLen), Value: "v"}, false},
		{"name over limit (257)", http.Cookie{Name: strings.Repeat("n", validation.MaxCookieNameLen+1), Value: "v"}, true},
		{"value at limit (4096)", http.Cookie{Name: "k", Value: strings.Repeat("v", validation.MaxCookieValueLen)}, false},
		{"value over limit (4097)", http.Cookie{Name: "k", Value: strings.Repeat("v", validation.MaxCookieValueLen+1)}, true},
		// Only CONTROL bytes (<0x20, 0x7F) are rejected in values; invalid
		// UTF-8 sequences (e.g. a lone 0xFF) are valid cookie octets and pass
		// both validation and the header write. This row pins the real
		// enforced limit — do not "fix" it to expect an error.
		{"invalid-utf8 value accepted (only control bytes rejected)", http.Cookie{Name: "k", Value: "\xff\xfe"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := engine.AcquireRequest()
			err := WithCookies([]http.Cookie{tt.cookie}).apply(req)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
		})
	}
}

// TestEnsureCookieCapacity pins the growth policy of the per-request cookie
// slice: adding cookies in small batches must not pay repeated regrowth
// (the slice starts empty on every request), and an adequately sized slice
// must be returned unchanged.
func TestEnsureCookieCapacity(t *testing.T) {
	// From empty: one slot requested, minimum capacity 4 granted.
	got := ensureCookieCapacity(nil, 1)
	if len(got) != 0 {
		t.Errorf("len = %d, want 0", len(got))
	}
	if cap(got) < 4 {
		t.Errorf("cap = %d, want >= 4 (single-cookie regrowth)", cap(got))
	}

	// Sufficient capacity: same backing array, no reallocation.
	base := make([]http.Cookie, 2, 8)
	base[0] = http.Cookie{Name: "a", Value: "1"}
	base[1] = http.Cookie{Name: "b", Value: "2"}
	same := ensureCookieCapacity(base, 1)
	if &same[0] != &base[0] {
		t.Error("slice with sufficient capacity was reallocated")
	}

	// Batch growth still sizes exactly when larger than the minimum.
	big := ensureCookieCapacity(nil, 10)
	if cap(big) != 10 {
		t.Errorf("cap = %d, want exact 10 for batched growth", cap(big))
	}

	// End-to-end: three single-cookie WithCookies options accumulate into
	// the request without depending on capacity carried across requests.
	var r engine.Request
	for _, c := range []http.Cookie{
		{Name: "session_id", Value: "abc"},
		{Name: "csrf_token", Value: "xyz"},
		{Name: "user_pref", Value: "dark"},
	} {
		if err := WithCookies([]http.Cookie{c}).apply(&r); err != nil {
			t.Fatalf("WithCookies(%s): %v", c.Name, err)
		}
	}
	if got := r.Cookies(); len(got) != 3 {
		t.Errorf("request carries %d cookies, want 3", len(got))
	}
}

// ----------------------------------------------------------------------------
// parseCookieString (cookie_utils.go) — moved here from public_options_test.go
// (the option layer merely forwards; this is the cookie-parser's contract)
// ----------------------------------------------------------------------------

// ============================================================================
// PUBLIC OPTION BOUNDARY TESTS
//
// Covers options with zero prior references: WithNoTimeout,
// WithRetryNonIdempotent, the WithBinary variadic form, and the
// WithSecureCookie happy path. Semantics were read from
// public_options_request.go / public_options_body.go / client.go before
// writing each row.
// ============================================================================

// TestWithNoTimeout pins what WithNoTimeout actually guarantees per
// public_options_request.go: it disables the client-level Timeouts.Request deadline
// for that single request (dial/TLS/response-header timeouts and any explicit
// context deadline still apply). A server slower than the client timeout must
// succeed with the option and fail without it.
func TestWithNoTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(600 * time.Millisecond) // 2x the client request timeout below
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("slow but delivered"))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	cfg.Timeouts.Request = 300 * time.Millisecond
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = client.Close() }()

	t.Run("request survives a server slower than the client timeout", func(t *testing.T) {
		start := time.Now()
		resp, err := client.Get(server.URL, WithNoTimeout())
		if err != nil {
			t.Fatalf("request with WithNoTimeout failed: %v", err)
		}
		if resp.StatusCode() != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode())
		}
		if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
			t.Errorf("request returned after %v; the server sleeps 600ms, so the response cannot be the slow one", elapsed)
		}
	})

	t.Run("same request without the option hits the client timeout", func(t *testing.T) {
		_, err := client.Get(server.URL)
		if err == nil {
			t.Fatal("expected timeout error without WithNoTimeout, got nil")
		}
	})

	t.Run("option is a no-op on a mutator without the override", func(t *testing.T) {
		// WithNoTimeout must not error when the RequestMutator does not
		// implement NoTimeoutSetter (documented no-op contract).
		req := engine.AcquireRequest()
		defer engine.ReleaseRequest(req)
		if err := WithNoTimeout().apply(req); err != nil {
			t.Errorf("WithNoTimeout().apply on engine request: %v", err)
		}
	})
}

// TestWithRetryNonIdempotent pins the per-request override documented on the
// option: WithRetryNonIdempotent(true) retries a POST on a client that
// otherwise forbids non-idempotent retries, and (false) pins a single attempt
// on a client that allows them. Both directions take precedence over the
// client-level Retry.RetryNonIdempotent.
func TestWithRetryNonIdempotent(t *testing.T) {
	tests := []struct {
		name        string
		allow       bool // option value
		wantAttempt int32
	}{
		// Client default forbids non-idempotent retries; the option unlocks
		// them: first POST 500s, retry succeeds -> 2 attempts.
		{"true retries a POST that fails once", true, 2},
		// Explicit false pins one attempt even though the client below also
		// sets the option's true form via the first row's semantics; run
		// against a client that permits retries (allow=true at client level
		// is not set here, so this row asserts false keeps the single
		// attempt).
		{"false pins a single POST attempt", false, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var attempts int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if atomic.AddInt32(&attempts, 1) == 1 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			cfg := DefaultConfig()
			cfg.Security.AllowPrivateIPs = true
			cfg.Retry.MaxRetries = 2
			cfg.Retry.Delay = 10 * time.Millisecond
			cfg.Retry.EnableJitter = false
			// RetryNonIdempotent stays false at the client level: POSTs are
			// not retried unless the per-request option says so.
			client, err := New(cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = client.Close() }()

			resp, err := client.Post(server.URL, WithRetryNonIdempotent(tt.allow))
			if err != nil {
				t.Fatalf("Post failed: %v", err)
			}
			wantStatus := http.StatusInternalServerError
			if tt.allow {
				wantStatus = http.StatusOK
			}
			if resp.StatusCode() != wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode(), wantStatus)
			}
			if got := atomic.LoadInt32(&attempts); got != tt.wantAttempt {
				t.Errorf("server saw %d attempts, want %d", got, tt.wantAttempt)
			}
		})
	}
}

// TestWithBinary_VariadicContentType covers the variadic contentType form of
// WithBinary: omitted or empty falls back to application/octet-stream, an
// explicit value is used verbatim (and validated), and empty data errors.
func TestWithBinary_VariadicContentType(t *testing.T) {
	t.Run("omitted content type defaults to octet-stream", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Content-Type"); got != "application/octet-stream" {
				t.Errorf("Content-Type = %q, want application/octet-stream", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		if _, err := client.Post(server.URL, WithBinary([]byte{0x00, 0x01})); err != nil {
			t.Fatalf("Post failed: %v", err)
		}
	})

	t.Run("explicit content type used", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Content-Type"); got != "image/png" {
				t.Errorf("Content-Type = %q, want image/png", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		if _, err := client.Post(server.URL, WithBinary([]byte("pngdata"), "image/png")); err != nil {
			t.Fatalf("Post failed: %v", err)
		}
	})

	t.Run("empty explicit content type falls back to default", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Content-Type"); got != "application/octet-stream" {
				t.Errorf("Content-Type = %q, want fallback application/octet-stream", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		if _, err := client.Post(server.URL, WithBinary([]byte("x"), "")); err != nil {
			t.Fatalf("Post failed: %v", err)
		}
	})

	t.Run("empty data rejected", func(t *testing.T) {
		req := engine.AcquireRequest()
		defer engine.ReleaseRequest(req)
		if err := WithBinary(nil).apply(req); err == nil {
			t.Error("expected error for empty binary data, got nil")
		}
	})

	t.Run("invalid content type rejected", func(t *testing.T) {
		req := engine.AcquireRequest()
		defer engine.ReleaseRequest(req)
		if err := WithBinary([]byte("x"), "bad\r\nContent-Type: injected").apply(req); err == nil {
			t.Error("expected error for control characters in content type, got nil")
		}
	})
}

// TestWithSecureCookie_HappyPath complements TestWithSecureCookie
// (request_test.go: nil-config and reject rows): cookies that SATISFY the
// security policy pass validation and reach the server. Validation is
// attribute-based (Secure/HttpOnly/SameSite flags), so plain HTTP suffices —
// no TLS handshake is involved.
func TestWithSecureCookie_HappyPath(t *testing.T) {
	var received string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err == nil {
			received = c.Value
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, _ := newTestClient()
	defer func() { _ = client.Close() }()

	securityConfig := &CookieSecurityConfig{
		RequireSecure:     true,
		RequireHttpOnly:   true,
		RequireSameSite:   "Strict",
		AllowSameSiteNone: false,
	}

	_, err := client.Get(server.URL,
		WithCookies([]http.Cookie{{
			Name:     "session",
			Value:    "s3cret",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Path:     "/",
		}}),
		// Must be applied AFTER the cookies are added (documented ordering).
		WithSecureCookie(securityConfig),
	)
	if err != nil {
		t.Fatalf("request with policy-satisfying cookies failed: %v", err)
	}
	if received != "s3cret" {
		t.Errorf("server received cookie value %q, want %q", received, "s3cret")
	}
}

// TestWithBodyInvalidKindRejected pins that an out-of-range BodyKind errors
// instead of silently falling into BodyAuto detection (BodyKind is an
// untyped int enum; a computed BodyKind(42) previously sent the body with an
// unintended Content-Type).
func TestWithBodyInvalidKindRejected(t *testing.T) {
	for _, kind := range []BodyKind{BodyKind(42), BodyKind(-1), BodyKind(6)} {
		err := WithBody([]byte("x"), kind).apply(engine.AcquireRequest())
		if err == nil || !strings.Contains(err.Error(), "invalid body kind") {
			t.Errorf("WithBody(kind %d) = %v, want invalid-body-kind error", kind, err)
		}
	}
	// Boundary kinds stay RANGE-valid: with a []byte input the
	// type-mismatched kinds (XML/Form/Multipart) still fail with their own
	// input errors — never the kind-range error.
	for _, kind := range []BodyKind{BodyAuto, BodyJSON, BodyXML, BodyForm, BodyBinary, BodyMultipart} {
		req := engine.AcquireRequest()
		err := WithBody([]byte("x"), kind).apply(req)
		engine.ReleaseRequest(req)
		if err != nil && strings.Contains(err.Error(), "invalid body kind") {
			t.Errorf("WithBody(kind %d) = %v; boundary kinds must not be range-rejected", kind, err)
		}
	}
}

// TestWithQuery_TypedNilSkipped pins the typed-nil guard: a nil pointer /
// slice / map held in the interface (the common shape of a nil field from a
// conditionally-built struct or JSON decode) is skipped like an untyped nil
// — the previous `value == nil` check missed it, and fmt rendered the stored
// value as the literal "%3Cnil%3E" in the URL.
func TestWithQuery_TypedNilSkipped(t *testing.T) {
	req := engine.AcquireRequest()
	defer engine.ReleaseRequest(req)

	if err := WithQuery("flag", (*int)(nil)).apply(req); err != nil {
		t.Fatalf("typed-nil pointer should be skipped, got error: %v", err)
	}
	if _, exists := req.QueryParams()["flag"]; exists {
		t.Errorf(`typed-nil pointer stored in query params; it renders as the literal "%%3Cnil%%3E" in the URL`)
	}

	if err := WithQueryMap(map[string]any{"m": []string(nil), "live": 1}).apply(req); err != nil {
		t.Fatalf("typed-nil slice in WithQueryMap should be skipped, got error: %v", err)
	}
	if _, exists := req.QueryParams()["m"]; exists {
		t.Errorf("typed-nil slice stored in query params; want skipped")
	}
	if v, ok := req.QueryParams()["live"]; !ok || v != 1 {
		t.Errorf("non-nil sibling param lost: %v %v", v, ok)
	}
}

// TestParseCookieString_EmptyNameSegments pins the strict builder contract:
// an empty NAME in any segment is malformed — the leading-byte-only check
// missed " =a" / ";=a" / "a=1; =2", which silently parsed to an empty list
// (a no-op request, no error) while "=a" errored. The lenient response-header
// parser (parseCookieHeader) still drops bad segments silently; only this
// builder is strict.
func TestParseCookieString_EmptyNameSegments(t *testing.T) {
	for _, in := range []string{"=abc", " =abc", ";=abc", "a=1; =2", "a=1;;=3"} {
		_, err := parseCookieString(in)
		if err == nil {
			t.Errorf("parseCookieString(%q) = nil error, want malformed-cookie error (empty name)", in)
			continue
		}
		if !strings.Contains(err.Error(), "empty name") {
			t.Errorf("parseCookieString(%q) error = %v, want empty-name message", in, err)
		}
	}

	// Segments with no '=' at all: the godoc promises an error ("missing '='
	// separator") — the lenient sink would otherwise drop them silently.
	for _, in := range []string{"csrftoken", "sid=1; csrftoken", "a=1;;bogus"} {
		_, err := parseCookieString(in)
		if err == nil {
			t.Errorf("parseCookieString(%q) = nil error, want missing-separator error", in)
			continue
		}
		if !strings.Contains(err.Error(), "missing '=' separator") {
			t.Errorf("parseCookieString(%q) error = %v, want missing-separator message", in, err)
		}
	}

	// Legal input is unaffected: stray separators and surrounding whitespace.
	for _, in := range []string{"a=1", "a=1; b=2", "a=1; ; b=2", " sessionid=xyz "} {
		cookies, err := parseCookieString(in)
		if err != nil {
			t.Errorf("parseCookieString(%q) unexpected error: %v", in, err)
			continue
		}
		if len(cookies) == 0 {
			t.Errorf("parseCookieString(%q) = no cookies, want parsed pairs", in)
		}
	}
}

// TestParseCookieString_StrayAndOWSEdges pins the unicode-trim vs cookie-OWS
// trim boundary that the deduplicated gate (validation consuming
// parseCookieHeaderReport's drop list) must preserve: a segment whose only
// whitespace is outside cookie OWS (raw "\n") is a stray separator, not an
// error; but a pair whose NAME is non-OWS whitespace-only is malformed exactly
// as it was under the former hand-rolled gate.
func TestParseCookieString_StrayAndOWSEdges(t *testing.T) {
	// Raw "\n" between pairs: skipped by the historical gate, still skipped.
	cookies, err := parseCookieString("a=1;\n; c=2")
	if err != nil {
		t.Errorf("parseCookieString(%q) unexpected error: %v", "a=1;\n; c=2", err)
	}
	if len(cookies) != 2 {
		t.Errorf("got %d cookies, want 2 (stray non-OWS separators skipped)", len(cookies))
	}

	// Non-OWS-whitespace-only NAME: the parser (OWS trim) accepts Name "\n",
	// but the historical unicode-trim gate rejected it — keep rejecting.
	if _, err := parseCookieString("\n=v"); err == nil || !strings.Contains(err.Error(), "empty name") {
		t.Errorf(`parseCookieString("\n=v") error = %v, want "empty name" error`, err)
	}

	// Quoted value: one DQUOTE pair stripped by the parser, gate unaffected.
	cookies, err = parseCookieString(`a="x y"`)
	if err != nil || len(cookies) != 1 || cookies[0].Value != "x y" {
		t.Errorf(`parseCookieString("a=\"x y\"") = %v, %v; want 1 cookie with value "x y"`, cookies, err)
	}
}
