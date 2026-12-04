package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/types"
)

// TestRequest_Validation was removed: it never invoked any validation —
// it compared builder-set values back against the table that supplied
// them (wantErr was decorative). Real validation paths are exercised in
// request_processor_test.go and the client option tests.

// TestRequest_WithOptionsAccessors consolidates the six former sequential
// TestRequest_With{Timeout,Headers,QueryParams,Cookies,Body,MaxRetries} tests
// into one table: each row drives the production Set* path (via the shared
// testRequestBuilder helper, which forwards to the setters) and asserts the
// matching getter round-trips the value.
func TestRequest_WithOptionsAccessors(t *testing.T) {
	tests := []struct {
		name  string
		apply func(*testRequest) *testRequest
		check func(*testing.T, *Request)
	}{
		{
			name:  "Timeout",
			apply: func(b *testRequest) *testRequest { return b.Timeout(5 * time.Second) },
			check: func(t *testing.T, req *Request) {
				if req.Timeout() != 5*time.Second {
					t.Errorf("Expected timeout 5s, got %v", req.Timeout())
				}
			},
		},
		{
			name: "Headers",
			apply: func(b *testRequest) *testRequest {
				return b.Headers(map[string]string{
					"Authorization": "Bearer token",
					"Content-Type":  "application/json",
				})
			},
			check: func(t *testing.T, req *Request) {
				if req.Headers()["Authorization"] != "Bearer token" {
					t.Error("Authorization header not set correctly")
				}

				if req.Headers()["Content-Type"] != "application/json" {
					t.Error("Content-Type header not set correctly")
				}
			},
		},
		{
			name: "QueryParams",
			apply: func(b *testRequest) *testRequest {
				return b.QueryParams(map[string]any{
					"page":  1,
					"limit": 10,
					"sort":  "name",
				})
			},
			check: func(t *testing.T, req *Request) {
				if req.QueryParams()["page"] != 1 {
					t.Error("Page query param not set correctly")
				}

				if req.QueryParams()["limit"] != 10 {
					t.Error("Limit query param not set correctly")
				}

				if req.QueryParams()["sort"] != "name" {
					t.Error("Sort query param not set correctly")
				}
			},
		},
		{
			name: "Cookies",
			apply: func(b *testRequest) *testRequest {
				return b.Cookies([]http.Cookie{
					{Name: "session", Value: "abc123"},
					{Name: "theme", Value: "dark"},
				})
			},
			check: func(t *testing.T, req *Request) {
				if len(req.Cookies()) != 2 {
					t.Errorf("Expected 2 cookies, got %d", len(req.Cookies()))
				}

				reqCookies := req.Cookies()
				if reqCookies[0].Name != "session" || reqCookies[0].Value != "abc123" {
					t.Error("Session cookie not set correctly")
				}
			},
		},
		{
			name:  "Body",
			apply: func(b *testRequest) *testRequest { return b.Body(map[string]string{"key": "value"}) },
			check: func(t *testing.T, req *Request) {
				if req.Body() == nil {
					t.Error("Request body should not be nil")
				}

				bodyMap, ok := req.Body().(map[string]string)
				if !ok {
					t.Error("Request body should be map[string]string")
				}

				if bodyMap["key"] != "value" {
					t.Error("Request body not set correctly")
				}
			},
		},
		{
			name:  "MaxRetries",
			apply: func(b *testRequest) *testRequest { return b.MaxRetries(3) },
			check: func(t *testing.T, req *Request) {
				if req.MaxRetries() != 3 {
					t.Errorf("Expected MaxRetries 3, got %d", req.MaxRetries())
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := testRequestBuilder().
				Method("GET").
				URL("https://example.com").
				Context(context.Background())
			req := tt.apply(builder).Build()
			tt.check(t, req)
		})
	}
}

// TestRequest_Clone was removed: no Clone logic exists on *Request (grep of
// request.go confirms — only bytes.Clone in the replay buffer). The test
// mutated the map returned by Headers() and read it back, guarding nothing.

// TestBodyLimitReader_ExactBoundary pins the request-side size-limit reader
// at unit level: reading exactly the limit succeeds, one byte over fails with
// the same wording validateRequestBodySize uses, so the failure reads the
// same regardless of which layer caught it.
func TestBodyLimitReader_ExactBoundary(t *testing.T) {
	t.Run("exactly at limit reads cleanly", func(t *testing.T) {
		lr := newBodyLimitReader(strings.NewReader("12345678"), 8)
		data, err := io.ReadAll(lr)
		if err != nil {
			t.Fatalf("read at exact limit: unexpected error %v", err)
		}
		if string(data) != "12345678" {
			t.Errorf("read at exact limit: got %q, want %q", data, "12345678")
		}
	})

	t.Run("one byte over fails with the validator's wording", func(t *testing.T) {
		lr := newBodyLimitReader(strings.NewReader("123456789"), 8)
		_, err := io.ReadAll(lr)
		if err == nil {
			t.Fatal("read over limit: expected error, got success (silent truncation)")
		}
		if err.Error() != "request body exceeds limit of 8 bytes" {
			t.Errorf("error = %q, want exact message %q", err.Error(), "request body exceeds limit of 8 bytes")
		}
	})
}

// TestURLCache tests live in this file's URL-CACHE section below (the former
// url_cache_test.go was folded in here).

// TestRequest_SetHeader_NilMap validates that SetHeader auto-creates the headers map.
// (Moved from coverage_test.go during its dissolution.)
func TestRequest_SetHeader_NilMap(t *testing.T) {
	req := &Request{}
	if req.Headers() != nil {
		t.Error("Expected nil headers initially")
	}

	req.SetHeader("Authorization", "Bearer token")

	if req.Headers() == nil {
		t.Error("Expected headers map to be auto-created")
	}
	if req.Headers()["Authorization"] != "Bearer token" {
		t.Errorf("Expected Authorization=Bearer token, got %s", req.Headers()["Authorization"])
	}
}

// TestRequest_AccessorRoundTrip locks the round-trip contract of the small
// Request accessors/mutators that are not exercised elsewhere
// (SanitizedURL/SetSanitizedURL, EnsureQueryParams lazy-init + identity,
// SetAllowPrivateIPs, OnRequest/OnResponse callbacks). Consolidated into one
// test to avoid accessor sprawl.
func TestRequest_AccessorRoundTrip(t *testing.T) {
	r := &Request{maxRetries: maxRetriesUnset}

	r.SetSanitizedURL("https://sanitized.example.com/x")
	if r.SanitizedURL() != "https://sanitized.example.com/x" {
		t.Errorf("SanitizedURL round-trip failed: %q", r.SanitizedURL())
	}

	// EnsureQueryParams lazily allocates a pooled map and returns the SAME
	// map on subsequent calls.
	qp := r.EnsureQueryParams()
	if qp == nil {
		t.Fatal("EnsureQueryParams returned nil")
	}
	qp["page"] = 1
	if r.EnsureQueryParams()["page"] != 1 {
		t.Error("EnsureQueryParams should return the same map instance")
	}

	// AllowPrivateIPs override round-trips through the *bool pointer.
	allow := true
	r.SetAllowPrivateIPs(&allow)
	if r.AllowPrivateIPs() == nil || *r.AllowPrivateIPs() != true {
		t.Error("SetAllowPrivateIPs round-trip failed")
	}

	// (Folded in from the former standalone TestRequest_OnRequestOnResponse
	// in coverage_test.go.)
	t.Run("OnRequestOnResponse", func(t *testing.T) {
		req := &Request{}

		if req.OnRequest() != nil {
			t.Error("Expected nil OnRequest initially")
		}
		if req.OnResponse() != nil {
			t.Error("Expected nil OnResponse initially")
		}

		req.SetOnRequest(func(r *Request) error {
			return nil
		})
		if req.OnRequest() == nil {
			t.Error("Expected OnRequest to be set")
		}

		req.SetOnResponse(func(r *Response) error {
			return nil
		})
		if req.OnResponse() == nil {
			t.Error("Expected OnResponse to be set")
		}
	})
}

// ---------------------------------------------------------------------------
// Cookie header sanitization (request.go)
// ---------------------------------------------------------------------------

// TestSanitizeCookieNameValue pins the Cookie header-injection defenses and
// net/http parity: CR/LF in names are REPLACED with "-" (net/http replaces,
// it does not delete), invalid value bytes are DROPPED, and a value
// containing a space or comma is double-quoted \u2014 RFC 6265's quoted-string
// form. (The former table pinned octal \ooo escaping, pre-RFC-6265 stdlib
// behavior that modern net/http no longer performs.)
func TestSanitizeCookieNameValue(t *testing.T) {
	t.Run("sanitizeCookieName", func(t *testing.T) {
		tests := []struct {
			name, in, want string
		}{
			{"clean name passthrough", "session", "session"},
			{"LF replaced", "bad\nname", "bad-name"},
			{"CR replaced", "bad\rname", "bad-name"},
			{"both replaced", "a\r\nb", "a--b"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := sanitizeCookieName(tt.in); got != tt.want {
					t.Errorf("sanitizeCookieName(%q) = %q, want %q", tt.in, got, tt.want)
				}
			})
		}
	})

	t.Run("sanitizeCookieValue", func(t *testing.T) {
		tests := []struct {
			name, in, want string
		}{
			{"clean value passthrough (fast path)", "abc123", "abc123"},
			{"printable specials stay clean", "a:b/c?d#e", "a:b/c?d#e"},
			{"quote dropped", "a\"b", "ab"},
			{"semicolon dropped", "a;b", "ab"},
			{"backslash dropped", "a\\b", "ab"},
			{"control byte dropped", "a\x01b", "ab"},
			{"non-ASCII dropped as UTF-8 byte pair (slow path)", "a\u00e4b", "ab"},
			{"invalid at start", "\x00x", "x"},
			{"space value quoted", "a b", `"a b"`},
			{"comma value quoted", "a,b", `"a,b"`},
			{"drop then quote", "a b;c", `"a bc"`},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := sanitizeCookieValue(tt.in); got != tt.want {
					t.Errorf("sanitizeCookieValue(%q) = %q, want %q", tt.in, got, tt.want)
				}
			})
		}
	})
}

// TestPooledStringsReader_NoReleaseOnEOF moved to pooled_readers_test.go with
// the other pooled reader/wrapper release-discipline coverage.

// TestBuild_MultipartCRLFInjectionRejected verifies that control characters
// in multipart field names, filenames, and per-file Content-Types are
// rejected at the encoding sink. *FormData is a public struct constructible
// without going through WithFile's validation, and mime/multipart.Writer
// writes Content-Disposition values verbatim — CRLF in a token would inject
// arbitrary MIME headers/parts into the outgoing body.
func TestBuild_MultipartCRLFInjectionRejected(t *testing.T) {
	tests := []struct {
		name    string
		fields  map[string]string
		files   map[string]*fileDataHelper
		wantErr bool
	}{
		{
			name:    "CRLF in field name",
			fields:  map[string]string{"field\r\nX-Injected: 1": "v"},
			wantErr: true,
		},
		{
			name:   "CRLF in field value is legal (part body, not a header)",
			fields: map[string]string{"note": "line1\r\nline2"},
			files:  map[string]*fileDataHelper{},
		},
		{
			name:    "CRLF in filename",
			files:   map[string]*fileDataHelper{"f": {Filename: "a\"\r\nX-Injected: 1\r\n.txt", Content: []byte("x")}},
			wantErr: true,
		},
		{
			name:    "CRLF in file field name",
			files:   map[string]*fileDataHelper{"f\r\nX-Injected: 1": {Filename: "a.txt", Content: []byte("x")}},
			wantErr: true,
		},
		{
			name:    "CRLF in file Content-Type",
			files:   map[string]*fileDataHelper{"f": {Filename: "a.txt", Content: []byte("x"), ContentType: "text/plain\r\nX-Injected: 1"}},
			wantErr: true,
		},
		{
			name:    "NUL in filename",
			files:   map[string]*fileDataHelper{"f": {Filename: "a\x00.txt", Content: []byte("x")}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fields map[string]string
			if tt.fields != nil {
				fields = tt.fields
			}
			formData := formDataHelper(fields, tt.files)
			req := testRequestBuilder().
				Method("POST").
				URL("https://api.example.com/upload").
				Context(context.Background()).
				Body(formData).
				Build()

			httpReq, err := newRequestProcessor(&Config{Timeout: 30 * time.Second}).Build(req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Build() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil {
				bodyBytes, readErr := io.ReadAll(httpReq.Body)
				if readErr != nil {
					t.Fatalf("read body: %v", readErr)
				}
				if strings.Contains(string(bodyBytes), "X-Injected") {
					t.Fatalf("injection leaked into multipart body:\n%s", bodyBytes)
				}
			}
		})
	}
}

// TestRequest_SetHeadersAndQueryParams_Nil pins the nil-input contract of the
// pooled-map setters: a nil map must clear the field (not allocate a pooled
// map), and a non-nil map must be COPIED so the caller's map can never leak
// into a recycled request (pool-poisoning guard).
func TestRequest_SetHeadersAndQueryParams_Nil(t *testing.T) {
	t.Run("SetHeaders nil clears", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		r.SetHeader("X-A", "1")
		r.SetHeaders(nil)
		if r.headers != nil {
			t.Errorf("SetHeaders(nil) should clear headers, got %v", r.headers)
		}
	})

	t.Run("SetHeaders copies caller map", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		src := map[string]string{"X-A": "1"}
		r.SetHeaders(src)
		src["X-A"] = "mutated" // caller mutates its map afterwards
		if got := r.headers["X-A"]; got != "1" {
			t.Errorf("SetHeaders stored caller map by reference: got %q, want %q", got, "1")
		}
	})

	t.Run("SetQueryParams nil clears", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		r.EnsureQueryParams()["q"] = "1"
		r.SetQueryParams(nil)
		if r.queryParams != nil {
			t.Errorf("SetQueryParams(nil) should clear queryParams, got %v", r.queryParams)
		}
	})

	t.Run("SetQueryParams copies caller map", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		src := map[string]any{"page": 1}
		r.SetQueryParams(src)
		src["page"] = 99
		if got := r.queryParams["page"]; got != 1 {
			t.Errorf("SetQueryParams stored caller map by reference: got %v, want 1", got)
		}
	})
}

// TestRequest_HeaderKeysCanonical pins the canonical-key storage contract:
// SetHeader and SetHeaders store keys in http.CanonicalHeaderKey form, so one
// header set under multiple casings collapses onto a single entry with the
// last write winning deterministically. Previously both raw keys coexisted
// and the build-time canonicalizer let Go's random map iteration order pick
// the surviving value.
func TestRequest_HeaderKeysCanonical(t *testing.T) {
	t.Run("SetHeader canonicalizes the stored key", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		r.SetHeader("cache-control", "max-age=0")
		if got, ok := r.headers["Cache-Control"]; !ok || got != "max-age=0" {
			t.Errorf("headers[Cache-Control] = %q, %v; want %q, true", got, ok, "max-age=0")
		}
		if len(r.headers) != 1 {
			t.Errorf("expected 1 stored entry, got %d (%v)", len(r.headers), r.headers)
		}
	})

	t.Run("same header two casings collapses, last write wins", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		r.SetHeader("Cache-Control", "no-store")
		r.SetHeader("cache-control", "max-age=0")
		if len(r.headers) != 1 {
			t.Fatalf("expected 1 stored entry, got %d (%v)", len(r.headers), r.headers)
		}
		if got := r.headers["Cache-Control"]; got != "max-age=0" {
			t.Errorf("collapsed value = %q, want last-written %q", got, "max-age=0")
		}
	})

	t.Run("SetHeaders canonicalizes and collapses deterministically", func(t *testing.T) {
		r := AcquireRequest()
		defer ReleaseRequest(r)
		r.SetHeaders(map[string]string{
			"Accept-Language": "en-US",
			"accept-language": "zh-CN", // 'a'(0x61) sorts after 'A'(0x41), must win
		})
		if len(r.headers) != 1 {
			t.Fatalf("expected 1 stored entry, got %d (%v)", len(r.headers), r.headers)
		}
		if got := r.headers["Accept-Language"]; got != "zh-CN" {
			t.Errorf("collapsed value = %q, want later-sorted %q", got, "zh-CN")
		}
	})

	t.Run("uncanonicalizable key stored unchanged", func(t *testing.T) {
		// Middleware calls SetHeader directly, bypassing option validation,
		// so keys CanonicalHeaderKey leaves untouched must round-trip as-is.
		r := AcquireRequest()
		defer ReleaseRequest(r)
		r.SetHeader("weird key", "v")
		if got, ok := r.headers["weird key"]; !ok || got != "v" {
			t.Errorf("headers[weird key] = %q, %v; want %q, true", got, ok, "v")
		}
	})
}

// ============================================================================
// REQUEST BUILD & MUTATOR PINS — replayable reader bodies, URL cache,
// mutator adapter
// (from the former low_batch_test.go, url_cache_test.go, and
// request_mutator_test.go)
// ============================================================================

// TestBuild_ReplayableReaderGetBody pins the 307/308 parity fix: the three
// concrete reader types net/http's NewRequest makes replayable
// (*strings.Reader, *bytes.Reader, *bytes.Buffer) now get GetBody here too —
// previously they fell into the generic io.Reader bucket and a bodied POST
// receiving 307/308 surfaced the 3xx unfollowed, a silent divergence from
// plain net/http for exactly the types the stdlib replays.
func TestBuild_ReplayableReaderGetBody(t *testing.T) {
	tests := []struct {
		name    string
		body    io.Reader
		wantGet bool
	}{
		{"*strings.Reader is replayable", strings.NewReader("payload"), true},
		{"*bytes.Reader is replayable", bytes.NewReader([]byte("payload")), true},
		{"*bytes.Buffer is replayable", bytes.NewBufferString("payload"), true},
		{"generic reader is not replayable", struct{ io.Reader }{strings.NewReader("payload")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := AcquireRequest()
			defer ReleaseRequest(req)
			req.SetMethod("POST")
			req.SetURL("https://example.com/upload")
			req.SetContext(context.Background())
			req.SetBody(tt.body)

			httpReq, err := newRequestProcessor(&Config{Timeout: 30 * time.Second, FollowRedirects: true}).Build(req)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			if tt.wantGet && httpReq.GetBody == nil {
				t.Fatal("net/http-replayable reader body must get GetBody for 307/308 hops")
			}
			if !tt.wantGet && httpReq.GetBody != nil {
				t.Fatal("generic io.Reader body must stay non-replayable")
			}
			if tt.wantGet {
				rc, err := httpReq.GetBody()
				if err != nil {
					t.Fatalf("GetBody: %v", err)
				}
				got, _ := io.ReadAll(rc)
				if string(got) != "payload" {
					t.Errorf("replayed body = %q, want %q", got, "payload")
				}
			}
		})
	}
}

// ============================================================================
// URL CACHE TESTS
//
// Consolidates every urlCache test into one file, in two sections:
//   - Get/SENSITIVE: the high-level cache API and the sensitive-URL
//     never-cached contract
//   - evictOldest: the entries FIFO and keys-slice compaction
// ============================================================================

// TestURLCache_SensitiveNotShared validates that URLs carrying sensitive
// query parameters are never shared through the cache: each lookup must
// return a parse of its own URL, never another URL's credentials-bearing
// entry, and no entry is retained for them. (The previous sanitized-key
// design merged ?token=A and ?token=B onto one entry and returned request
// A's token for request B — cross-request credential leakage.)
func TestURLCache_SensitiveNotShared(t *testing.T) {
	clearURLCache()

	// These URLs differ only in the sensitive "token" param — each lookup
	// must parse its own value.
	url1 := "https://api.example.com/data?token=secretA&page=1"
	url2 := "https://api.example.com/data?token=secretB&page=1"

	parsed1, err := globalURLCache.Get(url1)
	if err != nil {
		t.Fatalf("Failed to parse URL1: %v", err)
	}
	parsed2, err := globalURLCache.Get(url2)
	if err != nil {
		t.Fatalf("Failed to parse URL2: %v", err)
	}

	q1 := parsed1.Query()
	q2 := parsed2.Query()
	if q1.Get("token") != "secretA" {
		t.Errorf("URL1 token = %q, want %q", q1.Get("token"), "secretA")
	}
	if q2.Get("token") != "secretB" {
		t.Errorf("URL2 token = %q, want %q (its own value, never URL1's)", q2.Get("token"), "secretB")
	}

	// Credential-bearing URLs are cached nowhere.
	if getURLCacheSize() != 0 {
		t.Errorf("Expected 0 cache entries for sensitive URLs, got %d", getURLCacheSize())
	}

	// Userinfo URLs are sensitive too, and credentials stay stripped.
	u, err := globalURLCache.Get("https://user:pass@example.com/data")
	if err != nil {
		t.Fatalf("Failed to parse userinfo URL: %v", err)
	}
	if u.User != nil {
		t.Errorf("userinfo not stripped: %v", u.User)
	}
	if getURLCacheSize() != 0 {
		t.Errorf("userinfo URL must not be cached, got %d entries", getURLCacheSize())
	}

	// Fragment URLs carry credentials in OAuth implicit grants
	// (#access_token=…): the parse is returned but nothing is cached.
	frag, err := globalURLCache.Get("https://api.example.com/cb#access_token=eyJhbGc")
	if err != nil {
		t.Fatalf("Failed to parse fragment URL: %v", err)
	}
	if frag.Fragment != "access_token=eyJhbGc" {
		t.Errorf("fragment lost in parse: %q", frag.Fragment)
	}
	if getURLCacheSize() != 0 {
		t.Errorf("fragment URL must not be cached, got %d entries", getURLCacheSize())
	}

	// URLs with different non-sensitive params are cached separately
	url3 := "https://api.example.com/data?page=2"
	_, err = globalURLCache.Get(url3)
	if err != nil {
		t.Fatalf("Failed to parse URL3: %v", err)
	}
	if getURLCacheSize() != 1 {
		t.Errorf("Expected 1 cache entry after adding non-sensitive variant, got %d", getURLCacheSize())
	}
}

// TestURLCache_Get validates cache hit/miss and eviction behavior.
func TestURLCache_Get(t *testing.T) {
	clearURLCache()

	// Cache miss -> parse and store
	u, err := globalURLCache.Get("https://example.com/page1")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if u == nil {
		t.Fatal("Expected URL, got nil")
	}

	// Cache hit
	u2, err := globalURLCache.Get("https://example.com/page1")
	if err != nil {
		t.Fatalf("Unexpected error on cache hit: %v", err)
	}
	if u2.String() != u.String() {
		t.Errorf("Cache hit returned different URL: %s vs %s", u2.String(), u.String())
	}

	// Invalid URL
	_, err = globalURLCache.Get("://invalid")
	if err == nil {
		t.Error("Expected error for invalid URL")
	}

	clearURLCache()
}

// TestURLCache_BoundedGrowth verifies that a burst of unique URL variants
// cannot grow the cache beyond maxSize: FIFO eviction keeps entries bounded,
// and evicted URLs still resolve correctly afterwards (a post-eviction
// lookup simply re-parses — equivalent to a cache miss).
func TestURLCache_BoundedGrowth(t *testing.T) {
	cache := &urlCache{
		entries: make(map[string]*url.URL, 16),
		keys:    make([]string, 0, 16),
		maxSize: 64,
	}

	// Fill the cache with unique entries
	for i := 0; i < 64; i++ {
		urlStr := fmt.Sprintf("https://host%d.example.com/path", i)
		if _, err := cache.Get(urlStr); err != nil {
			t.Fatalf("Get(%q) failed: %v", urlStr, err)
		}
	}

	// Add many URL variants to stress eviction
	for i := 0; i < 2500; i++ {
		urlStr := fmt.Sprintf("https://host0.example.com/path?v=%d", i)
		if _, err := cache.Get(urlStr); err != nil {
			t.Fatalf("Get(%q) failed: %v", urlStr, err)
		}
	}

	cache.mu.RLock()
	entriesLen := len(cache.entries)
	cache.mu.RUnlock()

	if entriesLen > 64 {
		t.Errorf("entries grew to %d, expected max 64", entriesLen)
	}

	// Verify the cache still works correctly after heavy eviction: an evicted
	// URL re-parses and is re-cached.
	u, err := cache.Get("https://host0.example.com/path?v=42")
	if err != nil {
		t.Fatalf("Get after eviction failed: %v", err)
	}
	if u == nil {
		t.Fatal("expected non-nil URL after eviction")
	}
}

// TestURLCache_DuplicateLookupNoGrowth verifies that re-looking up the same
// URL never creates duplicate entries.
func TestURLCache_DuplicateLookupNoGrowth(t *testing.T) {
	cache := &urlCache{
		entries: make(map[string]*url.URL, 16),
		keys:    make([]string, 0, 16),
		maxSize: 64,
	}

	urlStr := "https://example.com/api/v1"
	for i := 0; i < 100; i++ {
		if _, err := cache.Get(urlStr); err != nil {
			t.Fatalf("Get failed on iteration %d: %v", i, err)
		}
	}

	cache.mu.RLock()
	entriesLen := len(cache.entries)
	cache.mu.RUnlock()

	if entriesLen != 1 {
		t.Errorf("expected 1 entry after 100 identical lookups, got %d", entriesLen)
	}
}

// TestURLCache_EvictOldest covers the entries FIFO eviction: when entries
// exceed maxSize the oldest key is dropped and the keys slice is advanced.
func TestURLCache_EvictOldest(t *testing.T) {
	oldest := &url.URL{Path: "/oldest"}
	newest := &url.URL{Path: "/newest"}
	c := &urlCache{
		entries: map[string]*url.URL{"k1": oldest, "k2": newest},
		keys:    []string{"k1", "k2"},
		maxSize: 1, // tiny so eviction triggers with two entries
	}

	c.evictOldest()

	if _, ok := c.entries["k1"]; ok {
		t.Error("oldest entry (k1) should be evicted")
	}
	if _, ok := c.entries["k2"]; !ok {
		t.Error("newest entry (k2) should be retained")
	}
	if len(c.keys) != 1 || c.keys[0] != "k2" {
		t.Errorf("keys slice should advance to [k2], got %v", c.keys)
	}

	// The keys-slice compaction branch: after eviction leaves a slice whose
	// capacity is more than double its length, the backing array is shrunk.
	big := &url.URL{Path: "/big"}
	c3 := &urlCache{
		entries: map[string]*url.URL{"k": big},
		keys:    append(make([]string, 0, 16), "k"), // cap 16 >> len 1
		maxSize: 1,
	}
	c3.evictOldest()
	if _, ok := c3.entries["k"]; ok {
		t.Error("entry should be evicted at maxSize")
	}
	if cap(c3.keys) > 2*len(c3.keys) {
		t.Errorf("keys backing array should be shrunk, cap=%d len=%d", cap(c3.keys), len(c3.keys))
	}
}

// TestRequest_MutatorAdapter covers the four interface-facing callback bridges
// on Request (OnRequestMutator/OnResponseMutator/SetOnRequestMutator/
// SetOnResponseMutator). These methods are the sole path through which the
// public facade installs callbacks without naming *engine.Request (see
// types.RequestCallbackSetter and public_options.go), so they were previously
// 0%-covered despite being part of the exported contract.
func TestRequest_MutatorAdapter(t *testing.T) {
	t.Run("OnRequestMutator nil when unset", func(t *testing.T) {
		r := &Request{}
		if got := r.OnRequestMutator(); got != nil {
			t.Error("OnRequestMutator = non-nil, want nil when no callback set")
		}
	})

	t.Run("OnRequestMutator adapts concrete callback", func(t *testing.T) {
		r := &Request{}
		var seen *Request
		r.SetOnRequest(func(req *Request) error {
			seen = req
			return nil
		})

		adapted := r.OnRequestMutator()
		if adapted == nil {
			t.Fatal("OnRequestMutator = nil, want adapter for set callback")
		}

		// The adapter narrows a types.RequestMutator back to *Request.
		if err := adapted(r); err != nil {
			t.Errorf("adapted callback returned error: %v", err)
		}
		if seen != r {
			t.Errorf("adapted callback saw %v, want %v", seen, r)
		}
	})

	t.Run("OnResponseMutator nil when unset", func(t *testing.T) {
		r := &Request{}
		if got := r.OnResponseMutator(); got != nil {
			t.Error("OnResponseMutator = non-nil, want nil when no callback set")
		}
	})

	t.Run("OnResponseMutator adapts concrete callback", func(t *testing.T) {
		r := &Request{}
		var seen *Response
		r.SetOnResponse(func(resp *Response) error {
			seen = resp
			return nil
		})

		adapted := r.OnResponseMutator()
		if adapted == nil {
			t.Fatal("OnResponseMutator = nil, want adapter for set callback")
		}

		resp := &Response{}
		if err := adapted(resp); err != nil {
			t.Errorf("adapted callback returned error: %v", err)
		}
		if seen != resp {
			t.Errorf("adapted callback saw %v, want %v", seen, resp)
		}
	})

	t.Run("SetOnRequestMutator installs and clears", func(t *testing.T) {
		r := &Request{}

		// Install via the interface-facing setter.
		var called bool
		r.SetOnRequestMutator(func(req types.RequestMutator) error {
			called = true
			return nil
		})
		if r.OnRequestMutator() == nil {
			t.Fatal("OnRequestMutator = nil after SetOnRequestMutator")
		}
		if err := r.OnRequestMutator()(r); err != nil {
			t.Errorf("installed callback returned error: %v", err)
		}
		if !called {
			t.Error("installed callback was not invoked")
		}

		// nil clears the callback (the public WithOnRequest wraps SetOnRequest
		// in a nil-guard, but the contract here is that nil clears).
		r.SetOnRequestMutator(nil)
		if r.OnRequestMutator() != nil {
			t.Error("OnRequestMutator should be nil after SetOnRequestMutator(nil)")
		}
	})

	t.Run("SetOnResponseMutator installs and clears", func(t *testing.T) {
		r := &Request{}

		var called bool
		r.SetOnResponseMutator(func(resp types.ResponseMutator) error {
			called = true
			return nil
		})
		if r.OnResponseMutator() == nil {
			t.Fatal("OnResponseMutator = nil after SetOnResponseMutator")
		}
		if err := r.OnResponseMutator()(&Response{}); err != nil {
			t.Errorf("installed callback returned error: %v", err)
		}
		if !called {
			t.Error("installed callback was not invoked")
		}

		r.SetOnResponseMutator(nil)
		if r.OnResponseMutator() != nil {
			t.Error("OnResponseMutator should be nil after SetOnResponseMutator(nil)")
		}
	})
}

// TestRebuildBufferedMultipart pins the lazy 307/308 replay helper for
// buffered multipart bodies: an unchanged FormData replays the SAME bytes
// with the SAME boundary, and a mutated form whose size drifted fails the
// replay (net/http carries the original Content-Length across the hop, so a
// size-mismatched body would corrupt the redirected request).
func TestRebuildBufferedMultipart(t *testing.T) {
	t.Parallel()

	fd := &types.FormData{
		Fields: map[string]string{"note": "hello"},
		Files: map[string]*types.FileData{
			"file": {Filename: "a.txt", Content: []byte("file-content")},
		},
	}

	// Serialize once via the production Build sink to obtain the reference
	// bytes and boundary.
	var ref bytes.Buffer
	first := true
	if err := writeBufferedMultipartParts(&ref, fd, "testboundary", &first); err != nil {
		t.Fatalf("writeBufferedMultipartParts: %v", err)
	}
	ref.WriteString("\r\n--testboundary--\r\n")
	wantLen := ref.Len()

	rc, err := rebuildBufferedMultipart(fd, "testboundary", wantLen)
	if err != nil {
		t.Fatalf("rebuildBufferedMultipart: %v", err)
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read replay: %v", err)
	}
	_ = rc.Close() // recycles the pooled buffer
	if !bytes.Equal(got, ref.Bytes()) {
		t.Errorf("replay bytes differ for unchanged FormData:\n got: %q\nwant: %q", got, ref.Bytes())
	}

	// Mutating the form changes its size; the replay must fail instead of
	// sending a body that no longer matches the original Content-Length.
	fd.Fields["note"] = "hello-mutated-and-longer"
	if rc, err := rebuildBufferedMultipart(fd, "testboundary", wantLen); err == nil {
		_ = rc.Close()
		t.Fatal("expected length-guard error for mutated FormData, got nil")
	}
}

// TestRebuildJSONBody pins the lazy 307/308 replay helper for JSON bodies:
// an unchanged value re-encodes byte-identically (trailing newline trimmed,
// matching Build), and a value whose encoding length drifted fails the
// replay instead of corrupting the redirected request's Content-Length.
func TestRebuildJSONBody(t *testing.T) {
	t.Parallel()

	v := map[string]any{"k": "value", "n": 42}
	var ref bytes.Buffer
	if err := json.NewEncoder(&ref).Encode(v); err != nil {
		t.Fatalf("reference encode: %v", err)
	}
	refBytes := ref.Bytes()
	if b := refBytes; len(b) > 0 && b[len(b)-1] == '\n' {
		refBytes = b[:len(b)-1]
	}
	wantLen := len(refBytes)

	rc, err := rebuildJSONBody(v, wantLen)
	if err != nil {
		t.Fatalf("rebuildJSONBody: %v", err)
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read replay: %v", err)
	}
	_ = rc.Close()
	if !bytes.Equal(got, refBytes) {
		t.Errorf("replay bytes differ for unchanged value:\n got: %s\nwant: %s", got, refBytes)
	}

	if rc, err := rebuildJSONBody(map[string]any{"k": "a-much-longer-value"}, wantLen); err == nil {
		_ = rc.Close()
		t.Fatal("expected length-guard error for size-drifted value, got nil")
	}
}
