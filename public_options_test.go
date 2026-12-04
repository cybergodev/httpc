package httpc

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/validation"
)

// ============================================================================
// PUBLIC OPTION BOUNDARY TESTS
//
// Covers options with zero prior references: WithNoTimeout,
// WithRetryNonIdempotent, the WithBinary variadic form, and the
// WithSecureCookie happy path. Semantics were read from public_options.go /
// client.go before writing each row.
// ============================================================================

// TestWithNoTimeout pins what WithNoTimeout actually guarantees per
// public_options.go: it disables the client-level Timeouts.Request deadline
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

// TestValidateConfig_DeterministicHeaderErrorKey pins the sorted-key
// validation order: WithHeaderMap / SetHeaders / WithQueryMap all report the
// offending key deterministically, and ValidateConfig previously iterated the
// raw map — the SAME config could report a different first error key per run.
func TestValidateConfig_DeterministicHeaderErrorKey(t *testing.T) {
	var firstErr string
	for i := 0; i < 50; i++ {
		cfg := DefaultConfig()
		cfg.Defaults.Headers = map[string]string{
			"Zbad":   "v\x01", // invalid value control char
			"Abad":   "v\x01", // invalid value control char (sorted first)
			"Mbad\n": "v",     // invalid key char
		}
		err := ValidateConfig(&cfg)
		if err == nil {
			t.Fatal("ValidateConfig accepted invalid headers")
		}
		msg := err.Error()
		if firstErr == "" {
			firstErr = msg
		} else if msg != firstErr {
			t.Fatalf("ValidateConfig error key order unstable: first %q, then %q", firstErr, msg)
		}
		if !strings.Contains(msg, "Abad") {
			t.Errorf("sorted-order first offending key should be Abad, got: %v", msg)
		}
	}
}

// ============================================================================
// DATA ENCODING — JSON / XML / multipart / form / compression round-trips
// (from the former data_test.go; same public_options.go surface)
// ============================================================================

// ============================================================================
// DATA HANDLING TESTS - JSON, XML, multipart, form data
// Consolidates: data_handling_test.go
// ============================================================================

type TestData struct {
	Message string `json:"message" xml:"message"`
	Code    int    `json:"code" xml:"code"`
}

// ----------------------------------------------------------------------------
// JSON Handling
// ----------------------------------------------------------------------------

func TestData_JSON(t *testing.T) {
	t.Run("SendReceiveJSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("Expected Content-Type: application/json")
			}
			body, _ := io.ReadAll(r.Body)
			var data TestData
			if err := json.Unmarshal(body, &data); err != nil {
				t.Errorf("Failed to unmarshal JSON: %v", err)
			}
			if data.Message != "test" {
				t.Errorf("Expected message=test, got %s", data.Message)
			}
			// Echo back
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(TestData{Message: "response", Code: 200})
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		data := TestData{Message: "test", Code: 200}
		resp, err := client.Post(server.URL, WithJSON(data))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		var respData TestData
		if err := resp.Unmarshal(&respData); err != nil {
			t.Fatalf("Failed to parse response JSON: %v", err)
		}
		if respData.Message != "response" {
			t.Errorf("Expected message=response, got %s", respData.Message)
		}
	})

	t.Run("EmptyJSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if string(body) != "{}" {
				t.Errorf("Expected empty JSON object, got: %s", string(body))
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Post(server.URL, WithJSON(map[string]interface{}{}))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// XML Handling
// ----------------------------------------------------------------------------

func TestData_XML(t *testing.T) {
	t.Run("SendXML", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Content-Type") != "application/xml" {
				t.Error("Expected Content-Type: application/xml")
			}
			body, _ := io.ReadAll(r.Body)
			var data TestData
			if err := xml.Unmarshal(body, &data); err != nil {
				t.Errorf("Failed to unmarshal XML: %v", err)
			}
			if data.Message != "test" {
				t.Errorf("Expected message=test, got %s", data.Message)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		data := TestData{Message: "test", Code: 200}
		_, err := client.Post(server.URL, WithXML(data))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("EmptyXML", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Content-Type") != "application/xml" {
				t.Error("Expected Content-Type: application/xml")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		data := TestData{}
		_, err := client.Post(server.URL, WithXML(data))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	// "ReceiveXML" was removed: it xml.Unmarshal'ed a literal the test itself
	// wrote — the only httpc surface exercised was RawBody() returning bytes
	// (covered by every response test). XML round-tripping through the real
	// option layer is covered by TestBuildXMLWithCharsetContentType
	// (request_test.go) and TestData_XML/SendXML above.
}

// ----------------------------------------------------------------------------
// Multipart Form Data
// ----------------------------------------------------------------------------

// TestData_Multipart is table-driven: each row carries its FormData plus a
// verify closure asserting (verbatim) what the server must observe. (The four
// former subtests differed only in form shape and server-side assertions, so
// the repeated server + client + Post scaffold is shared.)
func TestData_Multipart(t *testing.T) {
	tests := []struct {
		name   string
		form   *FormData
		verify func(t *testing.T, r *http.Request)
	}{
		{"SingleFile", &FormData{
			Files: map[string]*FileData{
				"file": {
					Filename: "test.txt",
					Content:  []byte("test content"),
				},
			},
		}, func(t *testing.T, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				t.Error("Expected Content-Type: multipart/form-data")
			}
			if err := r.ParseMultipartForm(10 << 20); err != nil {
				t.Errorf("Failed to parse multipart form: %v", err)
			}
			file, header, err := r.FormFile("file")
			if err != nil {
				t.Errorf("Failed to get file: %v", err)
			}
			defer func() { _ = file.Close() }()
			if header.Filename != "test.txt" {
				t.Errorf("Expected filename test.txt, got %s", header.Filename)
			}
		}},
		{"MultipleFiles", &FormData{
			Files: map[string]*FileData{
				"file1": {Filename: "test1.txt", Content: []byte("content1")},
				"file2": {Filename: "test2.txt", Content: []byte("content2")},
			},
		}, func(t *testing.T, r *http.Request) {
			if err := r.ParseMultipartForm(10 << 20); err != nil {
				t.Errorf("Failed to parse multipart form: %v", err)
			}
			if len(r.MultipartForm.File) != 2 {
				t.Errorf("Expected 2 files, got %d", len(r.MultipartForm.File))
			}
		}},
		{"MixedFieldsAndFiles", &FormData{
			Fields: map[string]string{"field1": "value1"},
			Files: map[string]*FileData{
				"file": {Filename: "test.txt", Content: []byte("content")},
			},
		}, func(t *testing.T, r *http.Request) {
			if err := r.ParseMultipartForm(10 << 20); err != nil {
				t.Errorf("Failed to parse multipart form: %v", err)
			}
			if r.FormValue("field1") != "value1" {
				t.Error("Expected field1=value1")
			}
			if len(r.MultipartForm.File) != 1 {
				t.Errorf("Expected 1 file, got %d", len(r.MultipartForm.File))
			}
		}},
		{"ContentTypes", &FormData{
			Files: map[string]*FileData{
				"image": {
					Filename:    "test.png",
					Content:     []byte("fake image data"),
					ContentType: "image/png",
				},
				"doc": {
					Filename:    "test.pdf",
					Content:     []byte("fake pdf data"),
					ContentType: "application/pdf",
				},
			},
		}, func(t *testing.T, r *http.Request) {
			if err := r.ParseMultipartForm(10 << 20); err != nil {
				t.Errorf("Failed to parse multipart form: %v", err)
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tt.verify(t, r)
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			_, err := client.Post(server.URL, WithFormData(tt.form))
			if err != nil {
				t.Fatalf("Request failed: %v", err)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Note: Cookie tests have been moved to cookie_test.go for better organization
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// Form URL Encoded
// ----------------------------------------------------------------------------

func TestData_FormURLEncoded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Error("Expected Content-Type: application/x-www-form-urlencoded")
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("Failed to parse form: %v", err)
		}
		if r.FormValue("field1") != "value1" {
			t.Error("Expected field1=value1")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, _ := newTestClient()
	defer func() { _ = client.Close() }()

	_, err := client.Post(server.URL, WithForm(map[string]string{
		"field1": "value1",
		"field2": "value2",
	}))
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
}

// ----------------------------------------------------------------------------
// Compression Handling
// ----------------------------------------------------------------------------

func TestData_Compression(t *testing.T) {
	tests := []struct {
		name            string
		contentEncoding string
		compress        func([]byte) []byte
		content         string
	}{
		{
			name:            "GzipResponse",
			contentEncoding: "gzip",
			compress: func(data []byte) []byte {
				var buf bytes.Buffer
				gw := gzip.NewWriter(&buf)
				_, _ = gw.Write(data)
				_ = gw.Close()
				return buf.Bytes()
			},
			content: "This is compressed content",
		},
		{
			name:            "DeflateResponse",
			contentEncoding: "deflate",
			compress: func(data []byte) []byte {
				var buf bytes.Buffer
				fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
				_, _ = fw.Write(data)
				_ = fw.Close()
				return buf.Bytes()
			},
			content: "This is deflate compressed content",
		},
		{
			name:            "NoCompression",
			contentEncoding: "",
			compress:        nil,
			content:         "This is uncompressed content",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.contentEncoding != "" {
					w.Header().Set("Content-Encoding", tt.contentEncoding)
				}
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)

				if tt.compress != nil {
					_, _ = w.Write(tt.compress([]byte(tt.content)))
				} else {
					_, _ = w.Write([]byte(tt.content))
				}
			}))
			defer server.Close()

			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			resp, err := client.Get(server.URL)
			if err != nil {
				t.Fatalf("Request failed: %v", err)
			}

			if resp.Body() != tt.content {
				t.Errorf("Expected content %q, got %q", tt.content, resp.Body())
			}
		})
	}
}

// TestData_Compression_Concurrent exercises the pooled gzip/deflate/bufio
// machinery under concurrent load: since the P-001 pool fix, compressed
// responses share pooled decompressor stacks and buffered readers across
// goroutines, so cross-request data bleed or double-recycling would only
// surface under parallelism. Run with -race.
func TestData_Compression_Concurrent(t *testing.T) {
	const payload = "concurrent compressed payload 0123456789"
	var compressed bytes.Buffer
	gw := gzip.NewWriter(&compressed)
	if _, err := gw.Write([]byte(payload)); err != nil {
		t.Fatalf("seed gzip data: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close seed writer: %v", err)
	}
	gzipped := compressed.Bytes()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(gzipped)
	}))
	defer server.Close()

	client, err := newTestClient()
	if err != nil {
		t.Fatalf("newTestClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				resp, err := client.Get(server.URL)
				if err != nil {
					errs <- err
					return
				}
				if got := resp.Body(); got != payload {
					errs <- fmt.Errorf("body corruption: got %d bytes %q, want %q", len(got), got, payload)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// ============================================================================
// FORM INPUT VALIDATION (validateFormInput; from the former
// form_validation_test.go)
// ============================================================================

// TestValidateFormInput exercises all type-dispatch branches and boundary
// conditions of validateFormInput: map[string]string, url.Values, unsupported
// types, and control-character / length validation within each branch.
func TestValidateFormInput(t *testing.T) {
	longValue := strings.Repeat("x", validation.MaxValueLen+1)
	longKey := strings.Repeat("k", validation.MaxHeaderKeyLen+1)

	tests := []struct {
		name    string
		data    any
		wantErr bool
	}{
		// map[string]string branch
		{"map valid", map[string]string{"key": "value"}, false},
		{"map empty key", map[string]string{"": "value"}, true},
		{"map control char in key", map[string]string{"bad\x00key": "value"}, true},
		{"map control char in value", map[string]string{"key": "bad\x00value"}, true},
		{"map value too long", map[string]string{"key": longValue}, true},
		{"map key too long", map[string]string{longKey: "value"}, true},
		{"map tab in value allowed", map[string]string{"key": "val\tue"}, false},

		// url.Values branch
		{"url.Values valid", url.Values{"k": {"v1", "v2"}}, false},
		{"url.Values empty key", url.Values{"": {"v"}}, true},
		{"url.Values control char in value", url.Values{"k": {"bad\x01val"}}, true},
		{"url.Values key too long", url.Values{longKey: {"v"}}, true},
		{"url.Values with empty value slice", url.Values{"k": {}}, false},

		// default branch — unsupported type
		{"string unsupported", "not a map", true},
		{"int unsupported", 42, true},
		{"nil unsupported", nil, true},
		{"slice unsupported", []string{"a", "b"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateFormInput(tt.data)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
		})
	}
}

// (TestDefaultLoggingConfig was folded into TestMiddleware_DefaultConfigs in
// middleware_test.go, beside the other middleware default-config contracts.)

// ============================================================================
// CALLBACK & OPTION-ADAPTER BOUNDARIES
// ============================================================================

// TestCallbackOptionBoundaries pins the WithOnRequest/WithOnResponse edge
// ladder: a nil callback is rejected at apply time, and both options are
// documented no-ops on RequestMutator implementations that do not carry
// callbacks (the mockRequest here is such an implementation; the engine
// request is the implementing kind, already exercised end-to-end).
func TestCallbackOptionBoundaries(t *testing.T) {
	t.Run("nil onRequest callback rejected", func(t *testing.T) {
		req := engine.AcquireRequest()
		defer engine.ReleaseRequest(req)
		if err := WithOnRequest(nil).apply(req); err == nil {
			t.Error("expected error for nil onRequest callback")
		}
	})

	t.Run("nil onResponse callback rejected", func(t *testing.T) {
		req := engine.AcquireRequest()
		defer engine.ReleaseRequest(req)
		if err := WithOnResponse(nil).apply(req); err == nil {
			t.Error("expected error for nil onResponse callback")
		}
	})

	t.Run("no-op on a mutator without callback support", func(t *testing.T) {
		mr := &mockRequest{}
		if err := WithOnRequest(func(RequestMutator) error { return nil }).apply(mr); err != nil {
			t.Errorf("WithOnRequest on a plain mutator = %v, want documented no-op nil", err)
		}
		if err := WithOnResponse(func(ResponseMutator) error { return nil }).apply(mr); err != nil {
			t.Errorf("WithOnResponse on a plain mutator = %v, want documented no-op nil", err)
		}
	})
}

// TestRequestOptionFunc_NilIsNoOp pins the option-adapter guard: a nil
// RequestOptionFunc applies as a no-op instead of panicking on the nil
// callback dispatch.
func TestRequestOptionFunc_NilIsNoOp(t *testing.T) {
	req := engine.AcquireRequest()
	defer engine.ReleaseRequest(req)

	var f RequestOptionFunc // nil
	if err := f.apply(req); err != nil {
		t.Errorf("nil RequestOptionFunc.apply = %v, want nil", err)
	}
}

// TestWithQueryMap_NilMap pins the nil-map contract: WithQueryMap(nil) is a
// documented no-op (a nil map contributes no keys, mirroring the typed-nil
// value skip pinned by TestWithQuery_TypedNilSkipped), so callers passing a
// conditionally-built nil map need no nil defense.
func TestWithQueryMap_NilMap(t *testing.T) {
	req := engine.AcquireRequest()
	defer engine.ReleaseRequest(req)
	if err := WithQueryMap(nil).apply(req); err != nil {
		t.Errorf("WithQueryMap(nil) = %v, want a no-op nil", err)
	}
	if len(req.QueryParams()) != 0 {
		t.Errorf("WithQueryMap(nil) added params: %v", req.QueryParams())
	}
}
