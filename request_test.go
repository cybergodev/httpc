package httpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/validation"
)

// ============================================================================
// REQUEST TESTS - Headers, cookies, query params, body, options
// Consolidates: options_test.go, cookie_*.go, request_headers_test.go
// ============================================================================

// ----------------------------------------------------------------------------
// Headers
// ----------------------------------------------------------------------------

func TestRequest_Headers(t *testing.T) {
	t.Run("SingleHeaders", func(t *testing.T) {
		// (Former "AcceptJSON"/"AcceptXML" rows removed: they invoked the same
		// WithHeader func value with a different key/value — no distinct code
		// path; any single-header send covers the option.)
		var gotVal string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotVal = r.Header.Get("X-Custom-Header")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithHeader("X-Custom-Header", "custom-value"))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
		if gotVal != "custom-value" {
			t.Errorf("Expected X-Custom-Header custom-value, got %s", gotVal)
		}
	})
	t.Run("WithHeaderMap", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Header-1") != "value1" {
				t.Error("Expected X-Header-1: value1")
			}
			if r.Header.Get("X-Header-2") != "value2" {
				t.Error("Expected X-Header-2: value2")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithHeaderMap(map[string]string{
			"X-Header-1": "value1",
			"X-Header-2": "value2",
		}))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithUserAgent", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("User-Agent") != "custom-agent/1.0" {
				t.Errorf("Expected User-Agent: custom-agent/1.0, got %s", r.Header.Get("User-Agent"))
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithUserAgent("custom-agent/1.0"))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("RequestHeadersInspection", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		resp, err := client.Get(server.URL,
			WithHeader("X-Custom", "test-value"),
			WithHeader("X-Another", "another-value"),
		)
		if err != nil {
			t.Fatal(err)
		}

		if resp.Request == nil || resp.Request.Headers == nil {
			t.Fatal("Request headers not captured")
		}
		if resp.Request.Headers.Get("X-Custom") != "test-value" {
			t.Error("X-Custom header not captured correctly")
		}
		if resp.Request.Headers.Get("X-Another") != "another-value" {
			t.Error("X-Another header not captured correctly")
		}
	})
}

// ----------------------------------------------------------------------------
// Authentication
// ----------------------------------------------------------------------------

func TestRequest_Authentication(t *testing.T) {
	t.Run("WithBasicAuth", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			username, password, ok := r.BasicAuth()
			if !ok || username != "user" || password != "pass" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		resp, err := client.Get(server.URL, WithBasicAuth("user", "pass"))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
		if resp.StatusCode() != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode())
		}
	})

	// The auth/validation rejection cases (empty username/bearer token, empty
	// and control-char header keys) are pinned at the apply layer by
	// TestOptions_ErrorPaths; this test keeps only the wire round trips.

	t.Run("WithBearerToken", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth != "Bearer test-token-123" {
				t.Errorf("Expected Bearer token, got %s", auth)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithBearerToken("test-token-123"))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// Query Parameters
// ----------------------------------------------------------------------------

func TestRequest_QueryParameters(t *testing.T) {
	t.Run("WithQueryMap", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("key1") != "value1" {
				t.Error("Expected key1=value1")
			}
			if r.URL.Query().Get("key2") != "value2" {
				t.Error("Expected key2=value2")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		params := map[string]any{
			"key1": "value1",
			"key2": "value2",
		}
		_, err := client.Get(server.URL, WithQueryMap(params))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithQuery", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("search") != "test query" {
				t.Error("Expected search=test query")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithQuery("search", "test query"))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	// WithQueryValues carries repeated keys ("tag=a&tag=b") that the
	// single-valued WithQuery map cannot express; it merges with WithQuery
	// entries and validates like WithQuery (key charset, per-element length).
	t.Run("WithQueryValues", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.RawQuery; got != "key1=value1&tag=a&tag=b" {
				t.Errorf("RawQuery = %q, want key1=value1&tag=a&tag=b", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL,
			WithQuery("key1", "value1"),
			WithQueryValues(url.Values{"tag": []string{"a", "b"}}),
		)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	// Same-key merge: an existing WithQuery value comes first, then the
	// WithQueryValues elements — all FLAT. The earlier merge implementation
	// appended the []string as ONE []any element, and the wire path then
	// rendered it through %v as a literal "[b c]" value.
	t.Run("WithQueryValuesMergeWithExistingKey", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.RawQuery; got != "tag=a&tag=b&tag=c" {
				t.Errorf("RawQuery = %q, want tag=a&tag=b&tag=c", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL,
			WithQuery("tag", "a"),
			WithQueryValues(url.Values{"tag": []string{"b", "c"}}),
		)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	// Repeated WithQueryValues on the same key flattens across calls.
	t.Run("WithQueryValuesRepeatedSameKey", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.RawQuery; got != "tag=1&tag=2&tag=3&tag=4" {
				t.Errorf("RawQuery = %q, want tag=1&tag=2&tag=3&tag=4", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL,
			WithQueryValues(url.Values{"tag": []string{"1", "2"}}),
			WithQueryValues(url.Values{"tag": []string{"3", "4"}}),
		)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithQueryValuesValidation", func(t *testing.T) {
		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		if _, err := client.Get("http://127.0.0.1:1", WithQueryValues(url.Values{"": []string{"x"}})); err == nil {
			t.Error("expected error for empty query key, got nil")
		}
		if _, err := client.Get("http://127.0.0.1:1", WithQueryValues(url.Values{"k": []string{strings.Repeat("x", validation.MaxValueLen+1)}})); err == nil {
			t.Error("expected error for over-long query value, got nil")
		}
	})

	t.Run("WithQueryMap nil", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithQueryMap(nil))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithQueryMap empty", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithQueryMap(map[string]any{}))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})

	t.Run("WithQuery nil value", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithQuery("key", nil))
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// WithBody - Auto-detection and explicit body kinds
// ----------------------------------------------------------------------------

func TestRequest_WithBody(t *testing.T) {
	t.Parallel()

	type TestData struct {
		Message string `json:"message" xml:"message"`
		Code    int    `json:"code" xml:"code"`
	}

	// untaggedRaw is used for the AutoDetect_UntaggedStruct test case.
	type untaggedRaw struct {
		Name string
		Age  int
	}

	// bodyOption returns the RequestOption for each test case. This helper
	// is needed because the table cannot store variadic BodyKind arguments
	// directly alongside interface{} bodies without losing type information.
	bodyOption := func(body interface{}, kinds []BodyKind) RequestOption {
		switch len(kinds) {
		case 0:
			return WithBody(body)
		case 1:
			return WithBody(body, kinds[0])
		default:
			return WithBody(body, kinds[0])
		}
	}

	tests := []struct {
		name         string
		body         interface{}
		kinds        []BodyKind // empty = auto-detect; 1 element = explicit kind
		needsServer  bool       // true = spin up httptest.Server and check Content-Type
		expectedType string     // exact Content-Type expected (used when usePrefix=false)
		usePrefix    bool       // true = check strings.HasPrefix instead of exact match
		expectError  bool       // true = expect non-nil error, no server needed
	}{
		// --- Auto-detect cases ---
		{
			name:         "AutoDetect_JSON",
			body:         TestData{Message: "test", Code: 200},
			needsServer:  true,
			expectedType: "application/json",
		},
		{
			name:         "AutoDetect_String",
			body:         "plain text body",
			needsServer:  true,
			expectedType: "text/plain; charset=utf-8",
		},
		{
			name:         "AutoDetect_ByteArray",
			body:         []byte("binary data"),
			needsServer:  true,
			expectedType: "application/octet-stream",
		},
		{
			name:         "AutoDetect_FormMap",
			body:         map[string]string{"key": "value"},
			needsServer:  true,
			expectedType: "application/x-www-form-urlencoded",
		},
		{
			name:         "AutoDetect_FormData",
			body:         &FormData{Fields: map[string]string{"field1": "value1"}},
			needsServer:  true,
			expectedType: "multipart/form-data",
			usePrefix:    true,
		},
		{
			name:         "AutoDetect_Reader",
			body:         strings.NewReader("reader content"),
			needsServer:  true,
			expectedType: "", // io.Reader should NOT set Content-Type
		},
		{
			name:         "AutoDetect_UntaggedStruct",
			body:         untaggedRaw{Name: "test", Age: 30},
			needsServer:  true,
			expectedType: "application/json",
		},

		// --- Explicit body-kind cases ---
		{
			name:         "Explicit_JSON",
			body:         "string as json",
			kinds:        []BodyKind{BodyJSON},
			needsServer:  true,
			expectedType: "application/json",
		},
		{
			name:         "Explicit_XML",
			body:         TestData{Message: "test", Code: 200},
			kinds:        []BodyKind{BodyXML},
			needsServer:  true,
			expectedType: "application/xml",
		},
		{
			name:         "Explicit_Form",
			body:         map[string]string{"key": "value"},
			kinds:        []BodyKind{BodyForm},
			needsServer:  true,
			expectedType: "application/x-www-form-urlencoded",
		},
		{
			name:         "Explicit_Binary",
			body:         []byte("binary"),
			kinds:        []BodyKind{BodyBinary},
			needsServer:  true,
			expectedType: "application/octet-stream",
		},
		{
			name:         "Explicit_Multipart",
			body:         &FormData{Fields: map[string]string{"field1": "value1"}},
			kinds:        []BodyKind{BodyMultipart},
			needsServer:  true,
			expectedType: "multipart/form-data",
			usePrefix:    true,
		},

		// --- Error cases (no server needed) ---
		{
			name:        "Error_NilBody",
			body:        nil,
			expectError: true,
		},
		{
			name:        "Error_FormWrongType",
			body:        "not a map",
			kinds:       []BodyKind{BodyForm},
			expectError: true,
		},
		{
			name:        "Error_BinaryWrongType",
			body:        123,
			kinds:       []BodyKind{BodyBinary},
			expectError: true,
		},
		{
			name:        "Error_MultipartWrongType",
			body:        map[string]string{"key": "value"},
			kinds:       []BodyKind{BodyMultipart},
			expectError: true,
		},
		{
			name:        "AutoDetect_NilByteArray",
			body:        []byte(nil),
			expectError: true,
		},
		{
			name:        "AutoDetect_NilFormData",
			body:        (*FormData)(nil),
			expectError: true,
		},
		{
			name:        "AutoDetect_NilFormMap",
			body:        map[string]string(nil),
			expectError: true,
		},
		// xml.Marshal cannot serialize a channel: the request must fail at
		// body-build time instead of sending a partial body.
		{
			name:        "Error_XMLUnmarshalable",
			body:        make(chan int),
			kinds:       []BodyKind{BodyXML},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			opt := bodyOption(tt.body, tt.kinds)

			if tt.needsServer {
				expectedType := tt.expectedType
				usePrefix := tt.usePrefix

				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got := r.Header.Get("Content-Type")
					if usePrefix {
						if !strings.HasPrefix(got, expectedType) {
							t.Errorf("Expected Content-Type prefix %q, got %q", expectedType, got)
						}
					} else {
						if got != expectedType {
							t.Errorf("Expected Content-Type %q, got %q", expectedType, got)
						}
					}
					w.WriteHeader(http.StatusOK)
				}))
				defer server.Close()

				_, err := client.Post(server.URL, opt)
				if err != nil {
					t.Fatalf("Request failed: %v", err)
				}
			} else {
				// Error-only cases: no server needed
				_, err := client.Post("http://example.com", opt)
				if tt.expectError && err == nil {
					t.Error("Expected error but got nil")
				}
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Timeout & Retry Options
// ----------------------------------------------------------------------------

// TestRequest_TimeoutAndRetry was moved to retry_test.go as
// TestRetry_PerRequestMaxRetriesOption — retry behavior belongs with the
// other retry tests; only the knob is option-layer.

// ----------------------------------------------------------------------------
// Combined Options
// ----------------------------------------------------------------------------

func TestRequest_CombinedOptions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify all options applied
		if r.Header.Get("X-Custom") != "value" {
			t.Error("Header not set")
		}
		if r.URL.Query().Get("param") != "test" {
			t.Error("Query param not set")
		}
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "abc123" {
			t.Error("Cookie not set")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, _ := newTestClient()
	defer func() { _ = client.Close() }()

	_, err := client.Get(server.URL,
		WithHeader("X-Custom", "value"),
		WithQuery("param", "test"),
		WithCookies([]http.Cookie{{Name: "session", Value: "abc123"}}),
	)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
}

// ----------------------------------------------------------------------------
// WithFile
// ----------------------------------------------------------------------------

func TestWithFile(t *testing.T) {
	t.Parallel()

	t.Run("empty field name", func(t *testing.T) {
		opt := WithFile("", "test.txt", []byte("data"))
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for empty field name")
		}
	})

	t.Run("empty filename", func(t *testing.T) {
		opt := WithFile("file", "", []byte("data"))
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for empty filename")
		}
	})

	t.Run("path traversal rejected", func(t *testing.T) {
		// Filename with path traversal should be rejected by validation
		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Post("http://example.com", WithFile("file", "../etc/passwd", []byte("data")))
		if err == nil {
			t.Error("expected error for path traversal filename")
		}
	})

	t.Run("success", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				t.Error("expected multipart content type")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Post(server.URL, WithFile("upload", "test.txt", []byte("file content")))
		if err != nil {
			t.Fatalf("WithFile failed: %v", err)
		}
	})

	t.Run("oversize filename rejected at the option layer", func(t *testing.T) {
		// WithFile validates via ValidateFieldName, whose limit is
		// validation.MaxFilenameLen.
		long := strings.Repeat("f", validation.MaxFilenameLen+1)
		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Post("http://example.com", WithFile("file", long, []byte("data")))
		if err == nil {
			t.Errorf("expected error for %d-char filename (max %d)", len(long), validation.MaxFilenameLen)
		}
	})

	t.Run("oversize filename rejected at the multipart encoding layer", func(t *testing.T) {
		// A FormData built directly (not via WithFile) bypasses the option
		// check; the encoder's own ValidateMultipartToken must reject it
		// before any bytes hit the wire.
		long := strings.Repeat("f", validation.MaxFilenameLen+1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("server must not receive an oversize multipart filename")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Post(server.URL, WithFormData(&FormData{
			Files: map[string]*FileData{
				"file": {Filename: long, Content: []byte("data")},
			},
		}))
		if err == nil {
			t.Error("expected error for oversize filename in direct FormData")
		}
	})
}

// TestWithForm_Variants covers the form-body entry points beyond the nil
// guard (TestOptions_ErrorPaths/WithForm nil data): an empty map is a valid
// empty body, url.Values encode via WithBody(BodyForm), and control
// characters in keys or values are rejected.
func TestWithForm_Variants(t *testing.T) {
	t.Run("empty map sends an empty form body", func(t *testing.T) {
		var gotBody string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			gotBody = string(body)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		if _, err := client.Post(server.URL, WithForm(map[string]string{})); err != nil {
			t.Fatalf("Post with empty form map failed: %v", err)
		}
		if gotBody != "" {
			t.Errorf("empty form map produced body %q, want empty", gotBody)
		}
	})

	t.Run("url.Values accepted via WithBody(BodyForm)", func(t *testing.T) {
		var gotBody string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
				t.Errorf("Content-Type = %q, want form-urlencoded", ct)
			}
			body, _ := io.ReadAll(r.Body)
			gotBody = string(body)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		values := url.Values{"multi": {"a", "b"}, "k": {"v"}}
		if _, err := client.Post(server.URL, WithBody(values, BodyForm)); err != nil {
			t.Fatalf("Post with url.Values form failed: %v", err)
		}
		// url.Values.Encode sorts keys: "k=v&multi=a&multi=b".
		if want := values.Encode(); gotBody != want {
			t.Errorf("form body = %q, want %q", gotBody, want)
		}
	})

	t.Run("control character in value rejected", func(t *testing.T) {
		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Post("http://example.com", WithForm(map[string]string{"k": "bad\x00value"}))
		if err == nil {
			t.Error("expected error for control character in form value")
		}
	})
}

// ----------------------------------------------------------------------------
// WithContext
// ----------------------------------------------------------------------------

func TestWithContext(t *testing.T) {
	t.Parallel()

	t.Run("nil context error", func(t *testing.T) {
		var nilCtx context.Context // intentionally nil: exercises the guard
		opt := WithContext(nilCtx)
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for nil context")
		}
	})

	t.Run("valid context", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		ctx := context.Background()
		_, err := client.Get(server.URL, WithContext(ctx))
		if err != nil {
			t.Fatalf("Request with context failed: %v", err)
		}
	})

	t.Run("option context replaces the ctx parameter", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		// ctxParam is cancelled up front: if it won, the request fails
		// immediately. The option's context must replace it (last write wins).
		ctxParam, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := client.Request(ctxParam, "GET", server.URL, WithContext(context.Background()))
		if err != nil {
			t.Fatalf("WithContext should replace the cancelled ctx parameter, got error: %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// WithSecureCookie
// ----------------------------------------------------------------------------

func TestWithSecureCookie(t *testing.T) {
	t.Parallel()

	t.Run("nil config", func(t *testing.T) {
		opt := WithSecureCookie(nil)
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for nil config")
		}
	})

	t.Run("insecure cookie rejected", func(t *testing.T) {
		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		securityConfig := &validation.CookieSecurityConfig{
			RequireSecure: true,
		}

		_, err := client.Get("http://example.com",
			WithCookies([]http.Cookie{{Name: "test", Value: "val"}}),
			WithSecureCookie(securityConfig),
		)
		if err == nil {
			t.Error("expected error for insecure cookie with strict config")
		}
	})
}

// ----------------------------------------------------------------------------
// WithTimeout Boundaries
// ----------------------------------------------------------------------------

func TestWithTimeout_Boundaries(t *testing.T) {
	t.Parallel()

	t.Run("negative timeout", func(t *testing.T) {
		opt := WithTimeout(-1 * time.Second)
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for negative timeout")
		}
	})

	t.Run("zero timeout", func(t *testing.T) {
		// Zero is rejected (M5): the engine reads it as "not set", so the
		// request would silently fall back to the client default timeout.
		// WithNoTimeout is the supported way to disable the timeout.
		opt := WithTimeout(0)
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for zero timeout")
		}
	})

	t.Run("exceeds max timeout", func(t *testing.T) {
		opt := WithTimeout(31 * time.Minute)
		err := opt.apply(nil)
		if err == nil {
			t.Error("expected error for exceeding max timeout")
		}
	})

	t.Run("valid timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		_, err := client.Get(server.URL, WithTimeout(5*time.Second))
		if err != nil {
			t.Fatalf("valid timeout should work: %v", err)
		}
	})
}

// TestWithCookieConstructors_NeverReturnNil pins the no-op contract: empty
// cookie inputs return a no-op option rather than nil, so callers storing or
// forwarding the result never need nil defenses.
func TestWithCookieConstructors_NeverReturnNil(t *testing.T) {
	t.Parallel()

	for name, opt := range map[string]RequestOption{
		"WithCookies(nil)":       WithCookies(nil),
		"WithCookieMap(nil)":     WithCookieMap(nil),
		"WithCookieString(\"\")": WithCookieString(""),
	} {
		if opt == nil {
			t.Errorf("%s returned nil; empty cookie input must return a no-op option", name)
		}
	}
}

// ----------------------------------------------------------------------------
// queryValueLength type coverage
// ----------------------------------------------------------------------------

func TestQueryValueLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  any
		minLen int
	}{
		{"string", "hello", 5},
		{"int", 42, 2},
		{"int64", int64(42), 2},
		{"int32", int32(42), 2},
		{"uint", uint(42), 2},
		{"uint64", uint64(42), 2},
		{"uint32", uint32(42), 2},
		{"float64", 3.14, 1},
		{"float32", float32(3.14), 1},
		{"bool true", true, 4},
		{"bool false", false, 5},
		{"negative int64", int64(-42), 3},
		{"default type", struct{}{}, 2},
		{"url.Values formatted as k=v pairs", url.Values{"k": {"v"}}, 3},
		{"nil is zero-length", nil, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := queryValueLength(tt.value)
			if got < tt.minLen {
				t.Errorf("queryValueLength(%v) = %d, expected >= %d", tt.value, got, tt.minLen)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// convertToBinary edge cases
// ----------------------------------------------------------------------------

// TestConvertBodyConverters pins the body-converter error/validation surface
// (merged from the former TestConvertToBinary and TestConvertToForm — parallel
// nil/empty/wrong-type/valid subtests over sibling converters):
// convertToBinary accepts []byte/string and rejects empties and foreign types;
// convertToForm accepts url.Values/map[string]string and rejects nils and
// foreign types.
func TestConvertBodyConverters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		convert func(any) (string, error)
		input   any
		want    string // expected success output; error expected when empty
	}{
		// convertToBinary returns []byte; the wrappers normalize to string.
		{"binary nil bytes", func(v any) (string, error) { b, err := convertToBinary(v); return string(b), err }, []byte(nil), ""},
		{"binary empty string", func(v any) (string, error) { b, err := convertToBinary(v); return string(b), err }, "", ""},
		{"binary wrong type", func(v any) (string, error) { b, err := convertToBinary(v); return string(b), err }, 42, ""},
		{"binary valid bytes", func(v any) (string, error) { b, err := convertToBinary(v); return string(b), err }, []byte("data"), "data"},
		{"binary valid string", func(v any) (string, error) { b, err := convertToBinary(v); return string(b), err }, "hello", "hello"},
		{"form nil url.Values", convertToForm, url.Values(nil), ""},
		{"form wrong type", convertToForm, 42, ""},
		{"form valid url.Values", convertToForm, url.Values{"k": {"v"}}, "k=v"},
		{"form nil map", convertToForm, map[string]string(nil), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.convert(tt.input)
			if tt.want == "" {
				if err == nil {
					t.Errorf("convert(%v) = %q, want error", tt.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("convert(%v) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestEncodeFormFields pins the form encoder: deterministic sorted output
// regardless of map iteration order, escaping parity with url.Values.Encode
// (modulo %20 vs + for spaces, a documented deliberate difference), and
// correctness of the pooled-scratch paths (single-field fast path and the
// >maxFormKeys oversized case that bypasses the pool).
func TestEncodeFormFields(t *testing.T) {
	t.Parallel()

	t.Run("empty map is empty string", func(t *testing.T) {
		if got := encodeFormFields(map[string]string{}); got != "" {
			t.Errorf("encodeFormFields(empty) = %q, want %q", got, "")
		}
	})

	t.Run("single field skips sorting scratch", func(t *testing.T) {
		if got := encodeFormFields(map[string]string{"only": "field"}); got != "only=field" {
			t.Errorf("single field = %q, want %q", got, "only=field")
		}
	})

	t.Run("output is sorted and deterministic", func(t *testing.T) {
		data := map[string]string{"z": "26", "a": "1", "m": "13", "b": "2"}
		first := encodeFormFields(data)
		for range 10 {
			if got := encodeFormFields(data); got != first {
				t.Fatalf("nondeterministic output: %q vs %q", got, first)
			}
		}
		if first != "a=1&b=2&m=13&z=26" {
			t.Errorf("sorted output = %q, want %q", first, "a=1&b=2&m=13&z=26")
		}
	})

	t.Run("escaping parity with url.Values.Encode modulo space", func(t *testing.T) {
		data := map[string]string{
			"key one":    "value&two=?",
			"key/2":      "pé",
			"equal=sign": "a=b",
		}
		got := encodeFormFields(data)

		want := url.Values{}
		for k, v := range data {
			want.Set(k, v)
		}
		wantEncoded := strings.ReplaceAll(want.Encode(), "+", "%20")

		if got != wantEncoded {
			t.Errorf("escaping mismatch:\n got %q\nwant %q", got, wantEncoded)
		}
	})

	t.Run("oversized map beyond pool cap still encodes", func(t *testing.T) {
		data := make(map[string]string, maxFormKeys+10)
		for i := range maxFormKeys + 10 {
			data[fmt.Sprintf("k%03d", i)] = fmt.Sprintf("v%03d", i)
		}
		got := encodeFormFields(data)
		if !strings.Contains(got, "k000=v000") || !strings.Contains(got, "k073=v073") {
			t.Errorf("oversized encoding missing entries: %q", got[:min(len(got), 80)])
		}
		// Full parity check against the stdlib baseline for the same map.
		want := url.Values{}
		for k, v := range data {
			want.Set(k, v)
		}
		if got != strings.ReplaceAll(want.Encode(), "+", "%20") {
			t.Error("oversized encoding does not match stdlib parity")
		}
	})
}

// TestWithFile_MultipleFilesMerge verifies consecutive WithFile options
// upload as one multipart body instead of silently dropping all but the last
// file.
func TestWithFile_MultipleFilesMerge(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			http.Error(w, "not multipart: "+err.Error(), http.StatusBadRequest)
			return
		}
		fileA, _, errA := r.FormFile("fileA")
		fileB, _, errB := r.FormFile("fileB")
		if errA != nil || errB != nil {
			http.Error(w, fmt.Sprintf("missing file: %v / %v", errA, errB), http.StatusBadRequest)
			return
		}
		defer func() { _ = fileA.Close() }() // best-effort; test server lifetime
		defer func() { _ = fileB.Close() }() // best-effort; test server lifetime
		contentA, _ := io.ReadAll(fileA)
		contentB, _ := io.ReadAll(fileB)
		_, _ = fmt.Fprintf(w, "%s|%s", contentA, contentB)
	}))
	defer server.Close()

	client, err := newTestClient()
	if err != nil {
		t.Fatalf("newTestClient() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Post(server.URL,
		WithFile("fileA", "a.txt", []byte("content-A")),
		WithFile("fileB", "b.txt", []byte("content-B")),
	)
	if err != nil {
		t.Fatalf("Post with two files failed: %v", err)
	}
	if got := result.Body(); got != "content-A|content-B" {
		t.Errorf("multipart merge mismatch: got %q, want %q", got, "content-A|content-B")
	}
}

// TestWithFile_TypedNilFormDataReplaced pins the typed-nil guard: a body set
// to (*FormData)(nil) (reachable via a custom RequestOptionFunc) must be
// REPLACED like any other non-form body, not dereferenced into a panic —
// the same guard every sibling body path carries.
func TestWithFile_TypedNilFormDataReplaced(t *testing.T) {
	var r engine.Request
	r.SetBody((*FormData)(nil))
	if err := WithFile("file", "a.txt", []byte("content")).apply(&r); err != nil {
		t.Fatalf("WithFile after typed-nil body: %v", err)
	}
	fd, ok := r.Body().(*FormData)
	if !ok || fd == nil {
		t.Fatalf("Body() = %T(%v), want non-nil *FormData", r.Body(), r.Body())
	}
	if fd.Files["file"] == nil || string(fd.Files["file"].Content) != "content" {
		t.Errorf("WithFile must populate the replacement FormData, got %+v", fd.Files)
	}
}

// TestWithHeader_ErrorsWrapSentinel verifies invalid-header errors from both
// WithHeader and WithHeaderMap satisfy errors.Is(err, ErrInvalidHeader), as
// documented.
func TestWithHeader_ErrorsWrapSentinel(t *testing.T) {
	client, err := newTestClient()
	if err != nil {
		t.Fatalf("newTestClient() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Get("http://example.com/x", WithHeader("Bad\r\nKey", "v"))
	if !errors.Is(err, ErrInvalidHeader) {
		t.Errorf("WithHeader error should wrap ErrInvalidHeader, got: %v", err)
	}

	_, err = client.Get("http://example.com/x", WithHeaderMap(map[string]string{"K": "v\r\n"}))
	if !errors.Is(err, ErrInvalidHeader) {
		t.Errorf("WithHeaderMap error should wrap ErrInvalidHeader, got: %v", err)
	}
}

// ----------------------------------------------------------------------------
// Public option error paths — table-driven
// (moved from boundary_test.go)
// ----------------------------------------------------------------------------

func TestOptions_ErrorPaths(t *testing.T) {
	t.Run("WithBasicAuth", func(t *testing.T) {
		tests := []struct {
			name     string
			username string
			password string
			wantErr  bool
		}{
			{"empty username", "", "pass", true},
			{"username with control char", "user\x00name", "pass", true},
			{"password with control char", "user", "pass\x01word", true},
			{"valid credentials", "user", "pass", false},
			{"empty password rejected", "user", "", true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := engine.AcquireRequest()
				err := WithBasicAuth(tt.username, tt.password).apply(req)
				if tt.wantErr && err == nil {
					t.Error("expected error, got nil")
				}
				if !tt.wantErr && err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			})
		}
	})

	t.Run("WithBearerToken", func(t *testing.T) {
		tests := []struct {
			name    string
			token   string
			wantErr bool
		}{
			{"empty token", "", true},
			{"token with control char", "tok\x01en", true},
			{"valid token", "Bearer123", false},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := engine.AcquireRequest()
				err := WithBearerToken(tt.token).apply(req)
				if tt.wantErr && err == nil {
					t.Error("expected error, got nil")
				}
				if !tt.wantErr && err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			})
		}
	})

	t.Run("WithQuery", func(t *testing.T) {
		tests := []struct {
			name    string
			key     string
			value   any
			wantErr bool
		}{
			{"empty key", "", "val", true},
			// (Folded in from the former TestRequest_Authentication e2e row.)
			{"key with control chars", "X-Bad\r\n", "val", true},
			{"key too long", strings.Repeat("k", validation.MaxHeaderKeyLen+1), "val", true},
			{"nil value skipped", "key", nil, false},
			{"valid int value", "count", 42, false},
			{"valid string value", "name", "test", false},
			{"valid bool value", "enabled", true, false},
			{"value too long", "data", strings.Repeat("x", validation.MaxValueLen+1), true},
			{"unicode value round-trips", "q", "日本語-ünïcödé", false},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := engine.AcquireRequest()
				err := WithQuery(tt.key, tt.value).apply(req)
				if tt.wantErr && err == nil {
					t.Error("expected error, got nil")
				}
				if !tt.wantErr && err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			})
		}
	})

	t.Run("WithQueryMap", func(t *testing.T) {
		tests := []struct {
			name    string
			params  map[string]any
			wantErr bool
		}{
			{"empty key in map", map[string]any{"": "val"}, true},
			{"nil value skipped", map[string]any{"key": nil}, false},
			{"valid map", map[string]any{"a": "1", "b": 2}, false},
			{"value too long", map[string]any{"key": strings.Repeat("x", validation.MaxValueLen+1)}, true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := engine.AcquireRequest()
				err := WithQueryMap(tt.params).apply(req)
				if tt.wantErr && err == nil {
					t.Error("expected error, got nil")
				}
				if !tt.wantErr && err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			})
		}
	})

	t.Run("WithHeaderMap", func(t *testing.T) {
		tests := []struct {
			name    string
			headers map[string]string
			wantErr bool
		}{
			{"empty key", map[string]string{"": "val"}, true},
			{"control char in value", map[string]string{"X-Key": "bad\x01val"}, true},
			{"valid single header", map[string]string{"X-Custom": "value"}, false},
			{"valid multiple headers", map[string]string{"X-A": "1", "X-B": "2"}, false},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := engine.AcquireRequest()
				err := WithHeaderMap(tt.headers).apply(req)
				if tt.wantErr && err == nil {
					t.Error("expected error, got nil")
				}
				if !tt.wantErr && err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			})
		}
	})

	t.Run("WithForm nil data", func(t *testing.T) {
		req := engine.AcquireRequest()
		err := WithForm(nil).apply(req)
		if err == nil {
			t.Error("expected error for nil form data")
		}
	})

	t.Run("WithMaxRetries", func(t *testing.T) {
		tests := []struct {
			name    string
			n       int
			wantErr bool
		}{
			{"zero", 0, false},
			{"positive", 3, false},
			{"negative", -1, true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := engine.AcquireRequest()
				err := WithMaxRetries(tt.n).apply(req)
				if tt.wantErr && err == nil {
					t.Error("expected error, got nil")
				}
				if !tt.wantErr && err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			})
		}
	})
}

// ----------------------------------------------------------------------------
// Binary / form-data option boundary conditions
// (moved from boundary_test.go)
// ----------------------------------------------------------------------------

func TestWithBinary_BoundaryConditions(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{"nil data", nil, true},
		{"empty data", []byte{}, true},
		{"valid binary data", []byte{0x00, 0x01, 0xFF}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := engine.AcquireRequest()
			err := WithBinary(tt.data).apply(req)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
		})
	}
}

func TestWithFormData_BoundaryConditions(t *testing.T) {
	t.Run("nil form data", func(t *testing.T) {
		req := engine.AcquireRequest()
		err := WithFormData(nil).apply(req)
		if err == nil {
			t.Error("expected error for nil form data")
		}
	})

	t.Run("empty form data", func(t *testing.T) {
		req := engine.AcquireRequest()
		err := WithFormData(&FormData{}).apply(req)
		// empty form data should be valid (no fields, no files)
		if err != nil {
			t.Errorf("expected no error for empty form data, got: %v", err)
		}
	})
}

// Moved from quality_regression_test.go (dissolved grab-bag file):
// TestQueryValueLengthParity pins the documented invariant of queryValueLength:
// for every SCALAR type it must return exactly len(FormatQueryParam(v)).
// Multi-value slices are a documented carve-out (see the MAINTENANCE notes):
// queryValueLength returns the longest element (the per-pair validation cap),
// while FormatQueryParam renders them comma-joined — pinned in the second loop.
// The MAINTENANCE note in public_options_header.go requires new types to be
// added to all three formatting sites; this covers the public-package side.
func TestQueryValueLengthParity(t *testing.T) {
	type stringer string
	cases := []any{
		nil, "", "hello", true, false,
		0, 42, -7, int64(1 << 40), int32(-5), uint(9), uint64(1 << 41), uint32(77),
		2.5, float32(1.5), stringer("custom"), struct{ X int }{X: 1},
	}
	for _, v := range cases {
		if got, want := queryValueLength(v), len(engine.FormatQueryParam(v)); got != want {
			t.Errorf("queryValueLength(%#v) = %d, want %d", v, got, want)
		}
	}

	// Slice carve-out: validation measures per element, formatting joins.
	sliceCases := []struct {
		v    any
		want int
	}{
		{[]string{}, 0},
		{[]string(nil), 0},
		{[]string{"a", "b"}, 1},
		{[]string{"ab", "c"}, 2},
		{[]any{1, "xy"}, 2},
	}
	for _, tc := range sliceCases {
		if got := queryValueLength(tc.v); got != tc.want {
			t.Errorf("queryValueLength(%#v) = %d, want %d (longest element)", tc.v, got, tc.want)
		}
	}
}

// TestBuildXMLWithCharsetContentType guards parameter-tolerant XML
// Content-Type detection: a struct body with an explicit
// "application/xml; charset=utf-8" header must be XML-marshaled, not
// JSON-marshaled under an XML header.
func TestBuildXMLWithCharsetContentType(t *testing.T) {
	var gotContentType string
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		buf := make([]byte, 128)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
	}))
	defer srv.Close()

	type payload struct {
		XMLName struct{} `xml:"root"`
		Name    string   `xml:"name"`
	}

	client, err := New(TestingConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Post(srv.URL,
		WithBody(payload{Name: "x"}, BodyXML),
		WithHeader("Content-Type", "application/xml; charset=utf-8"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if want := "application/xml; charset=utf-8"; gotContentType != want {
		t.Fatalf("Content-Type = %q, want %q", gotContentType, want)
	}
	// XML marshal produces "<root><name>x</name></root>" (plus the standard
	// xml header); JSON would produce {"name":"x"}.
	if !strings.Contains(gotBody, "<root>") || !strings.Contains(gotBody, "<name>x</name>") {
		t.Fatalf("body = %q, want XML-marshaled payload", gotBody)
	}
}
