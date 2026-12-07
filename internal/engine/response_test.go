package engine

// Response processing: buffered body pipeline (Process), size-limit semantics
// (identity vs compressed caps, exact boundaries, HEAD exemption), header and
// cookie handling, decompression plumbing, streamBodyReader lifecycle, and the
// Response accessors / release paths. Merged from the former
// response_processor_test.go and response_body_lifecycle_test.go (same
// subject area; decompression tables remain in response_decompression_test.go,
// benchmarks stay beside them).

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/types"
)

// ============================================================================
// RESPONSE PROCESSOR TESTS
// ============================================================================

func TestResponseProcessor_Process(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		MaxResponseBodySize: 50 * 1024 * 1024, // 50MB
	}

	processor := newResponseProcessor(config)

	tests := []struct {
		name         string
		httpResponse *http.Response
		validate     func(*testing.T, *Response)
	}{
		{
			name: "Simple JSON response",
			httpResponse: &http.Response{
				StatusCode:    200,
				Status:        "200 OK",
				ContentLength: 32, // Correct length for the JSON string
				Header: http.Header{
					"Content-Type":   []string{"application/json"},
					"Content-Length": []string{"32"},
				},
				Body:    io.NopCloser(strings.NewReader(`{"message":"success","code":200}`)),
				Request: &http.Request{}, // Add Request to avoid nil pointer
			},
			validate: func(t *testing.T, resp *Response) {
				if resp.StatusCode() != 200 {
					t.Errorf("Expected status code 200, got %d", resp.StatusCode())
				}
				if resp.Status() != "200 OK" {
					t.Errorf("Expected status '200 OK', got '%s'", resp.Status())
				}
				if resp.Body() != `{"message":"success","code":200}` {
					t.Errorf("Expected body '..success..', got '%s'", resp.Body())
				}
				if len(resp.RawBody()) == 0 {
					t.Error("RawBody should not be empty")
				}
				if resp.ContentLength() != 32 {
					t.Errorf("Expected content length 32, got %d", resp.ContentLength())
				}
			},
		},
		{
			name: "Error response",
			httpResponse: &http.Response{
				StatusCode: 404,
				Status:     "404 Not Found",
				Header: http.Header{
					"Content-Type": []string{"application/json"},
				},
				Body:    io.NopCloser(strings.NewReader(`{"error":"not found"}`)),
				Request: &http.Request{}, // Add Request to avoid nil pointer
			},
			validate: func(t *testing.T, resp *Response) {
				if resp.StatusCode() != 404 {
					t.Errorf("Expected status code 404, got %d", resp.StatusCode())
				}
				if resp.Status() != "404 Not Found" {
					t.Errorf("Expected status '404 Not Found', got '%s'", resp.Status())
				}
				if !strings.Contains(resp.Body(), "not found") {
					t.Error("Response body should contain 'not found'")
				}
			},
		},
		{
			name: "Empty response body",
			httpResponse: &http.Response{
				StatusCode: 204,
				Status:     "204 No Content",
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    &http.Request{}, // Add Request to avoid nil pointer
			},
			validate: func(t *testing.T, resp *Response) {
				if resp.StatusCode() != 204 {
					t.Errorf("Expected status code 204, got %d", resp.StatusCode())
				}
				if resp.Body() != "" {
					t.Errorf("Expected empty body, got '%s'", resp.Body())
				}
				if len(resp.RawBody()) != 0 {
					t.Errorf("Expected empty RawBody, got %d bytes", len(resp.RawBody()))
				}
			},
		},
		{
			name: "Binary response",
			httpResponse: &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header: http.Header{
					"Content-Type": []string{"application/octet-stream"},
				},
				Body:    io.NopCloser(bytes.NewReader([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})), // PNG header
				Request: &http.Request{},                                                                       // Add Request to avoid nil pointer
			},
			validate: func(t *testing.T, resp *Response) {
				if resp.StatusCode() != 200 {
					t.Errorf("Expected status code 200, got %d", resp.StatusCode())
				}

				expectedBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
				if !bytes.Equal(resp.RawBody(), expectedBytes) {
					t.Errorf("Expected binary data %v, got %v", expectedBytes, resp.RawBody())
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := processor.Process(tt.httpResponse)
			if err != nil {
				t.Fatalf("Failed to process response: %v", err)
			}

			tt.validate(t, resp)
		})
	}
}

// TestResponseProcessor_BodySizeExactBoundary pins the limit semantics at the
// edge: a body of exactly MaxResponseBodySize bytes must be accepted, and any
// body over the limit — one byte or well over — must be rejected.
// (Absorbs the former standalone TestResponseProcessor_LargeResponse.)
func TestResponseProcessor_BodySizeExactBoundary(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		wantErr bool
	}{
		{"exactly at limit succeeds", 1024, false},
		{"one byte over limit fails", 1025, true},
		{"well over limit fails", 2048, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				Timeout:             30 * time.Second,
				MaxResponseBodySize: 1024,
			}
			processor := newResponseProcessor(config)

			httpResponse := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header: http.Header{
					"Content-Type": []string{"text/plain"},
				},
				Body:    io.NopCloser(strings.NewReader(strings.Repeat("A", tt.size))),
				Request: &http.Request{},
			}

			resp, err := processor.Process(httpResponse)
			if tt.wantErr && err == nil {
				t.Error("expected size-limit error, got nil")
			}
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(resp.Body()) != tt.size {
					t.Errorf("body length = %d, want %d", len(resp.Body()), tt.size)
				}
				ReleaseResponse(resp)
			}
		})
	}
}

// TestResponseProcessor_IdentityBodyCappedByResponseBodySize pins the C-1/C2
// regression: when both limits are configured (as DefaultConfig always does),
// an identity (non-compressed) body is capped by MaxResponseBodySize — the
// larger MaxDecompressedBodySize must not replace it on the buffered path.
// The cap applies whether the response carries no Content-Encoding header or
// an explicit "identity" token (RFC 9110 §8.4.1: identity is the absence of
// compression); before the normalization, the explicit token routed identity
// responses through the compressed branch and its 100MB cap.
func TestResponseProcessor_IdentityBodyCappedByResponseBodySize(t *testing.T) {
	newProcessor := func() *responseProcessor {
		config := &Config{
			Timeout:                 30 * time.Second,
			MaxResponseBodySize:     1024,              // the stricter cap
			MaxDecompressedBodySize: 100 * 1024 * 1024, // DefaultConfig's value
		}
		return newResponseProcessor(config)
	}

	overLimit := func() *http.Response {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader(strings.Repeat("A", 2048))),
			Request:    &http.Request{Method: "GET"},
		}
	}

	t.Run("missing Content-Encoding header", func(t *testing.T) {
		_, err := newProcessor().Process(overLimit())
		if err == nil {
			t.Fatal("expected identity body over MaxResponseBodySize to fail, got nil")
		}
		if !strings.Contains(err.Error(), "exceeds limit of 1024") {
			t.Errorf("want 'exceeds limit of 1024', got: %v", err)
		}
	})

	t.Run("explicit identity Content-Encoding", func(t *testing.T) {
		resp := overLimit()
		resp.Header = http.Header{
			"Content-Type":     []string{"text/plain"},
			"Content-Encoding": []string{"identity"},
		}
		_, err := newProcessor().Process(resp)
		if err == nil {
			t.Fatal("expected explicit identity body over MaxResponseBodySize to fail, got nil")
		}
		if !strings.Contains(err.Error(), "exceeds limit of 1024") {
			t.Errorf("want 'exceeds limit of 1024', got: %v", err)
		}
	})

	t.Run("padded identity token", func(t *testing.T) {
		resp := overLimit()
		resp.Header = http.Header{
			"Content-Type":     []string{"text/plain"},
			"Content-Encoding": []string{" identity "},
		}
		_, err := newProcessor().Process(resp)
		if err == nil {
			t.Fatal("expected padded identity body over MaxResponseBodySize to fail, got nil")
		}
	})

	t.Run("small identity body still accepted", func(t *testing.T) {
		// Sanity: normalization must not reject identity outright — bodies
		// within the limit pass through unchanged.
		httpResponse := &http.Response{
			StatusCode: 200,
			Header: http.Header{
				"Content-Type":     []string{"text/plain"},
				"Content-Encoding": []string{"identity"},
			},
			Body:    io.NopCloser(strings.NewReader(strings.Repeat("A", 512))),
			Request: &http.Request{Method: "GET"},
		}
		resp, err := newProcessor().Process(httpResponse)
		if err != nil {
			t.Fatalf("unexpected error for small identity body: %v", err)
		}
		if len(resp.Body()) != 512 {
			t.Errorf("body length = %d, want 512", len(resp.Body()))
		}
		ReleaseResponse(resp)
	})
}

// TestResponseProcessor_FastPathSizeLimitMessage pins the fast-path fail-fast
// guard: a known Content-Length above the cap must produce the clear
// "exceeds limit" message, not the misleading "unexpected EOF" that
// io.ReadFull yields when the limit reader stops it short.
func TestResponseProcessor_FastPathSizeLimitMessage(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 1024,
	}
	processor := newResponseProcessor(config)

	httpResponse := &http.Response{
		StatusCode:    200,
		Header:        http.Header{"Content-Type": []string{"text/plain"}},
		Body:          io.NopCloser(strings.NewReader(strings.Repeat("A", 4096))),
		ContentLength: 4096, // known CL <= 512KB selects the pre-sized fast path
		Request:       &http.Request{Method: "GET"},
	}

	_, err := processor.Process(httpResponse)
	if err == nil {
		t.Fatal("expected size-limit error, got nil")
	}
	if !strings.Contains(err.Error(), "response body exceeds limit") {
		t.Errorf("want clear 'response body exceeds limit' message, got: %v", err)
	}
	if strings.Contains(err.Error(), "unexpected EOF") {
		t.Errorf("misleading 'unexpected EOF' leaked into the error: %v", err)
	}
}

// TestResponseProcessor_HeadContentLengthOverLimit pins the HEAD exemption in
// the fast-path guard: HEAD responses carry Content-Length with no body, so a
// declared length above the cap must not be rejected.
func TestResponseProcessor_HeadContentLengthOverLimit(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 1024,
	}
	processor := newResponseProcessor(config)

	httpResponse := &http.Response{
		StatusCode:    200,
		Header:        http.Header{},
		Body:          io.NopCloser(strings.NewReader("")), // no body follows
		ContentLength: 2048,                                // within the fast path, over the cap
		Request:       &http.Request{Method: "HEAD"},
	}

	resp, err := processor.Process(httpResponse)
	if err != nil {
		t.Fatalf("HEAD with Content-Length over the cap must not be rejected: %v", err)
	}
	if len(resp.RawBody()) != 0 {
		t.Errorf("HEAD body = %d bytes, want 0", len(resp.RawBody()))
	}
	ReleaseResponse(resp)
}

// TestResponseProcessor_HeadHugeDeclaredLength pins the HEAD branch of the
// direct-read ceiling: a HEAD response may declare a Content-Length far beyond
// any body it will deliver, so the pre-sized fast read must not allocate the
// declared size for it — past maxBufferSize the request takes the buffered
// slow path, whose read of the empty body returns (0, EOF) and yields an
// empty result.
func TestResponseProcessor_HeadHugeDeclaredLength(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 1024,
	}
	processor := newResponseProcessor(config)

	httpResponse := &http.Response{
		StatusCode:    200,
		Header:        http.Header{},
		Body:          io.NopCloser(strings.NewReader("")), // no body follows
		ContentLength: 50 << 30,                            // 50GB declared, no body to read
		Request:       &http.Request{Method: "HEAD"},
	}

	resp, err := processor.Process(httpResponse)
	if err != nil {
		t.Fatalf("HEAD with huge declared Content-Length must not be rejected: %v", err)
	}
	if len(resp.RawBody()) != 0 {
		t.Errorf("HEAD body = %d bytes, want 0", len(resp.RawBody()))
	}
	ReleaseResponse(resp)
}

// TestResponseProcessor_CompressedUsesDecompressedCap pins Plan A semantics:
// a compressed response is judged by MaxDecompressedBodySize even when the
// inflated size exceeds MaxResponseBodySize — the identity cap introduced by
// the C-1 fix must not over-restrict compressed bodies.
func TestResponseProcessor_CompressedUsesDecompressedCap(t *testing.T) {
	config := &Config{
		Timeout:                 30 * time.Second,
		MaxResponseBodySize:     1024,       // smaller than the inflated body
		MaxDecompressedBodySize: 100 * 1024, // the cap that must govern
	}
	processor := newResponseProcessor(config)

	wire := compressBody(t, "gzip", make([]byte, 8*1024)) // inflates to 8KB

	httpResponse := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Encoding": []string{"gzip"}},
		Body:       io.NopCloser(bytes.NewReader(wire)),
		Request:    &http.Request{Method: "GET"},
	}

	resp, err := processor.Process(httpResponse)
	if err != nil {
		t.Fatalf("compressed body must be judged by MaxDecompressedBodySize, got: %v", err)
	}
	if got := len(resp.RawBody()); got != 8*1024 {
		t.Errorf("decompressed length = %d, want %d", got, 8*1024)
	}
	ReleaseResponse(resp)
}

func TestResponseProcessor_HeaderProcessing(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	httpResponse := &http.Response{
		StatusCode:    200,
		Status:        "200 OK",
		ContentLength: 13, // Set ContentLength field directly
		Header: http.Header{
			"Content-Type":    []string{"application/json"},
			"Content-Length":  []string{"13"},
			"X-Custom-Header": []string{"custom-value"},
			"Cache-Control":   []string{"no-cache, no-store"},
			"Set-Cookie":      []string{"session=abc123"},
		},
		Body:    io.NopCloser(strings.NewReader(`{"test":true}`)),
		Request: &http.Request{}, // Add Request to avoid nil pointer
	}

	resp, err := processor.Process(httpResponse)
	if err != nil {
		t.Fatalf("Failed to process response: %v", err)
	}

	// Check if headers are correctly copied
	headers := resp.Headers()
	if len(headers["Content-Type"]) == 0 || headers["Content-Type"][0] != "application/json" {
		t.Errorf("Expected Content-Type 'application/json', got %v", headers["Content-Type"])
	}

	if len(headers["X-Custom-Header"]) == 0 || headers["X-Custom-Header"][0] != "custom-value" {
		t.Errorf("Expected X-Custom-Header 'custom-value', got %v", headers["X-Custom-Header"])
	}

	if len(headers["Cache-Control"]) == 0 || headers["Cache-Control"][0] != "no-cache, no-store" {
		t.Errorf("Expected Cache-Control 'no-cache, no-store', got %v", headers["Cache-Control"])
	}

	// Content-Length handling is covered by TestResponseProcessor_ContentLengthHandling.
}

func TestResponseProcessor_CookieProcessing(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	tests := []struct {
		name       string
		setCookies []string
		validate   func(*testing.T, []*http.Cookie)
	}{
		{
			name: "Simple cookie",
			setCookies: []string{
				"session_id=abc123",
			},
			validate: func(t *testing.T, cookies []*http.Cookie) {
				if len(cookies) != 1 {
					t.Errorf("Expected 1 cookie, got %d", len(cookies))
					return
				}

				cookie := cookies[0]
				if cookie.Name != "session_id" {
					t.Errorf("Expected cookie name 'session_id', got '%s'", cookie.Name)
				}
				if cookie.Value != "abc123" {
					t.Errorf("Expected cookie value 'abc123', got '%s'", cookie.Value)
				}
			},
		},
		{
			name: "Cookie with attributes",
			setCookies: []string{
				"session_id=abc123; Path=/; HttpOnly; Secure",
			},
			validate: func(t *testing.T, cookies []*http.Cookie) {
				if len(cookies) != 1 {
					t.Errorf("Expected 1 cookie, got %d", len(cookies))
					return
				}

				cookie := cookies[0]
				if cookie.Name != "session_id" {
					t.Errorf("Expected cookie name 'session_id', got '%s'", cookie.Name)
				}
				if cookie.Value != "abc123" {
					t.Errorf("Expected cookie value 'abc123', got '%s'", cookie.Value)
				}
				if cookie.Path != "/" {
					t.Errorf("Expected cookie path '/', got '%s'", cookie.Path)
				}
				if !cookie.HttpOnly {
					t.Error("Expected HttpOnly cookie")
				}
				if !cookie.Secure {
					t.Error("Expected Secure cookie")
				}
			},
		},
		{
			name: "Multiple cookies",
			setCookies: []string{
				"session_id=abc123; Path=/",
				"user_pref=dark_mode; Path=/settings",
				"lang=en; Domain=.example.com",
			},
			validate: func(t *testing.T, cookies []*http.Cookie) {
				if len(cookies) != 3 {
					t.Errorf("Expected 3 cookies, got %d", len(cookies))
					return
				}

				cookieMap := make(map[string]*http.Cookie)
				for _, cookie := range cookies {
					cookieMap[cookie.Name] = cookie
				}

				if session, ok := cookieMap["session_id"]; ok {
					if session.Value != "abc123" {
						t.Errorf("Expected session_id value 'abc123', got '%s'", session.Value)
					}
					if session.Path != "/" {
						t.Errorf("Expected session_id path '/', got '%s'", session.Path)
					}
				} else {
					t.Error("session_id cookie not found")
				}

				if pref, ok := cookieMap["user_pref"]; ok {
					if pref.Value != "dark_mode" {
						t.Errorf("Expected user_pref value 'dark_mode', got '%s'", pref.Value)
					}
					if pref.Path != "/settings" {
						t.Errorf("Expected user_pref path '/settings', got '%s'", pref.Path)
					}
				} else {
					t.Error("user_pref cookie not found")
				}

				if lang, ok := cookieMap["lang"]; ok {
					if lang.Value != "en" {
						t.Errorf("Expected lang value 'en', got '%s'", lang.Value)
					}
					if lang.Domain != ".example.com" {
						t.Errorf("Expected lang domain '.example.com', got '%s'", lang.Domain)
					}
				} else {
					t.Error("lang cookie not found")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			httpResponse := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header: http.Header{
					"Set-Cookie": tt.setCookies,
				},
				Body:    io.NopCloser(strings.NewReader("OK")),
				Request: &http.Request{}, // Add Request to avoid nil pointer
			}

			resp, err := processor.Process(httpResponse)
			if err != nil {
				t.Fatalf("Failed to process response: %v", err)
			}

			tt.validate(t, resp.Cookies())
		})
	}
}

func TestResponseProcessor_ErrorHandling(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	tests := []struct {
		name         string
		httpResponse *http.Response
		expectError  bool
	}{
		{
			name:         "Nil response",
			httpResponse: nil,
			expectError:  true,
		},
		{
			name: "Response with nil body",
			httpResponse: &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header:     http.Header{},
				Body:       nil,
				Request:    &http.Request{}, // Add Request to avoid nil pointer
			},
			expectError: false, // Should handle gracefully
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := processor.Process(tt.httpResponse)

			if tt.expectError && err == nil {
				t.Error("Expected error, got nil")
			}

			if !tt.expectError && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func TestResponseProcessor_ContentLengthHandling(t *testing.T) {
	config := &Config{
		Timeout: 30 * time.Second,

		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	tests := []struct {
		name           string
		contentLength  string
		body           string
		expectedLength int64
	}{
		{
			name:           "Correct content length",
			contentLength:  "13",
			body:           "Hello, World!",
			expectedLength: 13,
		},
		{
			name:           "No content length header",
			contentLength:  "",
			body:           "Hello, World!",
			expectedLength: 0, // Should be 0 when header is missing
		},
		{
			name:           "Invalid content length",
			contentLength:  "invalid",
			body:           "Hello, World!",
			expectedLength: 0, // Should be 0 when header is invalid
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			var contentLength int64 = 0
			if tt.contentLength != "" {
				headers.Set("Content-Length", tt.contentLength)
				// Parse content length for the ContentLength field
				if parsed, err := strconv.ParseInt(tt.contentLength, 10, 64); err == nil {
					contentLength = parsed
				}
			}

			httpResponse := &http.Response{
				StatusCode:    200,
				Status:        "200 OK",
				ContentLength: contentLength,
				Header:        headers,
				Body:          io.NopCloser(strings.NewReader(tt.body)),
			}

			resp, err := processor.Process(httpResponse)
			if err != nil {
				t.Fatalf("Failed to process response: %v", err)
			}

			if resp.ContentLength() != tt.expectedLength {
				t.Errorf("Expected content length %d, got %d", tt.expectedLength, resp.ContentLength())
			}
		})
	}
}

// TestStreamBodyReader_CloseIdempotent verifies Close is safe to call twice:
// the caller may close the body and ReleaseResponse will close it again via
// rawBodyReader. Without the guard the same *pooledLimitReader would be
// returned to the pool twice, handing one object to two concurrent requests.
func TestStreamBodyReader_CloseIdempotent(t *testing.T) {
	source := &countingReadCloser{inner: strings.NewReader("stream body")}
	s := &streamBodyReader{reader: getLimitReader(source, 1024), source: source}

	if err := s.Close(); err != nil {
		t.Fatalf("first Close() error: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
	if source.closes != 1 {
		t.Errorf("source.Close called %d times, want exactly 1", source.closes)
	}
}

// TestStreamBodyReader_OversizeError verifies the limit-enforcement contract
// at the unit level: a body larger than the configured limit must surface as
// a Read error (not a synthetic EOF, which io.Copy would treat as success and
// silently truncate), while a body of exactly the limit must read cleanly.
// The underlying reader's budget is limit+1 (see executeRequest), which is
// what lets Read distinguish the two cases.
func TestStreamBodyReader_OversizeError(t *testing.T) {
	t.Run("body exactly at limit reads cleanly", func(t *testing.T) {
		const limit = 8
		s := &streamBodyReader{
			reader: getLimitReader(io.NopCloser(strings.NewReader("12345678")), limit+1),
			source: io.NopCloser(strings.NewReader("")),
			limit:  limit,
		}
		data, err := io.ReadAll(s)
		if err != nil {
			t.Fatalf("ReadAll at exact limit: unexpected error %v", err)
		}
		if string(data) != "12345678" {
			t.Errorf("ReadAll at exact limit: got %q, want %q", data, "12345678")
		}
	})

	t.Run("body over limit errors instead of truncating", func(t *testing.T) {
		const limit = 8
		s := &streamBodyReader{
			reader: getLimitReader(io.NopCloser(strings.NewReader("12345678901")), limit+1),
			source: io.NopCloser(strings.NewReader("")),
			limit:  limit,
		}
		_, err := io.ReadAll(s)
		if err == nil {
			t.Fatal("ReadAll over limit: expected error, got success (silent truncation)")
		}
		if !strings.Contains(err.Error(), "exceeds size limit") {
			t.Errorf("ReadAll over limit: unexpected error %v", err)
		}
	})

	t.Run("final chunk crossing limit with EOF errors", func(t *testing.T) {
		// An io.Reader may legally return its last bytes together with io.EOF.
		// A body of exactly limit+1 bytes delivered that way must still report
		// the oversize error — returning the raw EOF would let io.Copy treat
		// the truncated read as a clean success.
		const limit = 8
		s := &streamBodyReader{
			reader: getLimitReader(&eofOnLastReader{data: "123456789"}, limit+1),
			source: io.NopCloser(strings.NewReader("")),
			limit:  limit,
		}
		_, err := io.ReadAll(s)
		if err == nil {
			t.Fatal("expected oversize error when final chunk crosses limit with EOF, got clean EOF")
		}
		if !strings.Contains(err.Error(), "exceeds size limit") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("read after close errors instead of panicking", func(t *testing.T) {
		// Close returns the pooled limit reader to the pool (nil'ing its
		// underlying reader); a subsequent Read must surface an error rather
		// than dereferencing the recycled reader.
		s := &streamBodyReader{
			reader: getLimitReader(io.NopCloser(strings.NewReader("body")), 1024),
			source: io.NopCloser(strings.NewReader("")),
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := s.Read(buf); err == nil {
			t.Error("expected error reading after Close, got success")
		} else if !strings.Contains(err.Error(), "closed") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// eofOnLastReader returns (n, io.EOF) from the Read that delivers its final
// byte — a legal io.Reader behavior that strings/bytes.Reader never exercise.
type eofOnLastReader struct {
	data string
	off  int
}

func (r *eofOnLastReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	if r.off == len(r.data) {
		return n, io.EOF
	}
	return n, nil
}

// TestStreamBodyReader_ConcurrentClose is the concurrent variant of
// TestStreamBodyReader_CloseIdempotent: the user's Close and ReleaseResponse's
// Close may race from different goroutines, so the guard must be an atomic
// CAS — run with -race, which flags the unsynchronized closed-flag write this
// test provokes when the guard is a plain bool.
func TestStreamBodyReader_ConcurrentClose(t *testing.T) {
	const rounds = 200
	for i := 0; i < rounds; i++ {
		source := &countingReadCloser{inner: strings.NewReader("x")}
		s := &streamBodyReader{reader: getLimitReader(source, 1024), source: source}

		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = s.Close()
			}()
		}
		wg.Wait()

		if source.closes != 1 {
			t.Fatalf("round %d: source.Close called %d times, want exactly 1", i, source.closes)
		}
	}
}

// ---------------------------------------------------------------------------
// TestResponseConcurrentBodyAccess verifies that the Response body accessors
// are safe to call concurrently with the body mutators. RawBody and
// RawBodyReader take bodyMu for read specifically so that middleware or user
// goroutines reading a response never race with a concurrent SetRawBody /
// SetRawBodyReader / SetBody write; run with -race to catch a regression.
func TestResponseConcurrentBodyAccess(t *testing.T) {
	resp := getResponse()
	defer ReleaseResponse(resp)
	resp.SetRawBody([]byte("initial body content"))

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		// Reader goroutine: mixes locked and previously-unlocked accessors.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				_ = resp.RawBody()
				_ = resp.Body()
				_ = resp.RawBodyReader()
			}
		}()

		// Writer goroutine: mutates every body-related field under bodyMu.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				resp.SetRawBody([]byte("writer payload"))
				resp.SetBody("direct body")
				resp.SetRawBodyReader(io.NopCloser(bytes.NewReader(nil)))
			}
		}()
	}
	wg.Wait()
}

// TestResponseProcessor_LargeChunkedBody pins the slow path for bodies with
// unknown length (ContentLength -1, chunked semantics) spanning several
// buffer growth steps: content must round-trip exactly at sizes well beyond
// the initial pooled buffer capacity.
func TestResponseProcessor_LargeChunkedBody(t *testing.T) {
	config := &Config{Timeout: 30 * time.Second, MaxResponseBodySize: 50 * 1024 * 1024}
	processor := newResponseProcessor(config)

	for _, size := range []int{33 * 1024, 64 * 1024, 100 * 1024} {
		want := bytes.Repeat([]byte{0x7f}, size)
		httpResp := &http.Response{
			StatusCode:    200,
			Status:        "200 OK",
			Header:        http.Header{},
			Body:          io.NopCloser(bytes.NewReader(want)),
			Request:       &http.Request{},
			ContentLength: -1, // unknown length -> slow path
		}
		resp, err := processor.Process(httpResp)
		if err != nil {
			t.Fatalf("Process(%d bytes): %v", size, err)
		}
		if !bytes.Equal(resp.RawBody(), want) {
			t.Fatalf("body of %d bytes mismatched", size)
		}
	}
}

// ============================================================================
// READ-BODY TRUNCATION (former response_truncation_test.go)
// ============================================================================

// TestReadBody_TruncatedBodyIsError is a regression test for the fast-path
// readBody bug: a server that declares Content-Length but closes the
// connection after sending fewer bytes used to produce a "successful"
// response with the partial body when StrictContentLength was disabled
// (e.g. PerformanceConfig). The slow path already surfaced this as an error;
// the fast path must behave the same.
func TestReadBody_TruncatedBodyIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short")) // 5 of 100 declared bytes, then close
	}))
	defer srv.Close()

	cfg := &Config{
		Timeout:     5 * 1e9,
		ValidateURL: true,

		StrictContentLength: false, Connection: // must not matter — truncation is an error per se
		connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Small declared length exercises the pre-sized fast path in readBody.
	if _, err := client.Request(backgroundCtx, "GET", srv.URL); err == nil {
		t.Fatal("expected error for truncated response body, got nil")
	}

	// A declared length above the old 512KB fast-path ceiling (now covered by
	// the direct pre-sized read) must keep failing as before when truncated.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short"))
	}))
	defer srv2.Close()
	if _, err := client.Request(backgroundCtx, "GET", srv2.URL); err == nil {
		t.Fatal("expected error for truncated large response body, got nil")
	}
}

// TestReadBody_HeadRequestKeepsEmptyBody guards the one legitimate case the
// truncation fix must preserve: HEAD responses carry a declared
// Content-Length but no body, which reads as (0, io.EOF).
func TestReadBody_HeadRequestKeepsEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &Config{Timeout: 5 * 1e9, ValidateURL: true, Connection: connection.Config{AllowPrivateIPs: true}}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "HEAD", srv.URL)
	if err != nil {
		t.Fatalf("HEAD request failed: %v", err)
	}
	if got := len(resp.RawBody()); got != 0 {
		t.Fatalf("HEAD body should be empty, got %d bytes", got)
	}
}

// ============================================================================
// RELEASE / CLEANUP (former resource_leak_test.go)
// ============================================================================

// TestReleaseResponseCleansUpStreamingResources verifies that ReleaseResponse
// properly closes the raw body reader and calls the cancel function for
// streaming responses.
func TestReleaseResponseCleansUpStreamingResources(t *testing.T) {
	var bodyClosed atomic.Int32
	var cancelCalled atomic.Int32

	body := &countingReadCloser{
		inner: strings.NewReader("test data"),
		onClose: func() {
			bodyClosed.Store(1)
		},
	}

	resp := getResponse()
	resp.SetStatusCode(200)
	resp.rawBodyReader = body
	resp.cancelFunc = func() {
		cancelCalled.Store(1)
	}

	ReleaseResponse(resp)

	if bodyClosed.Load() != 1 {
		t.Error("Body reader was not closed by ReleaseResponse")
	}
	if cancelCalled.Load() != 1 {
		t.Error("Cancel function was not called by ReleaseResponse")
	}
}

// TestReleaseResponseNilSafe verifies that ReleaseResponse handles nil and
// already-released responses without panicking.
func TestReleaseResponseNilSafe(t *testing.T) {
	ReleaseResponse(nil)
	ReleaseResponse(&Response{})

	// Normal release arms the guard and hands the object to the pool with its
	// data intact — zeroing happens on the take side (getResponse), keeping
	// the released flag set for the object's entire pooled lifetime (see the
	// windowless-guard note in ReleaseResponse; folded in from the former
	// standalone TestReleaseResponse in coverage_test.go).
	resp := &Response{}
	resp.SetStatusCode(200)
	resp.SetBody("test")
	ReleaseResponse(resp)
	if !resp.released.Load() {
		t.Error("Expected released flag set after release")
	}

	// The take side owns the zeroing: any object handed out by getResponse
	// must not leak the previous user's data.
	resp3 := getResponse()
	defer ReleaseResponse(resp3)
	if resp3.StatusCode() != 0 {
		t.Error("Expected zeroed response from pool get")
	}

	// Double release is covered by TestReleaseResponse_DoubleReleaseIsNoOp.
}

// TestResponsePools_ReaderRoundTrip pins the scratch-reader pools: readers
// taken from the pools are immediately usable against real payloads (the
// pool-New objects Reset cleanly), and the type-assertion fallbacks survive a
// poisoned pool without breaking reads. sync.Pool makes no same-pointer
// guarantee under parallel load, so reuse is pinned by usability, not
// identity. Decompression correctness itself is covered by the Decompression
// table in response_decompression_test.go; this test is only about pooling.
func TestResponsePools_ReaderRoundTrip(t *testing.T) {
	clearResponsePools()

	gzipWire := compressBody(t, "gzip", []byte("pool round-trip payload"))
	gr := gzipReaderPool.Get().(*gzip.Reader)
	if err := gr.Reset(bytes.NewReader(gzipWire)); err != nil {
		t.Fatalf("pool gzip reader Reset: %v", err)
	}
	if data, err := io.ReadAll(gr); err != nil || string(data) != "pool round-trip payload" {
		t.Errorf("pool gzip reader read = %q, %v", data, err)
	}

	flateWire := compressBody(t, "deflate", []byte("pool flate payload"))
	fr := flateReaderPool.Get().(io.ReadCloser)
	if err := fr.(flate.Resetter).Reset(bytes.NewReader(flateWire), nil); err != nil {
		t.Fatalf("pool flate reader Reset: %v", err)
	}
	if data, err := io.ReadAll(fr); err != nil || string(data) != "pool flate payload" {
		t.Errorf("pool flate reader read = %q, %v", data, err)
	}

	// Poisoned pool: a non-*bufio.Reader entry must fall back to a fresh
	// reader that actually reads the source.
	//nolint:staticcheck // SA6002: deliberately poisons the pool to pin the type-assertion fallback
	bufioReaderPool.Put(42)
	br := getBufioReader(strings.NewReader("poison fallback"))
	data, err := io.ReadAll(br)
	if err != nil || string(data) != "poison fallback" {
		t.Errorf("poisoned bufio pool fallback read = %q, %v", data, err)
	}
	putBufioReader(br) // exercise the healthy return path

	// putBufioReader must tolerate nil and foreign types without panicking.
	putBufioReader(nil)
	putBufioReader(bufio.NewReader(strings.NewReader("x")))
}

// ============================================================================
// RESPONSE ACCESSORS / MUTATORS (moved from coverage_test.go)
// ============================================================================

// TestResponse_Accessors_TableDriven validates that each Response getter returns the set value.
func TestResponse_Accessors_TableDriven(t *testing.T) {
	cookies := []*http.Cookie{{Name: "session", Value: "abc"}}
	redirectChain := []string{"https://a.com", "https://b.com"}
	reqHeaders := http.Header{"X-Test": {"value"}}

	tests := []struct {
		name    string
		setFunc func(*Response)
		getFunc func(*Response) any
		want    any
	}{
		{
			name:    "StatusCode",
			setFunc: func(r *Response) { r.SetStatusCode(201) },
			getFunc: func(r *Response) any { return r.StatusCode() },
			want:    201,
		},
		{
			name:    "Status",
			setFunc: func(r *Response) { r.SetStatus("201 Created") },
			getFunc: func(r *Response) any { return r.Status() },
			want:    "201 Created",
		},
		{
			name:    "Headers",
			setFunc: func(r *Response) { r.SetHeaders(http.Header{"X-Custom": {"val"}}) },
			getFunc: func(r *Response) any { return r.Headers().Get("X-Custom") },
			want:    "val",
		},
		{
			name:    "Body",
			setFunc: func(r *Response) { r.SetBody("response body") },
			getFunc: func(r *Response) any { return r.Body() },
			want:    "response body",
		},
		{
			name:    "RawBody",
			setFunc: func(r *Response) { r.SetRawBody([]byte("raw")) },
			getFunc: func(r *Response) any { return string(r.RawBody()) },
			want:    "raw",
		},
		{
			name:    "ContentLength",
			setFunc: func(r *Response) { r.SetContentLength(1234) },
			getFunc: func(r *Response) any { return r.ContentLength() },
			want:    int64(1234),
		},
		{
			name:    "Proto",
			setFunc: func(r *Response) { r.SetProto("HTTP/2.0") },
			getFunc: func(r *Response) any { return r.Proto() },
			want:    "HTTP/2.0",
		},
		{
			name:    "Duration",
			setFunc: func(r *Response) { r.SetDuration(5 * time.Second) },
			getFunc: func(r *Response) any { return r.Duration() },
			want:    5 * time.Second,
		},
		{
			name:    "Attempts",
			setFunc: func(r *Response) { r.SetAttempts(3) },
			getFunc: func(r *Response) any { return r.Attempts() },
			want:    3,
		},
		{
			name:    "Cookies count",
			setFunc: func(r *Response) { r.SetCookies(cookies) },
			getFunc: func(r *Response) any { return len(r.Cookies()) },
			want:    1,
		},
		{
			name:    "RedirectChain length",
			setFunc: func(r *Response) { r.SetRedirectChain(redirectChain) },
			getFunc: func(r *Response) any { return len(r.RedirectChain()) },
			want:    2,
		},
		{
			name:    "RedirectCount",
			setFunc: func(r *Response) { r.SetRedirectCount(2) },
			getFunc: func(r *Response) any { return r.RedirectCount() },
			want:    2,
		},
		{
			name:    "ProxyURL",
			setFunc: func(r *Response) { r.SetProxyURL("http://proxy.example.com:8080") },
			getFunc: func(r *Response) any { return r.ProxyURL() },
			want:    "http://proxy.example.com:8080",
		},
		{
			name:    "RequestHeaders",
			setFunc: func(r *Response) { r.SetRequestHeaders(reqHeaders) },
			getFunc: func(r *Response) any { return r.RequestHeaders().Get("X-Test") },
			want:    "value",
		},
		{
			name:    "RequestURL",
			setFunc: func(r *Response) { r.SetRequestURL("https://example.com/api") },
			getFunc: func(r *Response) any { return r.RequestURL() },
			want:    "https://example.com/api",
		},
		{
			name:    "RequestMethod",
			setFunc: func(r *Response) { r.SetRequestMethod("PUT") },
			getFunc: func(r *Response) any { return r.RequestMethod() },
			want:    "PUT",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &Response{}
			tt.setFunc(resp)
			got := tt.getFunc(resp)
			if got != tt.want {
				t.Errorf("Accessor mismatch: got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestResponse_SetHeader validates SetHeader behavior with nil map and multiple values.
func TestResponse_SetHeader(t *testing.T) {
	t.Run("Nil headers auto-init", func(t *testing.T) {
		resp := &Response{}
		if resp.Headers() != nil {
			t.Error("Expected nil headers initially")
		}
		resp.SetHeader("X-Test", "value1")
		if resp.Headers() == nil {
			t.Error("Expected headers to be auto-initialized")
		}
		if resp.Headers().Get("X-Test") != "value1" {
			t.Errorf("Expected X-Test=value1, got %s", resp.Headers().Get("X-Test"))
		}
	})

	t.Run("Multiple values for same key", func(t *testing.T) {
		resp := &Response{}
		resp.SetHeader("Accept", "text/html", "application/json")
		vals := resp.Headers()["Accept"]
		if len(vals) != 2 {
			t.Errorf("Expected 2 values, got %d", len(vals))
		}
		if vals[0] != "text/html" || vals[1] != "application/json" {
			t.Errorf("Expected [text/html, application/json], got %v", vals)
		}
	})
}

// ============================================================================
// INTERMEDIATE-RESPONSE RELEASE (moved from coverage_test.go)
// ============================================================================

// TestReleaseLastResp validates releasing intermediate response objects.
func TestReleaseLastResp(t *testing.T) {
	t.Run("Non-nil response", func(t *testing.T) {
		resp := getResponse()
		resp.SetStatusCode(200)
		var lastResp = resp
		releaseLastResp(&lastResp)
		if lastResp != nil {
			t.Error("Expected pointer to be nil after release")
		}
	})

	t.Run("Nil response", func(t *testing.T) {
		var lastResp *Response
		releaseLastResp(&lastResp)
		if lastResp != nil {
			t.Error("Expected pointer to remain nil")
		}
	})
}

// ============================================================================
// STREAMING BODY LIFECYCLE (moved from coverage_test.go)
// ============================================================================

func TestStreamingBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("streaming body content"))
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries: 0,
		UserAgent:  "test/1.0", Connection: connection.Config{AllowPrivateIPs: true},
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	t.Run("SetStreamBody true returns raw body reader", func(t *testing.T) {
		streamOption := func(req types.RequestMutator) error {
			req.SetStreamBody(true)
			return nil
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		resp, err := client.Request(ctx, "GET", server.URL, streamOption)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
		defer ReleaseResponse(resp)

		if resp.StatusCode() != 200 {
			t.Errorf("Expected status 200, got %d", resp.StatusCode())
		}

		reader := resp.RawBodyReader()
		if reader == nil {
			t.Fatal("Expected non-nil RawBodyReader for streaming request")
		}

		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("Failed to read from RawBodyReader: %v", err)
		}

		if string(data) != "streaming body content" {
			t.Errorf("Expected 'streaming body content', got %q", string(data))
		}

		_ = reader.Close()
	})

	t.Run("Non-streaming request returns nil RawBodyReader", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		resp, err := client.Request(ctx, "GET", server.URL)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}
		defer ReleaseResponse(resp)

		if resp.RawBodyReader() != nil {
			t.Error("Expected nil RawBodyReader for non-streaming request")
		}

		if resp.Body() != "streaming body content" {
			t.Errorf("Expected 'streaming body content', got %q", resp.Body())
		}
	})
}

// TestStreamingBody_ExceedsLimit verifies that a streamed body larger than
// MaxResponseBodySize surfaces as a Read error instead of a synthetic EOF.
// Before this regression guard, the pooled limit reader returned io.EOF when
// its budget ran out, so io.Copy-based consumers (Download) silently truncated
// the body to the limit and reported success.
func TestStreamingBody_ExceedsLimit(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 2000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer server.Close()

	config := &Config{
		Timeout: 30 * time.Second,

		MaxRetries:          0,
		MaxResponseBodySize: 1000, Connection: connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := client.Request(ctx, "GET", server.URL, func(req types.RequestMutator) error {
		req.SetStreamBody(true)
		return nil
	})
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	defer ReleaseResponse(resp)

	reader := resp.RawBodyReader()
	if reader == nil {
		t.Fatal("Expected non-nil RawBodyReader for streaming request")
	}

	read, readErr := io.ReadAll(reader)
	if readErr == nil {
		t.Fatalf("Expected error reading oversize streamed body, got success (%d bytes)", len(read))
	}
	if !strings.Contains(readErr.Error(), "exceeds size limit") {
		t.Errorf("Expected size-limit error, got: %v", readErr)
	}
	if len(read) > 1001 { // limit + the one over-read byte
		t.Errorf("Read %d bytes, want at most limit+1", len(read))
	}
}

// TestReleaseResponse_DoubleReleaseIsNoOp pins the released-flag guard: a
// contract-violating second release must not Put the object into the pool
// twice — that would hand the same pointer to two concurrent requests, whose
// field writes would alias each other.
func TestReleaseResponse_DoubleReleaseIsNoOp(t *testing.T) {
	resp := getResponse()
	resp.SetStatusCode(200)
	ReleaseResponse(resp)
	ReleaseResponse(resp) // must be a no-op

	// Two successive gets must never return the same pointer: with the guard
	// missing, the pool held the released object twice and both gets would
	// alias it.
	a := getResponse()
	b := getResponse()
	defer ReleaseResponse(a)
	defer ReleaseResponse(b)
	if a == b {
		t.Fatal("double release put one object into the pool twice: two gets returned the same pointer")
	}
}

// TestReleaseResponse_ConcurrentDoubleRelease stresses the windowless guard:
// the pre-fix zero-and-re-arm sequence let a second release slip through
// between the zeroing and the re-arm and Put the same pointer twice (one
// object handed to two concurrent requests). Iterations can't deterministically
// hit the scheduling window; the released-flag invariant and the final
// distinct-pointer drain still pin the contract, and -race covers the field
// accesses between the two releasers.
func TestReleaseResponse_ConcurrentDoubleRelease(t *testing.T) {
	for i := 0; i < 200; i++ {
		resp := getResponse()
		resp.SetStatusCode(200)
		resp.SetBody("payload")

		var wg sync.WaitGroup
		wg.Add(2)
		for g := 0; g < 2; g++ {
			go func() {
				defer wg.Done()
				ReleaseResponse(resp)
			}()
		}
		wg.Wait()

		if !resp.released.Load() {
			t.Fatalf("iteration %d: released flag not set after concurrent releases", i)
		}
	}

	a := getResponse()
	b := getResponse()
	defer ReleaseResponse(a)
	defer ReleaseResponse(b)
	if a == b {
		t.Fatal("pool poisoned by concurrent releases: two gets returned the same pointer")
	}
}

// TestStreamBodyReader_ConcurrentReadClose pins the mu discipline between
// Read and Close: a Close racing a Read must not pool the limit reader while
// it is still in use — the pre-fix check-then-use window let a third request
// reuse the reader mid-Read and read another response's bytes. Under -race
// the unlocked interleaving reports the data race on the pooled reader's
// fields directly.
func TestStreamBodyReader_ConcurrentReadClose(t *testing.T) {
	for i := 0; i < 200; i++ {
		source := &countingReadCloser{inner: strings.NewReader("streaming payload for the concurrent close test")}
		s := &streamBodyReader{reader: getLimitReader(source, 1024), source: source}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = s.Read(make([]byte, 16))
		}()
		go func() {
			defer wg.Done()
			_ = s.Close()
		}()
		wg.Wait()
	}
}
