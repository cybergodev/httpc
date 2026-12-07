package httpc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// RESPONSE TESTS - Result object, response parsing, formats, cookies
// Consolidates: result_test.go, response_format_test.go
// ============================================================================

// ----------------------------------------------------------------------------
// Basic Result Usage and Convenience Methods
// ----------------------------------------------------------------------------

func TestResult_BasicUsage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		contentType  string
		body         string
		extraHeaders map[string]string
	}{
		{"JSON response", "application/json", `{"message":"success","code":200}`, map[string]string{"X-Custom-Header": "custom-value"}},
		{"Text response", "text/plain", "response body", map[string]string{"X-Header-1": "value1", "X-Header-2": "value2"}},
		{"Empty body", "text/plain", "", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				for k, v := range tt.extraHeaders {
					w.Header().Set(k, v)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			result, err := client.Get(server.URL)
			if err != nil {
				t.Fatalf("Request failed: %v", err)
			}

			if result.StatusCode() != http.StatusOK {
				t.Errorf("Expected status 200, got %d", result.StatusCode())
			}
			if result.Body() != tt.body {
				t.Errorf("Expected body %q, got %q", tt.body, result.Body())
			}
			if result.Response == nil {
				t.Fatal("Response should not be nil")
			}
			if result.Response.Headers.Get("Content-Type") != tt.contentType {
				t.Errorf("Expected Content-Type %q, got %q", tt.contentType, result.Response.Headers.Get("Content-Type"))
			}
			for k, v := range tt.extraHeaders {
				if result.Response.Headers.Get(k) != v {
					t.Errorf("Expected header %s: %s, got %s", k, v, result.Response.Headers.Get(k))
				}
			}
			if string(result.RawBody()) != tt.body {
				t.Errorf("RawBody() = %q, want %q", string(result.RawBody()), tt.body)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Status Checks
// ----------------------------------------------------------------------------

func TestResult_StatusChecks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		statusCode    int
		isSuccess     bool
		isClientError bool
		isServerError bool
	}{
		{"200 OK", http.StatusOK, true, false, false},
		{"201 Created", http.StatusCreated, true, false, false},
		{"204 No Content", http.StatusNoContent, true, false, false},
		{"400 Bad Request", http.StatusBadRequest, false, true, false},
		{"404 Not Found", http.StatusNotFound, false, true, false},
		{"500 Internal Error", http.StatusInternalServerError, false, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.statusCode)
			}))
			defer server.Close()

			client, _ := newTestClient()
			defer func() { _ = client.Close() }()

			result, err := client.Get(server.URL)
			if err != nil {
				t.Fatalf("Request failed: %v", err)
			}

			if result.IsSuccess() != tt.isSuccess {
				t.Errorf("IsSuccess() = %v, want %v", result.IsSuccess(), tt.isSuccess)
			}
			if result.IsClientError() != tt.isClientError {
				t.Errorf("IsClientError() = %v, want %v", result.IsClientError(), tt.isClientError)
			}
			if result.IsServerError() != tt.isServerError {
				t.Errorf("IsServerError() = %v, want %v", result.IsServerError(), tt.isServerError)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// JSON Parsing
// ----------------------------------------------------------------------------

func TestResult_Unmarshal(t *testing.T) {
	t.Parallel()

	t.Run("Valid JSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"message": "success",
				"code":    200,
			})
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		result, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		var data map[string]interface{}
		if err := result.Unmarshal(&data); err != nil {
			t.Fatalf("JSON parsing failed: %v", err)
		}

		if data["message"] != "success" {
			t.Error("JSON data mismatch")
		}
	})

	t.Run("Invalid JSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("invalid json"))
		}))
		defer server.Close()

		client, _ := newTestClient()
		defer func() { _ = client.Close() }()

		result, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		var data map[string]interface{}
		err = result.Unmarshal(&data)
		if err == nil {
			t.Error("Expected JSON parsing error")
		}
	})
}

// ----------------------------------------------------------------------------
// Nil Safety
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// IsRedirect
// ----------------------------------------------------------------------------

func TestResult_IsRedirect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		result     *Result
		isRedirect bool
	}{
		{"nil Result", nil, false},
		{"nil Response", &Result{}, false},
		{"200 OK", &Result{Response: &ResponseInfo{StatusCode: 200}}, false},
		{"301 Moved", &Result{Response: &ResponseInfo{StatusCode: 301}}, true},
		{"302 Found", &Result{Response: &ResponseInfo{StatusCode: 302}}, true},
		{"307 Temp", &Result{Response: &ResponseInfo{StatusCode: 307}}, true},
		{"308 Permanent", &Result{Response: &ResponseInfo{StatusCode: 308}}, true},
		{"399 edge", &Result{Response: &ResponseInfo{StatusCode: 399}}, true},
		{"400 Bad", &Result{Response: &ResponseInfo{StatusCode: 400}}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.result.IsRedirect() != tt.isRedirect {
				t.Errorf("IsRedirect() = %v, want %v", tt.result.IsRedirect(), tt.isRedirect)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Nil and Empty Accessors (table-driven)
// ----------------------------------------------------------------------------

func TestResult_NilAndEmptyAccessors(t *testing.T) {
	t.Parallel()

	t.Run("Proto", func(t *testing.T) {
		tests := []struct {
			name string
			r    *Result
			want string
		}{
			{"nil Result", nil, ""},
			{"nil Response", &Result{}, ""},
			{"normal", &Result{Response: &ResponseInfo{Proto: "HTTP/2.0"}}, "HTTP/2.0"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := tt.r.Proto(); got != tt.want {
					t.Errorf("Proto() = %q, want %q", got, tt.want)
				}
			})
		}
	})

	t.Run("RequestCookies", func(t *testing.T) {
		tests := []struct {
			name string
			r    *Result
			want int
		}{
			{"nil Result", nil, 0},
			{"nil Request", &Result{}, 0},
			{"with cookies", &Result{Request: &RequestInfo{Cookies: []*http.Cookie{{Name: "s", Value: "a"}}}}, 1},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got := tt.r.RequestCookies()
				if (got == nil && tt.want != 0) || (got != nil && len(got) != tt.want) {
					t.Errorf("RequestCookies() len = %v, want %v", len(got), tt.want)
				}
			})
		}
	})

	t.Run("ResponseCookies", func(t *testing.T) {
		tests := []struct {
			name string
			r    *Result
			want int
		}{
			{"nil Result", nil, 0},
			{"nil Response", &Result{}, 0},
			{"with cookies", &Result{Response: &ResponseInfo{Cookies: []*http.Cookie{{Name: "t", Value: "x"}}}}, 1},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got := tt.r.ResponseCookies()
				if (got == nil && tt.want != 0) || (got != nil && len(got) != tt.want) {
					t.Errorf("ResponseCookies() len = %v, want %v", len(got), tt.want)
				}
			})
		}
	})

	t.Run("GetRequestCookie", func(t *testing.T) {
		tests := []struct {
			name   string
			r      *Result
			cookie string
			want   string
		}{
			{"nil Result", nil, "any", ""},
			{"nil Request", &Result{}, "any", ""},
			{"found", &Result{Request: &RequestInfo{Cookies: []*http.Cookie{
				{Name: "session", Value: "abc"},
				{Name: "user", Value: "bob"},
			}}}, "user", "bob"},
			{"not found", &Result{Request: &RequestInfo{Cookies: []*http.Cookie{
				{Name: "session", Value: "abc"},
			}}}, "missing", ""},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got := tt.r.GetRequestCookie(tt.cookie)
				if tt.want == "" {
					if got != nil {
						t.Error("expected nil")
					}
				} else {
					if got == nil || got.Value != tt.want {
						t.Errorf("GetRequestCookie() = %v, want value %q", got, tt.want)
					}
				}
			})
		}
	})

	t.Run("HasRequestCookie", func(t *testing.T) {
		tests := []struct {
			name   string
			r      *Result
			cookie string
			want   bool
		}{
			{"nil Result", nil, "any", false},
			{"existing", &Result{Request: &RequestInfo{Cookies: []*http.Cookie{{Name: "session", Value: "abc"}}}}, "session", true},
			{"missing", &Result{Request: &RequestInfo{Cookies: []*http.Cookie{{Name: "session", Value: "abc"}}}}, "missing", false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := tt.r.HasRequestCookie(tt.cookie); got != tt.want {
					t.Errorf("HasRequestCookie() = %v, want %v", got, tt.want)
				}
			})
		}
	})

	t.Run("GetCookie", func(t *testing.T) {
		tests := []struct {
			name   string
			r      *Result
			cookie string
			want   string
		}{
			{"nil Result", nil, "any", ""},
			{"nil Response", &Result{}, "any", ""},
			{"not found", &Result{Response: &ResponseInfo{Cookies: []*http.Cookie{{Name: "other", Value: "val"}}}}, "missing", ""},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got := tt.r.GetCookie(tt.cookie)
				if tt.want == "" && got != nil {
					t.Error("expected nil")
				}
			})
		}
	})
}

// Unmarshal Boundaries
// ----------------------------------------------------------------------------

func TestResult_Unmarshal_Boundaries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		result  *Result
		wantErr bool
	}{
		{"empty body", &Result{Response: &ResponseInfo{RawBody: []byte{}}}, true},
		{"nil RawBody", &Result{Response: &ResponseInfo{RawBody: nil}}, true},
		{"oversized body", &Result{Response: &ResponseInfo{RawBody: make([]byte, 50*1024*1024+1)}}, true},
		{"nil pointer target", &Result{Response: &ResponseInfo{RawBody: []byte(`{}`)}}, true},
		{"non-pointer target", &Result{Response: &ResponseInfo{RawBody: []byte(`{}`)}}, true},
		{"non-UTF8 body", &Result{Response: &ResponseInfo{RawBody: []byte{0xff, 0xfe, 0xfd}}}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			switch tt.name {
			case "nil pointer target":
				var v map[string]interface{}
				if err := tt.result.Unmarshal(v); err == nil {
					t.Error("expected error for nil pointer target")
				}
			case "non-pointer target":
				var v int
				if err := tt.result.Unmarshal(v); err == nil {
					t.Error("expected error for non-pointer target")
				}
			default:
				var v map[string]interface{}
				if err := tt.result.Unmarshal(&v); (err != nil) != tt.wantErr {
					t.Errorf("Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
				}
			}
		})
	}
}

// ----------------------------------------------------------------------------
// String Comprehensive
// ----------------------------------------------------------------------------

func TestResult_String_Comprehensive(t *testing.T) {
	t.Parallel()

	t.Run("custom sensitive headers masked after setExtraSensitiveHeaders", func(t *testing.T) {
		r := &Result{Response: &ResponseInfo{
			StatusCode: 200,
			Status:     "200 OK",
			Headers: http.Header{
				"X-Secret-Key":  {"redacted-by-String-anyway"},
				"Authorization": {"Bearer tok"},
				"Content-Type":  {"application/json"},
			},
		}}

		// Hand-built Result: only the built-in set masks — String() renders
		// header NAMES only, so the custom name shows unmasked ("X-Secret-Key"
		// without the "***" marker) until the client lists it.
		s := r.String()
		if !strings.Contains(s, "Authorization: ***") {
			t.Errorf("built-in sensitive header must be masked, got %q", s)
		}
		if strings.Contains(s, "X-Secret-Key: ***") {
			t.Errorf("custom header must render unmasked before it is listed, got %q", s)
		}

		// After the client-side extra set (case-insensitive: lowercase input).
		r.setExtraSensitiveHeaders([]string{"x-secret-key"})
		s = r.String()
		if !strings.Contains(s, "X-Secret-Key: ***") {
			t.Errorf("custom credential name must render masked once listed, got %q", s)
		}
		if !strings.Contains(s, "Content-Type") {
			t.Errorf("non-sensitive headers must stay visible, got %q", s)
		}
	})

	t.Run("nil Result", func(t *testing.T) {
		var r *Result
		if r.String() != "Result{}" {
			t.Errorf("Expected 'Result{}', got %q", r.String())
		}
	})

	t.Run("nil Response", func(t *testing.T) {
		r := &Result{}
		if r.String() != "Result{}" {
			t.Errorf("Expected 'Result{}', got %q", r.String())
		}
	})

	t.Run("with Meta", func(t *testing.T) {
		r := &Result{
			Response: &ResponseInfo{StatusCode: 200, Status: "OK", ContentLength: 42},
			Meta:     &RequestMeta{Duration: 100 * time.Millisecond, Attempts: 2},
		}
		s := r.String()
		if !strings.Contains(s, "Duration:") || !strings.Contains(s, "Attempts:") {
			t.Errorf("String should contain Duration and Attempts, got: %s", s)
		}
	})

	t.Run("with sensitive headers", func(t *testing.T) {
		r := &Result{
			Response: &ResponseInfo{
				StatusCode:    200,
				Status:        "OK",
				ContentLength: 0,
				Headers: http.Header{
					"Authorization": []string{"Bearer secret"},
					"X-Custom":      []string{"visible"},
				},
			},
		}
		s := r.String()
		if !strings.Contains(s, "Authorization: ***") {
			t.Errorf("Authorization should be masked, got: %s", s)
		}
		if !strings.Contains(s, "X-Custom") {
			t.Errorf("X-Custom should be visible, got: %s", s)
		}
	})

	t.Run("with cookies", func(t *testing.T) {
		r := &Result{
			Response: &ResponseInfo{
				StatusCode:    200,
				Status:        "OK",
				ContentLength: 0,
				Cookies:       []*http.Cookie{{Name: "session", Value: "abc"}},
			},
		}
		s := r.String()
		if !strings.Contains(s, "Cookies: 1") {
			t.Errorf("Should show cookie count, got: %s", s)
		}
	})

	t.Run("body content never included", func(t *testing.T) {
		// SECURITY: bodies often carry tokens — String() must show size only.
		longBody := strings.Repeat("x", 500)
		r := &Result{
			Response: &ResponseInfo{
				StatusCode:    200,
				Status:        "OK",
				ContentLength: 500,
				Body:          longBody,
			},
		}
		s := r.String()
		if !strings.Contains(s, "Body: [500 bytes omitted]") {
			t.Errorf("String should report body size only, got: %s", s)
		}
		if strings.Contains(s, "xxxxx") {
			t.Error("Body content must not leak into String()")
		}
	})
}

// ----------------------------------------------------------------------------
// SaveToFile (moved from download_test.go — result.go's SaveToFile has one
// home here, beside its boundary tests)
// ----------------------------------------------------------------------------

func TestResult_SaveToFile(t *testing.T) {
	content := []byte("response content")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, _ := New(config)
	defer func() { _ = client.Close() }()

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "response-save.txt")

	if err := resp.SaveToFile(filePath); err != nil {
		t.Fatalf("SaveToFile failed: %v", err)
	}

	// Verify file content
	savedContent, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("Failed to read saved file: %v", err)
	}
	if string(savedContent) != string(content) {
		t.Errorf("Content mismatch: expected %s, got %s", string(content), string(savedContent))
	}
}

// ----------------------------------------------------------------------------
// SaveToFile Boundaries
// ----------------------------------------------------------------------------

func TestResult_SaveToFile_Boundaries(t *testing.T) {
	t.Parallel()

	t.Run("nil Result", func(t *testing.T) {
		var r *Result
		if err := r.SaveToFile("test.txt"); err == nil {
			t.Error("expected error for nil Result")
		}
	})

	t.Run("nil RawBody", func(t *testing.T) {
		r := &Result{Response: &ResponseInfo{}}
		if err := r.SaveToFile("test.txt"); err == nil {
			t.Error("expected error for nil RawBody")
		}
	})

	t.Run("empty RawBody", func(t *testing.T) {
		// Matches Unmarshal's emptiness rule and the documented contract: a
		// non-nil zero-byte body (e.g. an empty chunked response) must not
		// silently create an empty file.
		r := &Result{Response: &ResponseInfo{RawBody: []byte{}}}
		if err := r.SaveToFile("empty-body-probe.tmp"); err != ErrResponseBodyEmpty {
			t.Errorf("want ErrResponseBodyEmpty for zero-byte body, got %v", err)
		}
	})

	t.Run("path traversal", func(t *testing.T) {
		r := &Result{Response: &ResponseInfo{RawBody: []byte("data")}}
		if err := r.SaveToFile("../../../etc/passwd"); err == nil {
			t.Error("expected error for path traversal")
		}
	})

	t.Run("download lock held", func(t *testing.T) {
		// M6 regression: SaveToFile shares Download's per-path lock — a
		// concurrent pair would interleave writes to the same ".httpc-tmp"
		// sibling and double-rename into a corrupt file.
		r := &Result{Response: &ResponseInfo{RawBody: []byte("data")}}
		path := "savetofile-lock-test.tmp"
		release, ok := acquireDownloadLock(path)
		if !ok {
			t.Fatal("failed to acquire download lock")
		}
		defer release()

		err := r.SaveToFile(path)
		if err == nil {
			t.Fatal("expected ErrDownloadInProgress while the lock is held")
		}
		if !strings.Contains(err.Error(), "download already in progress") {
			t.Errorf("want ErrDownloadInProgress, got: %v", err)
		}
	})
}
