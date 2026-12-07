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
	"testing"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/validation"
)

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
// (from the former data_test.go; same public_options_body.go surface)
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
