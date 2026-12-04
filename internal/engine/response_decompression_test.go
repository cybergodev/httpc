package engine

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/cybergodev/httpc/internal/compression"
	"github.com/klauspost/compress/zstd"
)

// ============================================================================
// RESPONSE DECOMPRESSION TESTS
// ============================================================================

func TestResponseProcessor_Decompression(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	tests := []struct {
		name        string
		encoding    string
		content     string
		wantBody    string
		wantErr     bool
		errContains string
	}{
		// Gzip cases
		{
			name:     "Gzip simple compressed text",
			encoding: "gzip",
			content:  "Hello, World! This is a test of gzip compression.",
			wantBody: "Hello, World! This is a test of gzip compression.",
			wantErr:  false,
		},
		{
			name:     "Gzip compressed JSON",
			encoding: "gzip",
			content:  `{"message":"success","data":{"id":123,"name":"test user","active":true}}`,
			wantBody: `{"message":"success","data":{"id":123,"name":"test user","active":true}}`,
			wantErr:  false,
		},
		{
			name:     "Gzip large compressed data",
			encoding: "gzip",
			content:  strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 100),
			wantBody: strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 100),
			wantErr:  false,
		},
		{
			name:     "Gzip empty compressed data",
			encoding: "gzip",
			content:  "",
			wantBody: "",
			wantErr:  false,
		},
		// Deflate cases
		{
			name:     "Deflate simple compressed text",
			encoding: "deflate",
			content:  "Hello, World! This is a test of deflate compression.",
			wantBody: "Hello, World! This is a test of deflate compression.",
			wantErr:  false,
		},
		{
			name:     "Deflate compressed JSON",
			encoding: "deflate",
			content:  `{"status":"ok","count":42,"items":["a","b","c"]}`,
			wantBody: `{"status":"ok","count":42,"items":["a","b","c"]}`,
			wantErr:  false,
		},
		{
			name:     "Deflate large compressed data",
			encoding: "deflate",
			content:  strings.Repeat("The quick brown fox jumps over the lazy dog. ", 50),
			wantBody: strings.Repeat("The quick brown fox jumps over the lazy dog. ", 50),
			wantErr:  false,
		},

		// Brotli cases
		{
			name:     "Brotli simple compressed text",
			encoding: "br",
			content:  "Hello, World! This is a test of brotli compression.",
			wantBody: "Hello, World! This is a test of brotli compression.",
			wantErr:  false,
		},
		{
			name:     "Brotli compressed JSON",
			encoding: "br",
			content:  `{"message":"success","data":{"id":123,"name":"test user","active":true}}`,
			wantBody: `{"message":"success","data":{"id":123,"name":"test user","active":true}}`,
			wantErr:  false,
		},
		{
			name:     "Brotli large compressed data",
			encoding: "br",
			content:  strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 100),
			wantBody: strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 100),
			wantErr:  false,
		},
		{
			name:     "Brotli empty compressed data",
			encoding: "br",
			content:  "",
			wantBody: "",
			wantErr:  false,
		},

		// Zstd cases
		{
			name:     "Zstd simple compressed text",
			encoding: "zstd",
			content:  "Hello, World! This is a test of zstd compression.",
			wantBody: "Hello, World! This is a test of zstd compression.",
			wantErr:  false,
		},
		{
			name:     "Zstd compressed JSON",
			encoding: "zstd",
			content:  `{"status":"ok","count":42,"items":["a","b","c"]}`,
			wantBody: `{"status":"ok","count":42,"items":["a","b","c"]}`,
			wantErr:  false,
		},
		{
			name:     "Zstd large compressed data",
			encoding: "zstd",
			content:  strings.Repeat("The quick brown fox jumps over the lazy dog. ", 50),
			wantBody: strings.Repeat("The quick brown fox jumps over the lazy dog. ", 50),
			wantErr:  false,
		},
		{
			name:     "Zstd empty compressed data",
			encoding: "zstd",
			content:  "",
			wantBody: "",
			wantErr:  false,
		},

		// No encoding / identity / unknown cases
		{
			name:     "No Content-Encoding header",
			encoding: "",
			content:  "Plain text without compression",
			wantBody: "Plain text without compression",
			wantErr:  false,
		},
		{
			name:        "Unknown encoding",
			encoding:    "unknown-encoding",
			content:     "Data with unknown encoding",
			wantBody:    "",
			wantErr:     true,
			errContains: "unsupported Content-Encoding",
		},
		{
			// TrimSpace in createDecompressor tolerates padded header values.
			name:        "Padded gzip header value",
			encoding:    " gzip ",
			content:     "Data behind a space-padded Content-Encoding",
			wantBody:    "Data behind a space-padded Content-Encoding",
			wantErr:     false,
			errContains: "",
		},
		{
			name:     "Identity encoding",
			encoding: "identity",
			content:  "Data with identity encoding",
			wantBody: "Data with identity encoding",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bodyReader io.Reader
			bodyReader = strings.NewReader(tt.content)

			// Compress content if encoding requires it
			switch tt.encoding {
			case "gzip", " gzip ":
				var buf bytes.Buffer
				gzipWriter := gzip.NewWriter(&buf)
				_, err := gzipWriter.Write([]byte(tt.content))
				if err != nil {
					t.Fatalf("Failed to write gzip data: %v", err)
				}
				if err := gzipWriter.Close(); err != nil {
					t.Fatalf("Failed to close gzip writer: %v", err)
				}
				bodyReader = &buf
			case "deflate":
				var buf bytes.Buffer
				deflateWriter, err := flate.NewWriter(&buf, flate.DefaultCompression)
				if err != nil {
					t.Fatalf("Failed to create deflate writer: %v", err)
				}
				_, err = deflateWriter.Write([]byte(tt.content))
				if err != nil {
					t.Fatalf("Failed to write deflate data: %v", err)
				}
				if err := deflateWriter.Close(); err != nil {
					t.Fatalf("Failed to close deflate writer: %v", err)
				}
				bodyReader = &buf
			case "br":
				var buf bytes.Buffer
				brotliWriter := brotli.NewWriter(&buf)
				if _, err := brotliWriter.Write([]byte(tt.content)); err != nil {
					t.Fatalf("Failed to write brotli data: %v", err)
				}
				if err := brotliWriter.Close(); err != nil {
					t.Fatalf("Failed to close brotli writer: %v", err)
				}
				bodyReader = &buf
			case "zstd":
				var buf bytes.Buffer
				zstdWriter, err := zstd.NewWriter(&buf)
				if err != nil {
					t.Fatalf("Failed to create zstd writer: %v", err)
				}
				if _, err := zstdWriter.Write([]byte(tt.content)); err != nil {
					t.Fatalf("Failed to write zstd data: %v", err)
				}
				if err := zstdWriter.Close(); err != nil {
					t.Fatalf("Failed to close zstd writer: %v", err)
				}
				bodyReader = &buf
			}

			headers := http.Header{
				"Content-Type": []string{"text/plain"},
			}
			if tt.encoding != "" {
				headers.Set("Content-Encoding", tt.encoding)
			}

			httpResponse := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header:     headers,
				Body:       io.NopCloser(bodyReader),
				Request:    &http.Request{},
			}

			resp, err := processor.Process(httpResponse)
			if tt.wantErr {
				if err == nil {
					t.Fatal("Expected error, got nil")
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("Expected error containing '%s', got: %v", tt.errContains, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to process response: %v", err)
			}

			// Special validation for gzip simple text: also check RawBody
			if tt.encoding == "gzip" && tt.name == "Gzip simple compressed text" {
				if string(resp.RawBody()) != tt.wantBody {
					t.Errorf("Expected RawBody '%s', got '%s'", tt.wantBody, string(resp.RawBody()))
				}
			}

			if resp.Body() != tt.wantBody {
				bodyLen := len(resp.Body())
				wantLen := len(tt.wantBody)
				if bodyLen != wantLen {
					t.Errorf("Body length mismatch: expected %d, got %d", wantLen, bodyLen)
				} else {
					t.Errorf("Expected body '%s', got '%s'", tt.wantBody, resp.Body())
				}
			}
		})
	}
}

func TestResponseProcessor_InvalidCompressedData(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	tests := []struct {
		name     string
		encoding string
		rawData  string
	}{
		{
			name:     "Invalid gzip data",
			encoding: "gzip",
			rawData:  "This is not valid gzip data",
		},
		{
			name:     "Invalid deflate data",
			encoding: "deflate",
			rawData:  "This is not valid deflate data",
		},
		{
			name:     "Invalid brotli data",
			encoding: "br",
			rawData:  "This is not valid brotli data",
		},
		{
			name:     "Invalid zstd data",
			encoding: "zstd",
			rawData:  "This is not valid zstd data",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			httpResponse := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header: http.Header{
					"Content-Type":     []string{"text/plain"},
					"Content-Encoding": []string{tt.encoding},
				},
				Body:    io.NopCloser(strings.NewReader(tt.rawData)),
				Request: &http.Request{},
			}

			_, err := processor.Process(httpResponse)
			if err == nil {
				t.Error("Expected error for invalid compressed data, got nil")
			}
		})
	}
}

func TestResponseProcessor_DecompressionWithSizeLimit(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 100, // Small limit for testing
	}

	processor := newResponseProcessor(config)

	// Create data that will exceed limit after decompression
	largeData := strings.Repeat("A", 200) // 200 bytes uncompressed

	var buf bytes.Buffer
	gzipWriter := gzip.NewWriter(&buf)
	_, err := gzipWriter.Write([]byte(largeData))
	if err != nil {
		t.Fatalf("Failed to write gzip data: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("Failed to close gzip writer: %v", err)
	}

	httpResponse := &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Header: http.Header{
			"Content-Type":     []string{"text/plain"},
			"Content-Encoding": []string{"gzip"},
		},
		Body:    io.NopCloser(&buf),
		Request: &http.Request{},
	}

	_, err = processor.Process(httpResponse)
	if err == nil {
		t.Error("Expected error for decompressed data exceeding limit, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds limit") {
		t.Errorf("Expected size limit error, got: %v", err)
	}
}

// TestResponseProcessor_MultipleEncodings was removed: despite the name it
// used a single "gzip" Content-Encoding — the identical round-trip is the
// "Gzip simple compressed text" case of TestResponseProcessor_Decompression.

// TestResponseProcessor_DecompressedBodySizeExactBoundary pins the
// decompressed-size cap at its edges: a body inflating to exactly
// MaxDecompressedBodySize bytes is accepted, one byte over is rejected with
// the DISTINCT zip-bomb message (not the plain identity-limit wording).
func TestResponseProcessor_DecompressedBodySizeExactBoundary(t *testing.T) {
	gzipBytes := func(t *testing.T, n int) []byte {
		t.Helper()
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(bytes.Repeat([]byte("A"), n)); err != nil {
			t.Fatalf("seed gzip writer: %v", err)
		}
		if err := gw.Close(); err != nil {
			t.Fatalf("close gzip writer: %v", err)
		}
		return buf.Bytes()
	}

	tests := []struct {
		name    string
		size    int
		wantErr string // empty = expect success
	}{
		{"exactly at limit succeeds", 1024, ""},
		{"one byte over fails as zip bomb", 1025, "decompressed response body exceeds limit of 1024 bytes (potential zip bomb)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				Timeout:                 30 * time.Second,
				MaxResponseBodySize:     100 * 1024, // larger: the decompressed cap must govern
				MaxDecompressedBodySize: 1024,
			}
			processor := newResponseProcessor(config)

			httpResponse := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Encoding": []string{"gzip"}},
				Body:       io.NopCloser(bytes.NewReader(gzipBytes(t, tt.size))),
				Request:    &http.Request{Method: "GET"},
			}

			resp, err := processor.Process(httpResponse)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := len(resp.RawBody()); got != tt.size {
					t.Errorf("decompressed length = %d, want %d", got, tt.size)
				}
				ReleaseResponse(resp)
				return
			}
			if err == nil {
				t.Fatal("expected zip-bomb rejection, got success")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestResponseProcessor_CaseInsensitiveEncoding(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	originalData := "Test case insensitive encoding"

	tests := []struct {
		name     string
		encoding string
	}{
		{"Uppercase GZIP", "GZIP"},
		{"Mixed case GZip", "GZip"},
		{"Uppercase DEFLATE", "DEFLATE"},
		{"Mixed case Deflate", "Deflate"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			var writer io.WriteCloser

			// Create appropriate compressor based on encoding type
			if strings.ToLower(tt.encoding) == "gzip" {
				writer = gzip.NewWriter(&buf)
			} else {
				w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
				writer = w
			}

			_, err := writer.Write([]byte(originalData))
			if err != nil {
				t.Fatalf("Failed to write compressed data: %v", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("Failed to close writer: %v", err)
			}

			httpResponse := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header: http.Header{
					"Content-Type":     []string{"text/plain"},
					"Content-Encoding": []string{tt.encoding},
				},
				Body:    io.NopCloser(&buf),
				Request: &http.Request{},
			}

			// RFC 7231 Section 3.1.2.1: content-coding tokens are case-insensitive
			resp, err := processor.Process(httpResponse)
			if err != nil {
				t.Fatalf("Failed to process response with encoding %q: %v", tt.encoding, err)
			}
			if resp.Body() != originalData {
				t.Errorf("Expected decompressed body %q, got %q", originalData, resp.Body())
			}
		})
	}
}

// BenchmarkResponseProcessor_GzipDecompression benchmarks gzip decompression
func BenchmarkResponseProcessor_GzipDecompression(b *testing.B) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	// Prepare compressed data
	originalData := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 100)
	var buf bytes.Buffer
	gzipWriter := gzip.NewWriter(&buf)
	_, _ = gzipWriter.Write([]byte(originalData)) // fixed test input
	_ = gzipWriter.Close()
	compressedData := buf.Bytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		httpResponse := &http.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Header: http.Header{
				"Content-Type":     []string{"text/plain"},
				"Content-Encoding": []string{"gzip"},
			},
			Body:    io.NopCloser(bytes.NewReader(compressedData)),
			Request: &http.Request{},
		}

		_, err := processor.Process(httpResponse)
		if err != nil {
			b.Fatalf("Failed to process response: %v", err)
		}
	}
}

// BenchmarkResponseProcessor_DeflateDecompression benchmarks deflate decompression
func BenchmarkResponseProcessor_DeflateDecompression(b *testing.B) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}

	processor := newResponseProcessor(config)

	// Prepare compressed data
	originalData := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 100)
	var buf bytes.Buffer
	deflateWriter, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = deflateWriter.Write([]byte(originalData)) // fixed test input
	_ = deflateWriter.Close()
	compressedData := buf.Bytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		httpResponse := &http.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Header: http.Header{
				"Content-Type":     []string{"text/plain"},
				"Content-Encoding": []string{"deflate"},
			},
			Body:    io.NopCloser(bytes.NewReader(compressedData)),
			Request: &http.Request{},
		}

		_, err := processor.Process(httpResponse)
		if err != nil {
			b.Fatalf("Failed to process response: %v", err)
		}
	}
}

func TestCreateDecompressor_UnsupportedEncodings(t *testing.T) {
	t.Parallel()
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}
	proc := newResponseProcessor(config)

	tests := []struct {
		name        string
		encoding    string
		wantErr     bool
		errContains string
	}{
		{"brotli supported", "br", false, ""},
		{"zstd supported", "zstd", false, ""},
		{"compress rejected", "compress", true, "LZW"},
		{"x-compress rejected", "x-compress", true, "LZW"},
		{"identity pass-through", "identity", false, ""},
		{"empty encoding pass-through", "", false, ""},
		{"unknown encoding rejected", "lz4", true, `unsupported Content-Encoding "lz4"`},
		{"multi-token encoding rejected", "gzip, br", true, `unsupported Content-Encoding "gzip, br"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := bufio.NewReader(strings.NewReader("test data"))
			rc, err := proc.createDecompressor(reader, tt.encoding)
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
				if rc == nil {
					t.Error("expected non-nil ReadCloser")
				} else {
					_ = rc.Close()
				}
			}
		})
	}
}

// TestCreateDecompressor_BrotliZstdPooledReuse decodes two payloads per
// encoding back to back: the second pass exercises the pool's Put/Get cycle,
// including the Close-side Reset(emptyReader) reference release that keeps a
// pooled reader from pinning the previous response-body chain.
func TestCreateDecompressor_BrotliZstdPooledReuse(t *testing.T) {
	t.Parallel()
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 50 * 1024 * 1024,
	}
	proc := newResponseProcessor(config)

	payload := []byte(strings.Repeat("pooled decode round-trip ", 64))

	for _, encoding := range []string{"br", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			for round := 0; round < 2; round++ {
				var buf bytes.Buffer
				switch encoding {
				case "br":
					w := brotli.NewWriter(&buf)
					if _, err := w.Write(payload); err != nil {
						t.Fatalf("round %d: write brotli: %v", round, err)
					}
					if err := w.Close(); err != nil {
						t.Fatalf("round %d: close brotli writer: %v", round, err)
					}
				case "zstd":
					w, err := zstd.NewWriter(&buf)
					if err != nil {
						t.Fatalf("round %d: new zstd writer: %v", round, err)
					}
					if _, err := w.Write(payload); err != nil {
						t.Fatalf("round %d: write zstd: %v", round, err)
					}
					if err := w.Close(); err != nil {
						t.Fatalf("round %d: close zstd writer: %v", round, err)
					}
				}

				rc, err := proc.createDecompressor(bufio.NewReader(&buf), encoding)
				if err != nil {
					t.Fatalf("round %d: createDecompressor: %v", round, err)
				}
				got, err := io.ReadAll(rc)
				if err != nil {
					t.Fatalf("round %d: read decoded: %v", round, err)
				}
				if err := rc.Close(); err != nil {
					t.Fatalf("round %d: close decompressor: %v", round, err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("round %d: decoded payload mismatch", round)
				}
			}
		})
	}
}

// TestResponseProcessor_BrotliZstdBodiesRespectDecompressedCap pins the
// zip-bomb defense for the br/zstd branches: a highly compressible payload
// whose inflated size exceeds MaxDecompressedBodySize must fail the response,
// never buffer unbounded (the same contract the gzip path pins in
// TestResponseProcessor_DecompressionWithSizeLimit).
func TestResponseProcessor_BrotliZstdBodiesRespectDecompressedCap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		encoding string
	}{
		{name: "brotli", encoding: "br"},
		{name: "zstd", encoding: "zstd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			config := &Config{
				Timeout:                 30 * time.Second,
				MaxResponseBodySize:     1 * 1024 * 1024,
				MaxDecompressedBodySize: 1 * 1024 * 1024,
			}
			proc := newResponseProcessor(config)

			var buf bytes.Buffer
			payload := []byte(strings.Repeat("A", 4*1024*1024)) // inflates past the 1MB cap
			switch tt.encoding {
			case "br":
				w := brotli.NewWriter(&buf)
				if _, err := w.Write(payload); err != nil {
					t.Fatalf("write brotli: %v", err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("close brotli writer: %v", err)
				}
			case "zstd":
				w, err := zstd.NewWriter(&buf)
				if err != nil {
					t.Fatalf("new zstd writer: %v", err)
				}
				if _, err := w.Write(payload); err != nil {
					t.Fatalf("write zstd: %v", err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("close zstd writer: %v", err)
				}
			}

			httpResponse := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header: http.Header{
					"Content-Type":     []string{"text/plain"},
					"Content-Encoding": []string{tt.encoding},
				},
				Body:    io.NopCloser(&buf),
				Request: &http.Request{},
			}

			_, err := proc.Process(httpResponse)
			if err == nil {
				t.Fatal("expected decompressed-size-cap error, got nil")
			}
			if !strings.Contains(err.Error(), "decompressed response body exceeds limit") {
				t.Errorf("error = %q, want the decompressed-cap message", err.Error())
			}
		})
	}
}

// TestBrotliZstdPoolNewUsable pins the br/zstd pool New contracts (see
// TestGzipReaderPoolNewUsable): non-nil, Reset-able objects — in particular
// zstd's option-less NewReader must not slip a typed-nil decoder past the
// pool's type assertion.
func TestBrotliZstdPoolNewUsable(t *testing.T) {
	t.Parallel()

	rawBr, ok := brotliReaderPool.New().(*brotli.Reader)
	if !ok || rawBr == nil {
		t.Fatalf("brotliReaderPool.New must return a non-nil *brotli.Reader, got %T (%v)", rawBr, rawBr)
	}

	rawZ, ok := zstdDecoderPool.New().(*zstd.Decoder)
	if !ok || rawZ == nil {
		t.Fatalf("zstdDecoderPool.New must return a non-nil *zstd.Decoder, got %T (%v)", rawZ, rawZ)
	}
}

// ============================================================================
// POOL REGRESSION TESTS (P-001)
// ============================================================================

// TestGzipReaderPoolNewUsable pins the gzipReaderPool.New contract: it must
// return a non-nil *gzip.Reader that Reset can (re)initialize. The original
// implementation built it via gzip.NewReader(bytes.NewReader(nil)), which
// fails header parsing on the empty stream and returns (nil, io.EOF) — the
// discarded error silently produced a nil New that disabled the pool, so
// every compressed response allocated a fresh decompressor stack. A plain
// functional test cannot catch this regression (the fallback path is
// behaviorally identical, only slower), so the pool object is asserted
// directly.
func TestGzipReaderPoolNewUsable(t *testing.T) {
	raw, ok := gzipReaderPool.New().(*gzip.Reader)
	if !ok || raw == nil {
		t.Fatalf("gzipReaderPool.New must return a non-nil *gzip.Reader, got %T (%v)", raw, raw)
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte("pool reuse payload")); err != nil {
		t.Fatalf("seed gzip data: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close seed writer: %v", err)
	}

	if err := raw.Reset(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("Reset on a pool-fresh reader must succeed on valid gzip data: %v", err)
	}
	body, err := io.ReadAll(raw)
	if err != nil {
		t.Fatalf("read through pool-fresh reader: %v", err)
	}
	if string(body) != "pool reuse payload" {
		t.Fatalf("unexpected decompressed body %q", body)
	}
}

// TestBufioReaderPoolRoundtrip verifies that a recycled *bufio.Reader reads
// only from its new source: stale buffered bytes from the previous response
// must be unreachable after putBufioReader's Reset.
func TestBufioReaderPoolRoundtrip(t *testing.T) {
	br := getBufioReader(strings.NewReader("first-response-bytes"))
	if _, err := io.ReadAll(br); err != nil {
		t.Fatalf("drain first reader: %v", err)
	}
	putBufioReader(br)

	// Whether the pool hands back the same object or a fresh one, the next
	// reader must expose only the new source's bytes.
	br2 := getBufioReader(strings.NewReader("second"))
	got, err := io.ReadAll(br2)
	if err != nil {
		t.Fatalf("read recycled reader: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("recycled bufio leaked stale bytes: got %q, want %q", got, "second")
	}
	putBufioReader(br2)
}

// (The pooled reader/wrapper mechanics tests — TestPooledReaders_ReadEOF,
// TestPooledLimitReader, TestPooledGzipReader_Close, TestPooledFlateReader,
// TestPooledReaders_Close, TestPooledBodyWrappers_ConcurrentClose — moved to
// pooled_readers_test.go, which now owns that subject area.)

func TestCreateDecompressor_FlateNonResetter(t *testing.T) {
	// Clear pools to ensure clean state
	clearResponsePools()

	config := &Config{Timeout: 30 * time.Second}
	processor := newResponseProcessor(config)

	// Put a non-Resetter io.ReadCloser into the flate pool
	flateReaderPool.Put(io.NopCloser(bytes.NewReader([]byte("dummy"))))

	// When createDecompressor gets this non-Resetter, it should fall through
	// to creating a new flate.NewReader
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = fw.Write([]byte("flate test"))
	_ = fw.Close()

	decompressor, err := processor.createDecompressor(bufio.NewReader(bytes.NewReader(buf.Bytes())), "deflate")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	data, err := io.ReadAll(decompressor)
	if err != nil {
		t.Fatalf("Failed to read decompressed data: %v", err)
	}

	if string(data) != "flate test" {
		t.Errorf("Expected 'flate test', got %q", string(data))
	}
	_ = decompressor.Close()
}

func TestCreateDecompressor_GzipDirectNewReader(t *testing.T) {
	// Test the fallback path where pool returns a wrong type.
	// Clear the pool and put a non-*gzip.Reader value in it.
	clearResponsePools()
	gzipReaderPool.Put("not a gzip reader") //nolint:staticcheck // intentional wrong-type poisoning // wrong type

	config := &Config{Timeout: 30 * time.Second}
	processor := newResponseProcessor(config)

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte("direct gzip"))
	_ = gw.Close()

	decompressor, err := processor.createDecompressor(bufio.NewReader(bytes.NewReader(buf.Bytes())), "gzip")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	data, err := io.ReadAll(decompressor)
	if err != nil {
		t.Fatalf("Failed to read: %v", err)
	}

	if string(data) != "direct gzip" {
		t.Errorf("Expected 'direct gzip', got %q", string(data))
	}
	_ = decompressor.Close()
}

// TestCreateDecompressor_PooledResetPaths pins the POOLED decompressor arms
// deterministically. clearResponsePools guarantees Get() returns the pool-New
// value (so the pooled Reset path is taken, not the fresh-reader fallback),
// which the ordinary end-to-end decompression tests only reach when the pool
// happens to be warm.
func TestCreateDecompressor_PooledResetPaths(t *testing.T) {
	gzipWire := func(t *testing.T, payload string) []byte {
		t.Helper()
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write([]byte(payload)); err != nil {
			t.Fatalf("seed gzip writer: %v", err)
		}
		if err := gw.Close(); err != nil {
			t.Fatalf("close gzip writer: %v", err)
		}
		return buf.Bytes()
	}

	flateWire := func(t *testing.T, payload string) []byte {
		t.Helper()
		var buf bytes.Buffer
		fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
		if _, err := fw.Write([]byte(payload)); err != nil {
			t.Fatalf("seed flate writer: %v", err)
		}
		if err := fw.Close(); err != nil {
			t.Fatalf("close flate writer: %v", err)
		}
		return buf.Bytes()
	}

	config := &Config{Timeout: 30 * time.Second}
	processor := newResponseProcessor(config)

	t.Run("pooled gzip reader is reset and reused", func(t *testing.T) {
		clearResponsePools() // Get() now deterministically returns the pool-New reader

		decompressor, err := processor.createDecompressor(
			bufio.NewReader(bytes.NewReader(gzipWire(t, "pooled gzip payload"))), "gzip")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, isPooled := decompressor.(*pooledGzipReader); !isPooled {
			t.Fatalf("decompressor = %T, want the pooled *pooledGzipReader wrapper", decompressor)
		}
		data, err := io.ReadAll(decompressor)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(data) != "pooled gzip payload" {
			t.Errorf("data = %q, want %q", data, "pooled gzip payload")
		}
		_ = decompressor.Close()
	})

	t.Run("pooled gzip Reset failure surfaces as gzip reset error", func(t *testing.T) {
		clearResponsePools()

		// Reset parses the gzip header immediately; garbage fails it.
		_, err := processor.createDecompressor(bufio.NewReader(strings.NewReader("definitely not gzip")), "gzip")
		if err == nil {
			t.Fatal("expected Reset failure for invalid gzip data, got nil")
		}
		if !strings.Contains(err.Error(), "gzip reset") {
			t.Errorf("error = %v, want the 'gzip reset' wording (Reset may have consumed header bytes)", err)
		}
	})

	t.Run("pooled flate reader is reset and reused", func(t *testing.T) {
		clearResponsePools()

		decompressor, err := processor.createDecompressor(
			bufio.NewReader(bytes.NewReader(flateWire(t, "pooled flate payload"))), "deflate")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, isPooled := decompressor.(*pooledFlateReader); !isPooled {
			t.Fatalf("decompressor = %T, want the pooled *pooledFlateReader wrapper", decompressor)
		}
		data, err := io.ReadAll(decompressor)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(data) != "pooled flate payload" {
			t.Errorf("data = %q, want %q", data, "pooled flate payload")
		}
		_ = decompressor.Close()
	})

	t.Run("pooled flate Reset failure falls back to a fresh reader", func(t *testing.T) {
		// Replace the pool wholesale so New hands out the failing resetter:
		// unlike a plain Put (which a GC pass can drop before Get), the New
		// route is deterministic.
		fake := &failingResetter{inner: bytes.NewReader(nil)}
		flateReaderPool = sync.Pool{New: func() any { return fake }}
		defer clearResponsePools()

		wire := flateWire(t, "fallback flate payload")

		decompressor, err := processor.createDecompressor(bufio.NewReader(bytes.NewReader(wire)), "deflate")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		data, err := io.ReadAll(decompressor)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(data) != "fallback flate payload" {
			t.Errorf("data = %q, want %q (Reset failure must fall back to a fresh reader)", data, "fallback flate payload")
		}
		_ = decompressor.Close()
		if fake.resetAttempts != 1 {
			t.Errorf("Reset attempts = %d, want 1", fake.resetAttempts)
		}
		if fake.closes != 1 {
			t.Errorf("poisoned reader closed %d times, want 1 (closed and discarded, not pooled)", fake.closes)
		}
	})
}

// failingResetter is an io.ReadCloser + flate.Resetter whose Reset always
// fails, for driving the pooled-flate Reset-failure fallback deterministically.
type failingResetter struct {
	inner         io.Reader
	resetAttempts int
	closes        int
}

func (f *failingResetter) Read(p []byte) (int, error) { return f.inner.Read(p) }
func (f *failingResetter) Close() error {
	f.closes++
	return nil
}
func (f *failingResetter) Reset(r io.Reader, dict []byte) error {
	f.resetAttempts++
	_ = r
	_ = dict
	return errors.New("reset always fails")
}

// ============================================================================
// DEFLATE/ZLIB RESPONSE DECODING (from the former response_deflate_zlib_test.go)
// ============================================================================

// TestResponseProcessor_ZlibWrappedDeflate pins the buffered pipeline's
// handling of the RFC 9110 canonical "deflate" form (zlib-wrapped). Before
// the shared compression sniffer this decoded as raw flate and failed with
// "flate: corrupt input before offset 5".
func TestResponseProcessor_ZlibWrappedDeflate(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 1024 * 1024,
	}
	processor := newResponseProcessor(config)

	const payload = "hello zlib-wrapped deflate"
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}

	httpResponse := &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Header: http.Header{
			"Content-Type":     []string{"text/plain"},
			"Content-Encoding": []string{"deflate"},
		},
		Body:    io.NopCloser(&buf),
		Request: &http.Request{},
	}

	resp, err := processor.Process(httpResponse)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if got := resp.Body(); got != payload {
		t.Errorf("Body = %q, want %q", got, payload)
	}
}

// TestResponseProcessor_DeflateFDICTRejected pins the fail-loud posture for
// a zlib stream with the FDICT bit set: the stdlib zlib reader consumes the
// 4-byte dictionary id before failing, so a raw-flate fallback would decode
// from mid-payload. The response must error with ErrZlibUnsupported.
func TestResponseProcessor_DeflateFDICTRejected(t *testing.T) {
	config := &Config{
		Timeout:             30 * time.Second,
		MaxResponseBodySize: 1024 * 1024,
	}
	processor := newResponseProcessor(config)

	// CMF 0x78 (CM=8, CINFO=7) + FLG 0x20 (FDICT, FCHECK valid —
	// 0x7820 = 30752 = 31*992), dictionary id, payload never reached.
	body := []byte{0x78, 0x20, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD}

	httpResponse := &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Header: http.Header{
			"Content-Type":     []string{"text/plain"},
			"Content-Encoding": []string{"deflate"},
		},
		Body:    io.NopCloser(bytes.NewReader(body)),
		Request: &http.Request{},
	}

	if _, err := processor.Process(httpResponse); !errors.Is(err, compression.ErrZlibUnsupported) {
		t.Fatalf("err = %v, want ErrZlibUnsupported", err)
	}
}

// TestResponseProcessor_CompressedDeclaredLengthNotCappedByDecompressedLimit
// pins the identity-only scope of readBody's declared-length fail-fast: for a
// compressed response, Content-Length counts COMPRESSED bytes while
// MaxDecompressedBodySize caps the INFLATED size, so a declared length above
// the decompressed cap must NOT be rejected up front when the body inflates
// within the cap. Declared compressed size says nothing about inflated size —
// the exact confusion the !isCompressed gate on the fail-fast prevents.
func TestResponseProcessor_CompressedDeclaredLengthNotCappedByDecompressedLimit(t *testing.T) {
	// 200 bytes of repeated text gzip-compress to a few dozen bytes; declare
	// Content-Length 5000 (above the 300-byte decompressed cap, a legal lie
	// for this construct) while the inflated size (200) stays within it.
	largeData := strings.Repeat("A", 200)

	var buf bytes.Buffer
	gzipWriter := gzip.NewWriter(&buf)
	if _, err := gzipWriter.Write([]byte(largeData)); err != nil {
		t.Fatalf("Failed to write gzip data: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("Failed to close gzip writer: %v", err)
	}
	compressed := append([]byte(nil), buf.Bytes()...) // stable copy for the body

	config := &Config{
		Timeout:                 30 * time.Second,
		MaxResponseBodySize:     50 * 1024 * 1024,
		MaxDecompressedBodySize: 300,
	}
	processor := newResponseProcessor(config)

	httpResponse := &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Header: http.Header{
			"Content-Type":     []string{"text/plain"},
			"Content-Encoding": []string{"gzip"},
		},
		Body:          io.NopCloser(bytes.NewReader(compressed)),
		ContentLength: 5000, // declared compressed size above the decompressed cap
		Request:       &http.Request{},
	}

	resp, err := processor.Process(httpResponse)
	if err != nil {
		t.Fatalf("compressed response with declared length above the decompressed cap must not be rejected up front: %v", err)
	}
	if got := string(resp.RawBody()); got != largeData {
		t.Errorf("decompressed body mismatch: got %d bytes, want %d", len(got), len(largeData))
	}
	ReleaseResponse(resp)
}
