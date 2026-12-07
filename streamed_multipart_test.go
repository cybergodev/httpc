package httpc

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newStreamTestClient builds a DefaultConfig client that may reach the
// loopback test servers, with the given retry knobs.
func newStreamTestClient(t *testing.T, maxRetries int, retryNonIdempotent bool) Client {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	cfg.Retry.MaxRetries = maxRetries
	cfg.Retry.Delay = time.Millisecond
	cfg.Retry.RetryNonIdempotent = retryNonIdempotent
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// writeStreamFixture writes content to a temp file and returns its path.
func writeStreamFixture(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path
}

// TestWithFileStream_UploadsAndParses pins the end-to-end streamed upload:
// fields and streamed content arrive intact at an httptest server parsing a
// real multipart body (chunked on the wire — no Content-Length).
func TestWithFileStream_UploadsAndParses(t *testing.T) {
	var gotCL int64
	var gotField, gotFile string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCL = r.ContentLength
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("server ParseMultipartForm: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotField = r.FormValue("note")
		f, _, err := r.FormFile("up")
		if err == nil {
			b, _ := io.ReadAll(f)
			gotFile = string(b)
			_ = f.Close() // best-effort test cleanup
		} else {
			t.Errorf("server FormFile: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newStreamTestClient(t, 0, false)
	result, err := client.Post(server.URL,
		WithFormData(&FormData{Fields: map[string]string{"note": "streamed"}}),
		WithFileStream("up", "data.bin", strings.NewReader("stream-payload-42")),
	)
	if err != nil {
		t.Fatalf("POST streamed multipart: %v", err)
	}
	if result.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d", result.StatusCode())
	}
	if gotField != "streamed" {
		t.Errorf("field = %q, want streamed", gotField)
	}
	if gotFile != "stream-payload-42" {
		t.Errorf("file = %q", gotFile)
	}
	if gotCL > 0 {
		t.Errorf("generic-reader stream must be chunked, got Content-Length %d", gotCL)
	}
}

// TestWithFileFromPath_ExactContentLength pins the all-Path path: the
// request carries an exact Content-Length and the server parses the body.
func TestWithFileFromPath_ExactContentLength(t *testing.T) {
	content := strings.Repeat("0123456789", 100) // 1 KiB
	path := writeStreamFixture(t, "exact.bin", content)

	var gotCL int64
	var gotBytes int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCL = r.ContentLength
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("ParseMultipartForm: %v", err)
		} else if f, _, err := r.FormFile("up"); err == nil {
			b, _ := io.ReadAll(f)
			gotBytes = len(b)
			_ = f.Close() // best-effort test cleanup
		} else {
			t.Errorf("FormFile: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newStreamTestClient(t, 0, false)
	result, err := client.Put(server.URL, WithFileFromPath("up", path))
	if err != nil {
		t.Fatalf("PUT streamed-from-disk: %v", err)
	}
	if result.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d", result.StatusCode())
	}
	if gotCL <= 0 {
		t.Error("all-Path streamed multipart must send an exact Content-Length")
	}
	if gotBytes != len(content) {
		t.Errorf("server read %d bytes, want %d", gotBytes, len(content))
	}
}

// TestWithFileFromPath_307ReplayBoundaryConsistent pins redirect replay: the
// GetBody re-derivation must serialize with the SAME boundary the preserved
// Content-Type header names — a mismatched boundary would make the final
// server's multipart parse fail.
func TestWithFileFromPath_307ReplayBoundaryConsistent(t *testing.T) {
	path := writeStreamFixture(t, "replay.bin", "replay-content-777")

	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("final server ParseMultipartForm (boundary mismatch?): %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("up")
		if err != nil {
			t.Errorf("FormFile: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(f)
		_ = f.Close() // best-effort test cleanup
		if string(b) != "replay-content-777" {
			t.Errorf("replayed content = %q", b)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer final.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", final.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	client := newStreamTestClient(t, 0, false)
	result, err := client.Post(redirector.URL, WithFileFromPath("up", path))
	if err != nil {
		t.Fatalf("POST through 307: %v", err)
	}
	if result.StatusCode() != http.StatusOK {
		t.Fatalf("final status = %d (replay must follow the redirect)", result.StatusCode())
	}
}

// TestWithFileStream_307NotFollowed pins the single-shot contract: without a
// replayable body the 307 surfaces unfollowed, matching the raw io.Reader
// behavior pinned in redirect_test.go.
func TestWithFileStream_307NotFollowed(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("final server must not be reached with an unreplayable body")
	}))
	defer final.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", final.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	client := newStreamTestClient(t, 0, false)
	result, err := client.Post(redirector.URL,
		WithFileStream("up", "data.bin", strings.NewReader("once")),
	)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	if result.StatusCode() != http.StatusTemporaryRedirect {
		t.Errorf("status = %d, want 307 returned unfollowed", result.StatusCode())
	}
}

// TestWithFileFromPath_RetryReopensPerAttempt pins retry semantics: each
// attempt re-opens the file, and every attempt's body parses with full
// content (the second attempt must not upload an empty part).
func TestWithFileFromPath_RetryReopensPerAttempt(t *testing.T) {
	path := writeStreamFixture(t, "retry.bin", "retry-payload")

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("attempt %d ParseMultipartForm: %v", n, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f, _, err := r.FormFile("up")
		if err != nil {
			t.Errorf("attempt %d FormFile: %v", n, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		b, _ := io.ReadAll(f)
		_ = f.Close() // best-effort test cleanup
		if string(b) != "retry-payload" {
			t.Errorf("attempt %d body = %q (file must be re-opened, not exhausted)", n, b)
		}
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newStreamTestClient(t, 2, false) // PUT is idempotent
	result, err := client.Put(server.URL, WithFileFromPath("up", path))
	if err != nil {
		t.Fatalf("PUT with retries: %v", err)
	}
	if result.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d after retries", result.StatusCode())
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

// TestWithFileStream_RetryRejected pins the fail-fast contract: retries on a
// generic-reader streamed multipart are rejected before any attempt.
func TestWithFileStream_RetryRejected(t *testing.T) {
	var hit atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newStreamTestClient(t, 2, false) // PUT idempotent, retries live
	_, err := client.Put(server.URL,
		WithFileStream("up", "data.bin", strings.NewReader("single-shot")),
	)
	if err == nil || !strings.Contains(err.Error(), "cannot be retried") {
		t.Fatalf("want cannot-be-retried error, got %v", err)
	}
	if hit.Load() {
		t.Error("rejection must happen before the request is sent")
	}
}

// TestWithFileFromPath_SizeLimitPreFlight pins that the pre-send validator
// sizes Path streams (no fail-open) and rejects oversize uploads before the
// network round-trip.
func TestWithFileFromPath_SizeLimitPreFlight(t *testing.T) {
	path := writeStreamFixture(t, "big.bin", strings.Repeat("x", 4096))

	var hit atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	cfg.Security.MaxRequestBodySize = 1024
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Put(server.URL, WithFileFromPath("up", path))
	if err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("want exceeds-limit error, got %v", err)
	}
	if hit.Load() {
		t.Error("oversize stream must be rejected before dialing")
	}
}

// TestWithFileStream_OptionValidation pins the option-layer gates.
func TestWithFileStream_OptionValidation(t *testing.T) {
	client := newStreamTestClient(t, 0, false)

	cases := []struct {
		name string
		call func() error
		want string
	}{
		{"empty field", func() error {
			_, err := client.Post("http://x.example", WithFileStream("", "a.bin", strings.NewReader("x")))
			return err
		}, "field name cannot be empty"},
		{"empty filename", func() error {
			_, err := client.Post("http://x.example", WithFileStream("f", "", strings.NewReader("x")))
			return err
		}, "filename cannot be empty"},
		{"nil reader", func() error {
			_, err := client.Post("http://x.example", WithFileStream("f", "a.bin", nil))
			return err
		}, "stream source cannot be nil"},
		{"traversal filename", func() error {
			_, err := client.Post("http://x.example", WithFileStream("f", "../evil.txt", strings.NewReader("x")))
			return err
		}, "invalid filename"},
		{"path traversal in FromPath", func() error {
			_, err := client.Post("http://x.example", WithFileFromPath("f", "../secret.txt"))
			return err
		}, ""},
		{"directory-ish path", func() error {
			_, err := client.Post("http://x.example", WithFileFromPath("f", "dir/"))
			return err
		}, "invalid file path"},
		{"empty path", func() error {
			_, err := client.Post("http://x.example", WithFileFromPath("f", ""))
			return err
		}, "file path cannot be empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatal("expected validation error")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// TestWithFileStream_DuplicateFieldRejected pins the same-name ambiguity
// guard across Files and Streams.
func TestWithFileStream_DuplicateFieldRejected(t *testing.T) {
	client := newStreamTestClient(t, 0, false)
	path := writeStreamFixture(t, "dup.bin", "x")

	_, err := client.Post("http://x.example",
		WithFile("f", "buf.txt", []byte("b")),
		WithFileStream("f", "gen.bin", strings.NewReader("g")),
	)
	if err == nil || !strings.Contains(err.Error(), "already used by a buffered file part") {
		t.Fatalf("want duplicate-part rejection, got %v", err)
	}

	_, err = client.Post("http://x.example",
		WithFileStream("f", "a.bin", strings.NewReader("g")),
		WithFileFromPath("f", path),
	)
	if err == nil || !strings.Contains(err.Error(), "already used by another stream part") {
		t.Fatalf("want duplicate-stream rejection, got %v", err)
	}

	// Third ordering: stream part first, then a buffered WithFile of the same name.
	// WithFile's merge branch must refuse it exactly like the other two orders.
	_, err = client.Post("http://x.example",
		WithFileStream("f", "a.bin", strings.NewReader("g")),
		WithFile("f", "buf.txt", []byte("b")),
	)
	if err == nil || !strings.Contains(err.Error(), "already used by a stream part") {
		t.Fatalf("want buffered-after-stream rejection, got %v", err)
	}
}

// TestWithFileStream_MixedBodyUpload pins a mixed buffered+streamed upload
// through one FormData: fields, buffered files, and streamed parts all
// arrive (part order fields → files → streams).
func TestWithFileStream_MixedBodyUpload(t *testing.T) {
	path := writeStreamFixture(t, "mix.bin", "from-disk")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("ParseMultipartForm: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var parts []string
		if v := r.FormValue("k"); v != "" {
			parts = append(parts, "k="+v)
		}
		if f, _, err := r.FormFile("buf"); err == nil {
			b, _ := io.ReadAll(f)
			_ = f.Close() // best-effort test cleanup
			parts = append(parts, "buf="+string(b))
		}
		if f, _, err := r.FormFile("disk"); err == nil {
			b, _ := io.ReadAll(f)
			_ = f.Close() // best-effort test cleanup
			parts = append(parts, "disk="+string(b))
		}
		_, _ = fmt.Fprint(w, strings.Join(parts, "|")) // best-effort test response
	}))
	defer server.Close()

	client := newStreamTestClient(t, 0, false)
	result, err := client.Post(server.URL,
		WithFormData(&FormData{Fields: map[string]string{"k": "v"}}),
		WithFile("buf", "b.txt", []byte("in-mem")),
		WithFileFromPath("disk", path),
	)
	if err != nil {
		t.Fatalf("mixed POST: %v", err)
	}
	if got := string(result.Body()); got != "k=v|buf=in-mem|disk=from-disk" {
		t.Errorf("parts = %q", got)
	}
}

// TestWithFileFromPath_ThroughTLSFingerprint pins the fingerprint transport's
// pass-through of streamed bodies: the fork adapter must carry Body/GetBody/
// Content-Length verbatim (adapter.go toForkRequest), and the body's file
// handle must be released after the round trip.
func TestWithFileFromPath_ThroughTLSFingerprint(t *testing.T) {
	defer func() { _ = CloseRoutedClients() }() // best-effort cleanup
	defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

	path := writeStreamFixture(t, "fp.bin", "fingerprint-payload")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("ParseMultipartForm: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("up")
		if err != nil {
			t.Errorf("FormFile: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(f)
		_ = f.Close() // best-effort test cleanup
		_, _ = w.Write(b)
	}))
	defer server.Close()

	result, err := Post(server.URL,
		WithTLSFingerprint("chrome"),
		WithAllowPrivateIPs(true),
		WithFileFromPath("up", path),
	)
	if err != nil {
		t.Fatalf("POST streamed multipart through fingerprint: %v", err)
	}
	if string(result.Body()) != "fingerprint-payload" {
		t.Errorf("server saw %q", result.Body())
	}
}
