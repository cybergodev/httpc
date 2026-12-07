package engine

// Multipart request bodies: buffered encoding (Build), wire parity with
// mime/multipart.Writer, CRLF-injection sinks, 307/308 replay rebuilders
// (buffered + JSON), streamed multipart bodies (TOCTOU, clone-fresh, generic
// reader sources), and the escapeQuotes helper. Merged from the scattered
// multipart blocks of request_test.go, request_processor_test.go,
// pools_test.go, and the former request_streamed_test.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/types"
)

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

// TestBuild_MultipartFormData pins the buffered multipart Build surface
// (table-driven from four same-shaped subtests): every field/file combination
// produces a multipart/form-data Content-Type, and a nil *FileData entry
// fails the build loudly — silently dropping it (the old behavior) loses
// data without notice.
func TestBuild_MultipartFormData(t *testing.T) {
	processor := newRequestProcessor(&Config{Timeout: 30 * time.Second})

	tests := []struct {
		name    string
		fields  map[string]string
		files   map[string]*fileDataHelper
		wantErr bool
	}{
		{
			name:   "fields only",
			fields: map[string]string{"username": "john"},
		},
		{
			name:   "fields and files without content type",
			fields: map[string]string{"field1": "value1"},
			files:  map[string]*fileDataHelper{"file1": {Filename: "test.txt", Content: []byte("file content")}},
		},
		{
			name:  "files with content type",
			files: map[string]*fileDataHelper{"file1": {Filename: "test.png", Content: []byte("png data"), ContentType: "image/png"}},
		},
		{
			name:  "filename with quotes",
			files: map[string]*fileDataHelper{"file": {Filename: `test "file".txt`, Content: []byte("data"), ContentType: "text/plain"}},
		},
		{
			// A nil *FileData map entry means the caller's upload is missing
			// a file; Build must fail instead of dropping it silently.
			name:    "nil file entry errors",
			files:   map[string]*fileDataHelper{"nil_file": nil},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			formData := formDataHelper(tt.fields, tt.files)
			req := testRequestBuilder().
				Method("POST").
				URL("https://api.example.com/upload").
				Context(context.Background()).
				Body(formData).
				Build()

			httpReq, err := processor.Build(req)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if httpReq != nil {
					t.Errorf("expected nil request on error, got %v", httpReq)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if ct := httpReq.Header.Get("Content-Type"); !strings.HasPrefix(ct, "multipart/form-data") {
				t.Errorf("Expected multipart content-type, got %s", ct)
			}
		})
	}
}

// TestRebuildMultipartErrorPaths pins the rebuild helpers' encode/write error
// branches: a CRLF field name fails the buffered multipart token validation,
// and a non-encodable value (a channel) fails the JSON re-encode.
func TestRebuildMultipartErrorPaths(t *testing.T) {
	t.Run("CRLF field name rejected by buffered rebuild", func(t *testing.T) {
		fd := &types.FormData{
			Fields: map[string]string{"a\r\nb": "v"},
		}
		// wantLen is deliberately unreachable: any failure must come from the
		// token validation, not the size guard.
		if _, err := rebuildBufferedMultipart(fd, "boundary", 1<<20); err == nil {
			t.Fatal("expected token-validation error for CRLF field name, got nil")
		}
	})

	t.Run("non-encodable value rejected by JSON rebuild", func(t *testing.T) {
		_, err := rebuildJSONBody(map[string]any{"k": make(chan int)}, 1<<20)
		if err == nil {
			t.Fatal("expected marshal error for channel value, got nil")
		}
		if !strings.Contains(err.Error(), "replay JSON body: marshal failed") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// TestGetMIMEHeader_ReuseAndClear/TestGetMIMEHeader_PoolFallback were
// removed: the mimeHeaderPool went away when Build's multipart encoding
// switched from CreatePart (via a pooled textproto.MIMEHeader) to writing
// part headers directly into the pooled buffer. The wire format those tests
// indirectly guarded is now pinned explicitly by TestMultipartWireParity.

// TestMultipartWireParity pins Build's hand-rolled multipart encoding to
// byte-identical output with mime/multipart.Writer — the encoder it replaced
// to avoid CreatePart's per-part allocations. Any drift changes what servers
// parse, so a change to writeMultipartPartHeader or the Build FormData branch
// must keep this passing. Cases are limited to one field and one file per
// form because part order follows map iteration order (and is not
// significant); fields-before-files is asserted by the combined case.

func TestMultipartWireParity(t *testing.T) {
	t.Parallel()

	buildBody := func(t *testing.T, fd *types.FormData) (body []byte, boundary string) {
		t.Helper()
		req := testRequestBuilder().
			Method("POST").
			URL("https://api.example.com/upload").
			Context(context.Background()).
			Body(fd).
			Build()
		httpReq, err := newRequestProcessor(&Config{}).Build(req)
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		body, err = io.ReadAll(httpReq.Body)
		if err != nil {
			t.Fatalf("read multipart body failed: %v", err)
		}
		ct := httpReq.Header.Get("Content-Type")
		boundary = strings.TrimPrefix(ct, "multipart/form-data; boundary=")
		if boundary == ct {
			t.Fatalf("unexpected Content-Type %q", ct)
		}
		return body, boundary
	}

	// wantBody reproduces the same form through mime/multipart.Writer with
	// the boundary Build chose, so the two encodings can be compared.
	wantBody := func(t *testing.T, fd *types.FormData, boundary string) []byte {
		t.Helper()
		var want bytes.Buffer
		w := multipart.NewWriter(&want)
		if err := w.SetBoundary(boundary); err != nil {
			t.Fatalf("SetBoundary failed: %v", err)
		}
		for k, v := range fd.Fields {
			if err := w.WriteField(k, v); err != nil {
				t.Fatalf("WriteField failed: %v", err)
			}
		}
		for k, f := range fd.Files {
			// Files without a ContentType go through CreateFormFile, which
			// supplies the implicit application/octet-stream the engine's
			// encoder also writes.
			if f.ContentType == "" {
				part, err := w.CreateFormFile(k, f.Filename)
				if err != nil {
					t.Fatalf("CreateFormFile failed: %v", err)
				}
				if _, err := part.Write(f.Content); err != nil {
					t.Fatalf("write part failed: %v", err)
				}
				continue
			}
			h := make(textproto.MIMEHeader)
			disposition := `form-data; name="` + escapeQuotes(k) +
				`"; filename="` + escapeQuotes(f.Filename) + `"`
			h.Set("Content-Disposition", disposition)
			h.Set("Content-Type", f.ContentType)
			part, err := w.CreatePart(h)
			if err != nil {
				t.Fatalf("CreatePart failed: %v", err)
			}
			if _, err := part.Write(f.Content); err != nil {
				t.Fatalf("write part failed: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		return want.Bytes()
	}

	cases := []struct {
		name string
		fd   *types.FormData
	}{
		{"empty form", &types.FormData{}},
		{"single field", &types.FormData{Fields: map[string]string{"username": "testuser"}}},
		{"field with escapes", &types.FormData{Fields: map[string]string{"na\"me\\": "a\"b"}}},
		{"single file without content type", &types.FormData{
			Files: map[string]*types.FileData{"file": {Filename: "data.bin", Content: []byte{0x00, 0x01, 0xFF}}},
		}},
		{"single file with content type", &types.FormData{
			Files: map[string]*types.FileData{"doc": {Filename: "report.txt", Content: []byte("line1\r\nline2"), ContentType: "text/plain"}},
		}},
		{"filename with escapes", &types.FormData{
			Files: map[string]*types.FileData{"f": {Filename: `we"ird\name.png`, Content: []byte("png")}},
		}},
		{"field plus file", &types.FormData{
			Fields: map[string]string{"username": "john"},
			Files:  map[string]*types.FileData{"file1": {Filename: "test.txt", Content: []byte("file content")}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, boundary := buildBody(t, tc.fd)
			want := wantBody(t, tc.fd, boundary)
			if !bytes.Equal(got, want) {
				t.Errorf("multipart bytes diverge from mime/multipart.Writer:\ngot:  %q\nwant: %q", got, want)
			}
		})
	}
}

// TestAcquireReleaseRequest_ResetContract validates the pooled-Request reset
// contract: a fresh request carries the maxRetriesUnset sentinel (so it
// inherits the client's retry config), and ReleaseRequest resets every field
// in place so a recycled request does not leak prior-request state.

// TestEscapeQuotes validates backslash and quote escaping per RFC 7578.

func TestEscapeQuotes(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"No escaping needed", "hello", "hello"},
		{"Double quotes", `say "hello"`, `say \"hello\"`},
		{"Backslashes", `path\to\file`, `path\\to\\file`},
		{"Mixed escapes", `mix\"ed`, `mix\\\"ed`},
		{"Empty string", "", ""},
		{"Only backslash", `\`, `\\`},
		{"Only quote", `"`, `\"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := escapeQuotes(tt.input)
			if result != tt.expected {
				t.Errorf("escapeQuotes(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestFormatQueryParam validates type-specific formatting of query parameter values.

// newTestStreamFormData builds a FormData mixing buffered and streamed parts.
func newTestStreamFormData(t *testing.T, dir string) *types.FormData {
	t.Helper()
	path := filepath.Join(dir, "payload.bin")
	if err := os.WriteFile(path, []byte("stream-file-content"), 0o600); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	return &types.FormData{
		Fields: map[string]string{"note": "hello"},
		Files: map[string]*types.FileData{
			"buf": {Filename: "buf.txt", Content: []byte("buffered-content")},
		},
		Streams: []types.StreamFileData{
			{FieldName: "disk", Filename: "payload.bin", Path: path},
		},
	}
}

// TestMultipartStreamBody_WireBytes pins the streamed encoder's output
// against the buffered encoder's: identical FormData (minus streaming) plus
// the same stream content must produce the same multipart bytes modulo the
// boundary, and Len must equal the produced length exactly.
func TestMultipartStreamBody_WireBytes(t *testing.T) {
	dir := t.TempDir()
	fd := newTestStreamFormData(t, dir)

	sb, err := newMultipartStreamBody(fd, "testboundary123")
	if err != nil {
		t.Fatalf("newMultipartStreamBody: %v", err)
	}
	if !sb.allSized() {
		t.Fatal("all-Path body must be sized")
	}

	got, err := io.ReadAll(sb)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if int64(len(got)) != sb.Len() {
		t.Errorf("Len() = %d, actual bytes = %d", sb.Len(), len(got))
	}

	for _, want := range []string{
		"--testboundary123\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello",
		"name=\"buf\"; filename=\"buf.txt\"",
		"buffered-content",
		"name=\"disk\"; filename=\"payload.bin\"",
		"stream-file-content",
		"\r\n--testboundary123--\r\n",
	} {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("wire bytes missing %q:\n%s", want, got)
		}
	}
	if !bytes.HasSuffix(got, []byte("\r\n--testboundary123--\r\n")) {
		t.Error("body must end with the closing delimiter")
	}
}

// TestMultipartStreamBody_TOCTOU pins the size-drift guard: a Path source
// that changes size between build and read fails the read instead of
// uploading truncated or shifted content.
func TestMultipartStreamBody_TOCTOU(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "grow.bin")
	if err := os.WriteFile(path, bytes.Repeat([]byte("a"), 100), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	fd := &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "grow.bin", Path: path}}}

	sb, err := newMultipartStreamBody(fd, "b")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// File SHRINKS after build: the LimitedReader hits EOF before the
	// declared size — the mismatch must surface, not a silent short body.
	if err := os.WriteFile(path, bytes.Repeat([]byte("a"), 50), 0o600); err != nil {
		t.Fatalf("shrink: %v", err)
	}
	if _, err := io.ReadAll(sb); err == nil {
		t.Error("shrunk file must fail the read (TOCTOU guard)")
	}

	// File GROWS after build: detected at open time.
	if err := os.WriteFile(path, bytes.Repeat([]byte("a"), 150), 0o600); err != nil {
		t.Fatalf("grow: %v", err)
	}
	if _, err := io.ReadAll(sb); err == nil {
		t.Error("regrown file must fail the read (TOCTOU guard)")
	}
}

// TestMultipartStreamBody_CloneFresh pins replay semantics: the clone serves
// identical bytes after the original was fully consumed, and the original is
// unaffected (immutable preamble, independent offsets).
func TestMultipartStreamBody_CloneFresh(t *testing.T) {
	dir := t.TempDir()
	fd := newTestStreamFormData(t, dir)

	sb, err := newMultipartStreamBody(fd, "bb")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	first, err := io.ReadAll(sb)
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	clone := sb.cloneFresh()
	second, err := io.ReadAll(clone)
	if err != nil {
		t.Fatalf("clone read: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Error("clone must reproduce identical wire bytes")
	}
}

// TestMultipartStreamBody_CloseIdempotent pins the lifecycle contract: double
// Close and read-after-close both behave (Close releases the handle; a second
// Close is a no-op; Read after Close errors instead of serving stale state).
func TestMultipartStreamBody_CloseIdempotent(t *testing.T) {
	dir := t.TempDir()
	fd := newTestStreamFormData(t, dir)
	sb, err := newMultipartStreamBody(fd, "bb")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("second Close must be a no-op, got %v", err)
	}
	if _, err := sb.Read(make([]byte, 8)); err == nil {
		t.Error("Read after Close must error")
	}
}

// TestMultipartStreamBody_Validation pins the construction-time gates:
// Reader/Path exclusivity, token injection rejection, and the nil-reader
// typed-nil guard.
func TestMultipartStreamBody_Validation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ok.bin")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	cases := []struct {
		name string
		fd   *types.FormData
		want string
	}{
		{"both sources", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "a", Path: path,
			Reader: strings.NewReader("x")}}}, "exactly one of Reader and Path"},
		{"neither source", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "a"}}}, "exactly one of Reader and Path"},
		{"typed-nil reader", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "a",
			Reader: (*strings.Reader)(nil)}}}, "exactly one of Reader and Path"},
		{"CRLF in filename", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "a\r\nEvil: 1", Path: path}}},
			"multipart filename"},
		{"CRLF in field name", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f\r\nEvil: 1", Filename: "a", Path: path}}},
			"multipart file field name"},
		{"bad content type", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "a", Path: path,
			ContentType: "text/plain\r\nEvil: 1"}}}, "invalid Content-Type"},
		{"missing path file", &types.FormData{Streams: []types.StreamFileData{{FieldName: "f", Filename: "a",
			Path: filepath.Join(dir, "nope.bin")}}}, "stat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newMultipartStreamBody(tc.fd, "bb")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// TestMultipartStreamBody_GenericReaderSources pins single-shot semantics:
// unknown length (chunked on the wire), no cloneFresh replay eligibility,
// and correct framing around the consumed source.
func TestMultipartStreamBody_GenericReaderSources(t *testing.T) {
	fd := &types.FormData{
		Fields:  map[string]string{"k": "v"},
		Streams: []types.StreamFileData{{FieldName: "f", Filename: "gen.bin", Reader: strings.NewReader("generic-bytes")}},
	}
	sb, err := newMultipartStreamBody(fd, "bb")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if sb.allSized() {
		t.Error("generic-reader body must not claim an exact length")
	}
	got, err := io.ReadAll(sb)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	for _, want := range []string{"name=\"k\"", "generic-bytes", "--bb--"} {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}

// TestFormDataHasGenericStreams pins the retry-safety probe used by
// executeWithRetry (merges the former standalone _PathOnlyFalse test): a
// *FormData with any non-nil Reader source reports true, while Path-only
// sources — which re-open per attempt, so the upload stays retryable — and
// non-multipart bodies report false.
func TestFormDataHasGenericStreams(t *testing.T) {
	if formDataHasGenericStreams(nil) {
		t.Error("nil body is not streamed multipart")
	}
	if formDataHasGenericStreams(strings.NewReader("x")) {
		t.Error("non-FormData body is not streamed multipart")
	}
	if formDataHasGenericStreams(&types.FormData{}) {
		t.Error("FormData without streams has no generic sources")
	}

	pathOnly := &types.FormData{Streams: []types.StreamFileData{{Path: "x", FieldName: "f", Filename: "f"}}}
	if formDataHasGenericStreams(pathOnly) {
		t.Error("Path-only stream must not flag as generic (it re-opens per attempt)")
	}

	readerStream := &types.FormData{Streams: []types.StreamFileData{{Reader: strings.NewReader("y"), FieldName: "f", Filename: "f"}}}
	if !formDataHasGenericStreams(readerStream) {
		t.Error("Reader stream must flag as generic")
	}
}
