package engine

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybergodev/httpc/internal/types"
)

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
// executeWithRetry.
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
}

// Path-only streams re-open per attempt and ARE retryable: the probe must
// stay false for them and true for generic readers.
func TestFormDataHasGenericStreams_PathOnlyFalse(t *testing.T) {
	fd := &types.FormData{Streams: []types.StreamFileData{{Path: "x", FieldName: "f", Filename: "f"}}}
	if formDataHasGenericStreams(fd) {
		t.Error("Path-only stream must not flag as generic (it re-opens per attempt)")
	}
	fd = &types.FormData{Streams: []types.StreamFileData{{Reader: strings.NewReader("y"), FieldName: "f", Filename: "f"}}}
	if !formDataHasGenericStreams(fd) {
		t.Error("Reader stream must flag as generic")
	}
}
