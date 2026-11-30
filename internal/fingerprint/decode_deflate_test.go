package fingerprint

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/cybergodev/httpc/internal/compression"
)

// TestDecodeResponse_ZlibWrappedDeflate pins the fingerprint path's handling
// of the RFC 9110 canonical "deflate" form (zlib-wrapped) through the shared
// compression decoder.
func TestDecodeResponse_ZlibWrappedDeflate(t *testing.T) {
	const payload = "hello zlib-wrapped deflate"
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}

	resp := &http.Response{
		Header: http.Header{"Content-Encoding": []string{"deflate"}},
		Body:   io.NopCloser(bytes.NewReader(buf.Bytes())),
	}
	if err := decodeResponse(resp); err != nil {
		t.Fatalf("decodeResponse: %v", err)
	}

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read decoded body: %v", err)
	}
	if string(got) != payload {
		t.Errorf("decoded body = %q, want %q", got, payload)
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("Content-Encoding not stripped after decode: %q", resp.Header.Get("Content-Encoding"))
	}
}

// TestDecodeResponse_DeflateFDICTRejected pins the fail-loud posture: a zlib
// stream with the FDICT bit set must fail the decode (shared
// ErrZlibUnsupported) instead of being decoded from mid-payload after the
// stdlib reader drains the dictionary id.
func TestDecodeResponse_DeflateFDICTRejected(t *testing.T) {
	// CMF 0x78 + FLG 0x20 (FDICT, FCHECK valid), dictionary id, payload.
	body := []byte{0x78, 0x20, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD}

	resp := &http.Response{
		Header: http.Header{"Content-Encoding": []string{"deflate"}},
		Body:   io.NopCloser(bytes.NewReader(body)),
	}
	if err := decodeResponse(resp); !errors.Is(err, compression.ErrZlibUnsupported) {
		t.Fatalf("err = %v, want ErrZlibUnsupported", err)
	}
}
