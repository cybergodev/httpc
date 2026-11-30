package engine

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/compression"
)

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
