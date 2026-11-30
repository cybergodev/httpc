package compression

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"io"
	"testing"
)

// zlibFDICTBody is a zlib-shaped stream with the FDICT bit set:
// CMF 0x78 (CM=8, CINFO=7), FLG 0x20 (FDICT, FCHECK valid —
// 0x7820 = 30752 = 31*992), the 4-byte dictionary id, payload bytes that a
// correct decoder must never reach.
var zlibFDICTBody = []byte{0x78, 0x20, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD}

// zlibBigWindowBody is a zlib-shaped stream with CINFO=8 (window > 32K):
// CMF 0x88 (CM=8, CINFO=8), FLG 0x1C (FCHECK valid — 0x881C = 34844 = 31*1124).
var zlibBigWindowBody = []byte{0x88, 0x1C, 0x00, 0x01, 0x02}

func zlibBody(t *testing.T, payload string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

func flateBody(t *testing.T, payload string) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	if _, err := fw.Write([]byte(payload)); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}
	return buf.Bytes()
}

func TestSniffZlib(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		want ZlibSniff
	}{
		{"valid zlib stream", zlibBody(t, "sniff"), SniffZlib},
		{"raw deflate stream", flateBody(t, "sniff"), SniffNotZlib},
		{"garbage bytes", []byte("not a stream at all"), SniffNotZlib},
		{"single byte", []byte{0x78}, SniffNotZlib},
		{"empty stream", nil, SniffNotZlib},
		{"FDICT zlib header", zlibFDICTBody, SniffZlibUnsupported},
		{"oversized-window zlib header", zlibBigWindowBody, SniffZlibUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClassifyZlib(bufio.NewReader(bytes.NewReader(tt.body))); got != tt.want {
				t.Errorf("ClassifyZlib = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestClassifyZlibDoesNotConsume pins the non-consuming contract: a decoder
// started after the sniff must still see the complete stream.
func TestClassifyZlibDoesNotConsume(t *testing.T) {
	body := zlibBody(t, "peek must not consume")
	br := bufio.NewReader(bytes.NewReader(body))
	if got := ClassifyZlib(br); got != SniffZlib {
		t.Fatalf("ClassifyZlib = %v, want %v", got, SniffZlib)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read after sniff: %v", err)
	}
	if !bytes.Equal(rest, body) {
		t.Errorf("sniff consumed %d of %d bytes", len(body)-len(rest), len(body))
	}
}

func TestNewDeflateReader(t *testing.T) {
	tests := []struct {
		name    string
		body    []byte
		want    string
		wantErr error
	}{
		{"zlib-wrapped decodes", zlibBody(t, "hello zlib-wrapped deflate"), "hello zlib-wrapped deflate", nil},
		{"raw flate decodes", flateBody(t, "hello raw flate"), "hello raw flate", nil},
		{"FDICT zlib rejected", zlibFDICTBody, "", ErrZlibUnsupported},
		{"oversized-window zlib rejected", zlibBigWindowBody, "", ErrZlibUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc, err := NewDeflateReader(bytes.NewReader(tt.body))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewDeflateReader: %v", err)
			}
			defer func() { _ = rc.Close() }() // best-effort: no pooled resources in this test
			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read decoded: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("decoded = %q, want %q", got, tt.want)
			}
		})
	}
}
