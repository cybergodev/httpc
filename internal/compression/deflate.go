// Package compression provides the deflate decoding shared by the engine's
// buffered pipeline and the fingerprint transport adapter, so the two paths
// cannot drift on zlib sniffing: RFC 9110's canonical "deflate" form is
// zlib-wrapped, while some legacy servers send raw deflate.
package compression

import (
	"bufio"
	"compress/flate"
	"compress/zlib"
	"errors"
	"io"
)

// ErrZlibUnsupported reports a zlib-shaped deflate stream the stdlib reader
// cannot decode: preset dictionary (FDICT) or window size above 32K.
var ErrZlibUnsupported = errors.New("deflate: zlib stream requires preset dictionary or oversized window")

// ZlibSniff classifies a stream's two-byte zlib header.
type ZlibSniff int

const (
	// SniffNotZlib reports a stream that is not zlib-shaped (fewer than two
	// readable bytes, another compression method, or failed FCHECK): the
	// caller decodes it as raw flate.
	SniffNotZlib ZlibSniff = iota
	// SniffZlib reports a header the stdlib zlib reader will accept.
	SniffZlib
	// SniffZlibUnsupported reports a zlib-shaped header the stdlib reader
	// rejects. Decoding must FAIL here: zlib.NewReader drains 2-6 header
	// bytes before failing, so a raw-flate fallback would resume mid-payload
	// and silently produce wrong bytes.
	SniffZlibUnsupported
)

// ClassifyZlib inspects the first two bytes of br without consuming them, so
// a decoder started on br afterwards still sees the complete stream. An
// unreadable or short stream classifies as SniffNotZlib; its real error
// surfaces from the eventual decoder. The *bufio.Reader parameter is
// deliberate: Peek only avoids consumption when the caller keeps decoding
// from the same buffered reader.
func ClassifyZlib(br *bufio.Reader) ZlibSniff {
	hdr, err := br.Peek(2)
	if err != nil || len(hdr) < 2 {
		return SniffNotZlib
	}
	if hdr[0]&0x0f != 8 || (uint16(hdr[0])<<8|uint16(hdr[1]))%31 != 0 {
		return SniffNotZlib
	}
	// CINFO > 7 or the FDICT bit: zlib.NewReader rejects these itself, but
	// only after draining the header — the caller must not fall back to raw
	// flate afterwards.
	if hdr[0]>>4 > 7 || hdr[1]&0x20 != 0 {
		return SniffZlibUnsupported
	}
	return SniffZlib
}

// NewDeflateReader decodes a "Content-Encoding: deflate" body: zlib-wrapped
// (the RFC 9110 canonical form) or raw deflate (legacy server quirk), chosen
// by a non-consuming header sniff. ErrZlibUnsupported is returned for FDICT /
// oversized-window zlib streams instead of decoding from the wrong offset.
func NewDeflateReader(r io.Reader) (io.ReadCloser, error) {
	buffered, ok := r.(*bufio.Reader)
	if !ok {
		buffered = bufio.NewReader(r)
	}
	switch ClassifyZlib(buffered) {
	case SniffZlib:
		return zlib.NewReader(buffered)
	case SniffZlibUnsupported:
		return nil, ErrZlibUnsupported
	default:
		return flate.NewReader(buffered), nil
	}
}
