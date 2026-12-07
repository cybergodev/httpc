package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

// to prevent memory bloat from large file uploads (256KB)
const maxMultipartBufferSize = 256 * 1024

// maxJSONBufferSize limits the maximum buffer size for JSON encoding (1MB)
const maxJSONBufferSize = 1024 * 1024

// newMultipartBoundary generates a random multipart boundary: 30 random
// bytes, hex-encoded — the same construction as mime/multipart.randomBoundary
// (60 chars, well under the 70-char RFC 2046 limit). The hex alphabet contains
// no RFC 2045 tspecials, so the boundary never needs quoting in the
// Content-Type header (see the FormDataContentType note in Build).
// Unlike the stdlib, which panics when crypto/rand fails, the error is
// returned to the caller.
func newMultipartBoundary() (string, error) {
	var b [30]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate multipart boundary: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// writeMultipartPartHeader writes one multipart part's delimiter and MIME
// headers directly into buf. The bytes are identical to what
// mime/multipart.Writer.CreatePart produces for the two headers this engine
// emits: the first part's delimiter is "--<boundary>\r\n", later parts repeat
// "\r\n--<boundary>\r\n", headers appear as "%s: %s\r\n" lines in sorted key
// order (Content-Disposition sorts before Content-Type), and the header block
// ends with a blank line. Writing directly into the pooled buffer avoids
// CreatePart's per-part allocations (an escaping bytes.Buffer, several
// fmt.Fprintf calls, and a sorted-keys slice). TestMultipartWireParity pins
// this byte-for-byte against the stdlib.
// first tracks whether this is the first part of the body.
func writeMultipartPartHeader(buf *bytes.Buffer, first *bool, boundary, disposition, contentType string) {
	if *first {
		buf.WriteString("--")
		*first = false
	} else {
		buf.WriteString("\r\n--")
	}
	buf.WriteString(boundary)
	buf.WriteString("\r\nContent-Disposition: ")
	buf.WriteString(disposition)
	if contentType != "" {
		buf.WriteString("\r\nContent-Type: ")
		buf.WriteString(contentType)
	}
	buf.WriteString("\r\n\r\n")
}

// writeBufferedMultipartParts serializes FormData's Fields and Files into
// buf — the shared encoding sink for both the fully-buffered multipart body
// and the preamble of a streamed one. Token validation happens here (the
// single sink): field names, file field names, filenames, and per-file
// Content-Types are all validated before any byte lands in buf. first tracks
// whether the first part has been written yet (the caller owns its initial
// value and, for streamed bodies, continues it across the stream parts).
func writeBufferedMultipartParts(buf *bytes.Buffer, fd *types.FormData, boundary string, first *bool) error {
	for key, value := range fd.Fields {
		if err := validation.ValidateMultipartToken(key, "multipart field name"); err != nil {
			return err
		}
		// Byte-identical to multipart.Writer.WriteField
		// (`form-data; name="%s"` with escapeQuotes).
		disposition := `form-data; name="` + escapeQuotes(key) + `"`
		writeMultipartPartHeader(buf, first, boundary, disposition, "")
		buf.WriteString(value)
	}

	for key, fileData := range fd.Files {
		if fileData == nil {
			// A nil *FileData means the caller's map holds a nil
			// entry where a file was expected. Silently dropping it
			// would lose data without notice — fail the request
			// instead so the bug surfaces.
			return fmt.Errorf("multipart file %q has nil FileData", key)
		}
		if err := validation.ValidateMultipartToken(key, "multipart file field name"); err != nil {
			return err
		}
		if err := validation.ValidateMultipartToken(fileData.Filename, "multipart filename"); err != nil {
			return err
		}

		// Byte-identical to multipart.Writer.CreateFormFile for the
		// no-ContentType case (which implies application/octet-stream).
		fileContentType := fileData.ContentType
		if fileContentType == "" {
			fileContentType = "application/octet-stream"
		}
		if !validation.IsValidHeaderString(fileContentType) {
			return fmt.Errorf("multipart file %q: invalid Content-Type", key)
		}
		disposition := `form-data; name="` + escapeQuotes(key) +
			`"; filename="` + escapeQuotes(fileData.Filename) + `"`

		writeMultipartPartHeader(buf, first, boundary, disposition, fileContentType)
		buf.Write(fileData.Content)
	}
	return nil
}

// rebuildBufferedMultipart re-serializes fd with the SAME boundary to serve a
// 307/308 GetBody call, replacing the eager bytes.Clone of the whole body the
// snapshot approach paid on every request. net/http keeps the original
// request's Content-Length across the hop, so a rebuilt body whose size
// drifted (fd mutated between send and redirect) would corrupt the redirected
// request; the length mismatch fails the replay with a clear error instead.
// Part order follows map iteration, exactly like a retry's re-Build of the
// same FormData — servers parse parts by name (see TestMultipartWireParity's
// note that part order is not significant).
func rebuildBufferedMultipart(fd *types.FormData, boundary string, wantLen int) (io.ReadCloser, error) {
	buf := getMultipartBuffer()
	first := true
	if err := writeBufferedMultipartParts(buf, fd, boundary, &first); err != nil {
		putMultipartBuffer(buf)
		return nil, err
	}
	// Closing delimiter — byte-identical to Build's buffered path.
	buf.WriteString("\r\n--")
	buf.WriteString(boundary)
	buf.WriteString("--\r\n")
	if buf.Len() != wantLen {
		putMultipartBuffer(buf)
		return nil, fmt.Errorf("multipart body size changed since the request was sent (%d != %d bytes); cannot replay across redirect", buf.Len(), wantLen)
	}
	return getPooledMultipartBufferWrapper(buf), nil
}

// rebuildJSONBody re-encodes v to serve a 307/308 GetBody call, replacing the
// eager bytes.Clone of the pooled encoding buffer. json.Encoder output is
// deterministic for an unchanged value (map keys are sorted by the encoder),
// so the replay is byte-identical unless v itself changed. The length guard
// matches rebuildBufferedMultipart's: net/http carries the original
// Content-Length onto the redirected request, and a size drift would corrupt
// it, so the mismatch fails the replay instead.
func rebuildJSONBody(v any, wantLen int) (io.ReadCloser, error) {
	buf := getJSONBuffer()
	encoder := json.NewEncoder(buf)
	if err := encoder.Encode(v); err != nil {
		putJSONBuffer(buf)
		return nil, fmt.Errorf("replay JSON body: marshal failed: %w", err)
	}
	// Trim the trailing newline json.Encoder.Encode appends, matching Build.
	if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == '\n' {
		buf.Truncate(len(b) - 1)
	}
	if buf.Len() != wantLen {
		putJSONBuffer(buf)
		return nil, fmt.Errorf("JSON body size changed since the request was sent (%d != %d bytes); cannot replay across redirect", buf.Len(), wantLen)
	}
	return getPooledJSONBufferWrapper(buf), nil
}

// streamedFilePart is one streamed part: its pre-serialized header plus the
// content source. Exactly one of reader (single-shot) or path (re-openable)
// is set; pathSize is the stat taken at build time, which open-time stat is
// checked against (TOCTOU guard: a file that changes size between build and
// send fails the request rather than uploading truncated content).
type streamedFilePart struct {
	header   []byte
	reader   io.Reader
	path     string
	pathSize int64
}

// multipartStreamBody serializes a FormData with Streams part-by-part at
// read time instead of into one in-memory buffer: fields and buffered Files
// go into the immutable preamble, each Stream source is opened lazily, and
// the closing delimiter trails. Sources are never pooled and no segment is
// buffered — memory use is one open file handle regardless of upload size.
//
// Lifecycle: constructed at request Build (validation + stat + header
// serialization happen there so errors fail the request before dialing);
// consumed once by net/http's write loop; Close is idempotent and releases
// the current handle (net/http closes on success, the fingerprint adapter
// on pre-flight failure). cloneFresh re-derives a fresh reader for 307/308
// replay — only valid when every source is a Path (see GetBody in Build).
type multipartStreamBody struct {
	pre      []byte // serialized fields + buffered files (immutable)
	parts    []streamedFilePart
	epilogue []byte // closing delimiter
	length   int64  // exact total wire size; -1 when any source is a generic reader

	preOff  int
	epiOff  int
	idx     int
	hdrOff  int
	cur     io.Reader
	curFile *os.File
	closed  bool
}

// newMultipartStreamBody validates and prepares a streamed multipart body.
// Token validation mirrors the buffered path (the shared sink helper covers
// Fields/Files; stream parts are validated here), every Path source is
// stat'd for the exact Content-Length and the TOCTOU baseline.
func newMultipartStreamBody(fd *types.FormData, boundary string) (*multipartStreamBody, error) {
	pre := &bytes.Buffer{}
	first := true
	if err := writeBufferedMultipartParts(pre, fd, boundary, &first); err != nil {
		return nil, err
	}

	parts := make([]streamedFilePart, 0, len(fd.Streams))
	length := int64(pre.Len())
	unknown := false
	for i := range fd.Streams {
		sf := &fd.Streams[i]
		hasReader := !isNilReader(sf.Reader)
		if (hasReader && sf.Path != "") || (!hasReader && sf.Path == "") {
			return nil, fmt.Errorf("multipart stream %d (%q): exactly one of Reader and Path must be set",
				i, sf.FieldName)
		}
		if err := validation.ValidateMultipartToken(sf.FieldName, "multipart file field name"); err != nil {
			return nil, err
		}
		if err := validation.ValidateMultipartToken(sf.Filename, "multipart filename"); err != nil {
			return nil, err
		}
		contentType := sf.ContentType
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		if !validation.IsValidHeaderString(contentType) {
			return nil, fmt.Errorf("multipart stream %q: invalid Content-Type", sf.FieldName)
		}

		hdr := &bytes.Buffer{}
		disposition := `form-data; name="` + escapeQuotes(sf.FieldName) +
			`"; filename="` + escapeQuotes(sf.Filename) + `"`
		writeMultipartPartHeader(hdr, &first, boundary, disposition, contentType)

		part := streamedFilePart{header: hdr.Bytes()}
		if hasReader {
			part.reader = sf.Reader
			unknown = true
		} else {
			info, err := os.Stat(sf.Path)
			if err != nil {
				return nil, fmt.Errorf("multipart stream %q: stat %s: %w", sf.FieldName, sf.Path, err)
			}
			if info.IsDir() {
				return nil, fmt.Errorf("multipart stream %q: %s is a directory", sf.FieldName, sf.Path)
			}
			part.path = sf.Path
			part.pathSize = info.Size()
			length += int64(len(part.header)) + part.pathSize
		}
		parts = append(parts, part)
	}

	epi := &bytes.Buffer{}
	epi.WriteString("\r\n--")
	epi.WriteString(boundary)
	epi.WriteString("--\r\n")

	if unknown {
		length = -1
	} else {
		length += int64(epi.Len())
	}
	return &multipartStreamBody{
		pre:      pre.Bytes(),
		parts:    parts,
		epilogue: epi.Bytes(),
		length:   length,
	}, nil
}

// allSized reports whether every source is a Path: the body then has an
// exact Content-Length and can be replayed (307/308) and retried by
// re-opening the files.
func (b *multipartStreamBody) allSized() bool { return b.length >= 0 }

// Len reports the exact wire size; only meaningful when allSized (the
// int64 form avoids 32-bit int overflow for large multi-file uploads).
func (b *multipartStreamBody) Len() int64 { return b.length }

// cloneFresh returns a fresh, unread reader over the same immutable
// preamble/headers with every Path source re-opened lazily. Callers must
// only use it on allSized bodies (generic readers cannot be re-derived).
func (b *multipartStreamBody) cloneFresh() *multipartStreamBody {
	return &multipartStreamBody{
		pre:      b.pre,
		parts:    slices.Clone(b.parts),
		epilogue: b.epilogue,
		length:   b.length,
	}
}

// Read serves preamble, then each part's header followed by its lazily
// opened source, then the closing delimiter. Path sources are capped at
// their build-time stat; a size mismatch (either direction) fails the read.
func (b *multipartStreamBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, fmt.Errorf("read on closed streamed multipart body")
	}
	for {
		if b.preOff < len(b.pre) {
			n := copy(p, b.pre[b.preOff:])
			b.preOff += n
			return n, nil
		}
		if b.idx < len(b.parts) {
			part := &b.parts[b.idx]
			if b.hdrOff < len(part.header) {
				n := copy(p, part.header[b.hdrOff:])
				b.hdrOff += n
				return n, nil
			}
			if b.cur == nil {
				if err := b.openPart(part); err != nil {
					return 0, err
				}
			}
			n, err := b.cur.Read(p)
			if part.path != "" {
				// io.LimitedReader caps at pathSize; EOF there means
				// either the file ended exactly as stat'd or was
				// shorter — distinguish below before advancing.
				if err != nil && err != io.EOF {
					// A mid-file I/O error must surface even when it arrives
					// with buffered bytes (io.Reader contract: callers
					// process n>0 first, then observe the error); the former
					// n>0 shortcut dropped it, silently truncating the part
					// whenever the handle did not repeat the error.
					return n, err
				}
				if n > 0 {
					return n, nil
				}
				if err == io.EOF {
					if err := b.verifyPathEOF(part); err != nil {
						return 0, err
					}
					b.closePart()
					b.advancePart()
					continue
				}
				return n, err
			}
			if err == io.EOF {
				b.closePart()
				b.advancePart()
				if n > 0 {
					return n, nil
				}
				continue
			}
			return n, err
		}
		if b.epiOff < len(b.epilogue) {
			n := copy(p, b.epilogue[b.epiOff:])
			b.epiOff += n
			return n, nil
		}
		return 0, io.EOF
	}
}

// openPart lazily opens the current part's source. Path sources are stat'd
// again through the opened handle; a size change since build fails the
// request (TOCTOU: silent truncation or mixed content is worse than an
// error mid-upload).
func (b *multipartStreamBody) openPart(part *streamedFilePart) error {
	if part.reader != nil {
		b.cur = part.reader
		return nil
	}
	f, err := os.Open(part.path)
	if err != nil {
		return fmt.Errorf("multipart stream: open %s: %w", part.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close() // best-effort cleanup on the error path
		return fmt.Errorf("multipart stream: stat %s: %w", part.path, err)
	}
	if info.Size() != part.pathSize {
		_ = f.Close() // best-effort cleanup on the error path
		return fmt.Errorf("multipart stream: %s changed size since the request was built (was %d bytes, now %d)",
			part.path, part.pathSize, info.Size())
	}
	b.curFile = f
	b.cur = io.LimitReader(f, part.pathSize)
	return nil
}

// verifyPathEOF distinguishes an exact-size EOF from a truncated file: the
// LimitedReader exhausted its budget, so one probe byte decides whether the
// file ends precisely where the build-time stat said it would. A probe-time
// I/O error is a failure, not evidence of a clean end — the size verdict is
// unknown, and passing would upload an unverified length.
func (b *multipartStreamBody) verifyPathEOF(part *streamedFilePart) error {
	var probe [1]byte
	n, err := b.curFile.Read(probe[:])
	if n > 0 {
		return fmt.Errorf("multipart stream: %s grew since the request was built", part.path)
	}
	if err != nil && err != io.EOF {
		return fmt.Errorf("multipart stream: verify %s size: %w", part.path, err)
	}
	return nil
}

func (b *multipartStreamBody) closePart() {
	if b.curFile != nil {
		_ = b.curFile.Close() // read-only handle; close errors have no remedy
		b.curFile = nil
	}
	b.cur = nil
}

func (b *multipartStreamBody) advancePart() {
	b.idx++
	b.hdrOff = 0
}

// Close releases the current open file handle. Idempotent; the immutable
// preamble/epilogue bytes need no cleanup.
func (b *multipartStreamBody) Close() error {
	if b.closed {
		return nil
	}
	b.closed = true
	b.closePart()
	return nil
}

// formDataHasGenericStreams reports whether body is a *types.FormData with
// at least one generic (single-shot io.Reader) stream source — such a body
// cannot survive a second Build pass: the reader is exhausted after the
// first attempt and would silently upload an empty part on every retry.
func formDataHasGenericStreams(body any) bool {
	fd, ok := body.(*types.FormData)
	if !ok || fd == nil {
		return false
	}
	for i := range fd.Streams {
		if !isNilReader(fd.Streams[i].Reader) {
			return true
		}
	}
	return false
}
