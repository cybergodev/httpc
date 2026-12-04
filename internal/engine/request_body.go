package engine

import (
	"bytes"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
)

// stringsReaderPool reduces allocations for strings.Reader used in request bodies
var stringsReaderPool = sync.Pool{
	New: func() any { return &strings.Reader{} },
}

// bytesReaderPool reduces allocations for bytes.Reader used in request bodies
var bytesReaderPool = sync.Pool{
	New: func() any { return &bytes.Reader{} },
}

// multipartBufferPool reduces allocations for multipart form data buffers
var multipartBufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 8*1024))
	},
}

// jsonBufferPool reduces allocations for JSON encoding buffers
var jsonBufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 512))
	},
}

// pooledBody wraps a pooled reader or buffer (strings.Reader, bytes.Reader,
// or a bytes.Buffer for multipart/JSON bodies) and returns it to its pool on
// Close. Release happens ONLY in Close — never on EOF in Read: net/http reads
// the body to EOF and closes it later (on HTTP/2, from the writeLoop
// goroutine). Releasing at EOF would return the wrapper to the pool while a
// delayed Close can still arrive; another request could then acquire the
// wrapper, and the stale Close would release the new request's live reader.
//
// The released flag is atomic and release() wins via CompareAndSwap: the
// delayed writeLoop Close can race another Close of the same body (the
// transport owns one close, the request lifecycle may issue another). A
// plain check-then-act bool would let two closers both pass the guard and
// double-Put the wrapper, handing one live object to two requests.
//
// The wrapper ITSELF is never pooled — only the inner reader/buffer is.
// Pooling the wrapper opened a real race (caught by the race detector under
// parallel redirect tests): a stale second Close arriving after the wrapper
// was recycled and re-acquired found released==false again, passed the CAS,
// and returned the NEW request's live inner buffer to the pool mid-use. With
// per-request wrapper allocation the CAS is permanent: after the first
// Close, every later Close no-ops forever, so the inner object is returned
// to its pool exactly once. The wrapper is three words; the pooling win
// lives in the buffers it guards.
//
// This single type carries the invariant for every pooled body kind; the
// per-kind differences live only in the putInner functions below. The former
// four per-type copies (pooledStringsReader/pooledBytesReader/
// pooledMultipartBuffer/pooledJSONBuffer) each maintained the identical
// release discipline separately — a miss in any one of them would corrupt
// its pool.
type pooledBody struct {
	inner    io.Reader
	putInner func(io.Reader) // resets inner and returns it to its pool
	released atomic.Bool
}

// acquirePooledBody wraps inner with a fresh (deliberately unpooled — see
// the type comment) wrapper that returns it via putInner on Close. inner and
// putInner must be non-nil on the real acquire paths (the put funcs below
// type-assert); a zero-value &pooledBody{} is the nil-inner form used by
// tests.
func acquirePooledBody(inner io.Reader, putInner func(io.Reader)) *pooledBody {
	return &pooledBody{
		inner:    inner,
		putInner: putInner,
	}
}

func (r *pooledBody) Read(p []byte) (n int, err error) {
	if r.inner == nil {
		return 0, io.EOF
	}
	return r.inner.Read(p)
}

func (r *pooledBody) Close() error {
	r.release()
	return nil
}

func (r *pooledBody) release() {
	if !r.released.CompareAndSwap(false, true) {
		return
	}
	if r.inner != nil && r.putInner != nil {
		r.putInner(r.inner)
		r.inner = nil
	}
}

// Len reports the wrapped reader's length, probing the same Len() int method
// all four pooled inner types implement (used by setContentLength).
func (r *pooledBody) Len() int {
	if r.inner == nil {
		return 0
	}
	if l, ok := r.inner.(interface{ Len() int }); ok {
		return l.Len()
	}
	return 0
}

// putPooledStringsReader resets a strings.Reader and returns it to its pool.
// SECURITY: the reset drops the request body string before pooling.
// Comma-ok on purpose: putInner can run on net/http's writeLoop goroutine
// (HTTP/2), where no recover net covers a failed assertion — drop, don't panic.
func putPooledStringsReader(r io.Reader) {
	sr, ok := r.(*strings.Reader)
	if !ok || sr == nil {
		return
	}
	sr.Reset("")
	stringsReaderPool.Put(sr)
}

// putPooledBytesReader resets a bytes.Reader and returns it to its pool.
// SECURITY: the reset drops the request body bytes before pooling.
// Comma-ok rationale: see putPooledStringsReader.
func putPooledBytesReader(r io.Reader) {
	br, ok := r.(*bytes.Reader)
	if !ok || br == nil {
		return
	}
	br.Reset(nil)
	bytesReaderPool.Put(br)
}

// getPooledStringsReader gets a strings.Reader from the pool and wraps it
func getPooledStringsReader(s string) io.Reader {
	reader, ok := stringsReaderPool.Get().(*strings.Reader)
	if !ok || reader == nil {
		reader = &strings.Reader{}
	}
	reader.Reset(s)
	return acquirePooledBody(reader, putPooledStringsReader)
}

// getPooledBytesReader gets a bytes.Reader from the pool and wraps it
func getPooledBytesReader(b []byte) io.Reader {
	reader, ok := bytesReaderPool.Get().(*bytes.Reader)
	if !ok || reader == nil {
		reader = &bytes.Reader{}
	}
	reader.Reset(b)
	return acquirePooledBody(reader, putPooledBytesReader)
}

// urlCache provides a thread-safe cache for parsed URLs to avoid expensive
// url.Parse() calls for repeated URLs. Eviction is insertion-order (FIFO):
// when the entries map reaches maxSize the oldest inserted key is dropped

// isNilReader reports whether r is a typed-nil io.Reader — a nil concrete
// pointer stored in the interface, e.g. (*bytes.Reader)(nil). Reading from
// such a value panics, and on the fast path the first dereference happens
// inside net/http's writeLoop goroutine, where the panic kills the process;
// the retry path panics in io.ReadAll on the caller's stack. Rejecting at
// Build/buffer time surfaces a normal request error instead, mirroring the
// typed-nil *FormData guard in WithBody's BodyMultipart branch.
func isNilReader(r io.Reader) bool {
	if r == nil {
		return true
	}
	switch v := r.(type) {
	case *strings.Reader:
		return v == nil
	case *bytes.Reader:
		return v == nil
	case *bytes.Buffer:
		return v == nil
	}
	rv := reflect.ValueOf(r)
	return (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Func) && rv.IsNil()
}

// getMultipartBuffer gets a bytes.Buffer from the pool for multipart form data
func getMultipartBuffer() *bytes.Buffer {
	buf, ok := multipartBufferPool.Get().(*bytes.Buffer)
	if !ok || buf == nil {
		return bytes.NewBuffer(make([]byte, 0, 8*1024))
	}
	buf.Reset()
	return buf
}

// putMultipartBuffer returns a bytes.Buffer to the pool.
// SECURITY: Resets the buffer before returning to prevent data leakage.
// Buffers larger than maxMultipartBufferSize are discarded to prevent memory bloat.
func putMultipartBuffer(buf *bytes.Buffer) {
	if buf == nil || buf.Cap() > maxMultipartBufferSize {
		return // Discard large buffers
	}
	// SECURITY: Reset clears the buffer and allows GC to collect old data
	buf.Reset()
	multipartBufferPool.Put(buf)
}

// putPooledMultipartBuffer returns a multipart bytes.Buffer to its pool via
// putMultipartBuffer (which resets it and enforces the size cap).
// Comma-ok rationale: see putPooledStringsReader.
func putPooledMultipartBuffer(r io.Reader) {
	buf, ok := r.(*bytes.Buffer)
	if !ok {
		return
	}
	putMultipartBuffer(buf)
}

// getPooledMultipartBufferWrapper wraps a multipart bytes.Buffer in a pooled
// pooledBody; see pooledBody for the release discipline.
func getPooledMultipartBufferWrapper(buf *bytes.Buffer) *pooledBody {
	return acquirePooledBody(buf, putPooledMultipartBuffer)
}

// getJSONBuffer retrieves a bytes.Buffer from the pool for JSON encoding.
func getJSONBuffer() *bytes.Buffer {
	buf, ok := jsonBufferPool.Get().(*bytes.Buffer)
	if !ok || buf == nil {
		return bytes.NewBuffer(make([]byte, 0, 512))
	}
	buf.Reset()
	return buf
}

// putJSONBuffer returns a bytes.Buffer to the JSON pool.
// SECURITY: Resets the buffer before returning to prevent data leakage.
// Buffers larger than maxJSONBufferSize are discarded to prevent memory bloat.
func putJSONBuffer(buf *bytes.Buffer) {
	if buf == nil || buf.Cap() > maxJSONBufferSize {
		return
	}
	buf.Reset()
	jsonBufferPool.Put(buf)
}

// putPooledJSONBuffer returns a JSON bytes.Buffer to its pool via
// putJSONBuffer (which resets it and enforces the size cap).
// Comma-ok rationale: see putPooledStringsReader.
func putPooledJSONBuffer(r io.Reader) {
	buf, ok := r.(*bytes.Buffer)
	if !ok {
		return
	}
	putJSONBuffer(buf)
}

// getPooledJSONBufferWrapper wraps a JSON bytes.Buffer in a pooled pooledBody;
// see pooledBody for the release discipline.
func getPooledJSONBufferWrapper(buf *bytes.Buffer) *pooledBody {
	return acquirePooledBody(buf, putPooledJSONBuffer)
}

// bodyLimitReader enforces Security.MaxRequestBodySize on body types whose
// size cannot be known before sending (raw io.Reader — see the io.Reader case
// in requestProcessor.Build). The pre-send validator only sizes known types,
// so without this wrapper a configured limit silently failed open for
// streaming bodies.
type bodyLimitReader struct {
	r         io.Reader
	remaining int64
	limit     int64
}

// newBodyLimitReader wraps r so that reading more than limit bytes in total
// fails the transfer. Reading exactly limit bytes succeeds.
func newBodyLimitReader(r io.Reader, limit int64) *bodyLimitReader {
	return &bodyLimitReader{r: r, remaining: limit, limit: limit}
}

func (l *bodyLimitReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	if l.remaining < 0 {
		// Wording matches validateRequestBodySize so the failure reads the
		// same regardless of which layer caught it.
		return n, fmt.Errorf("request body exceeds limit of %d bytes", l.limit)
	}
	return n, err
}

// Close delegates to the underlying reader when it is an io.Closer. Without
// this method Build would wrap the limiter in io.NopCloser, and net/http —
// which owns and closes request bodies on the no-retry path — would never
// close a caller-supplied *os.File body: a handle leak the UNWRAPPED reader
// path did not have. (Review fix for the M8 wrapper.)
func (l *bodyLimitReader) Close() error {
	if rc, ok := l.r.(io.Closer); ok {
		return rc.Close()
	}
	return nil
}

// effectiveFollowRedirects resolves the redirect policy: the per-request
// override (WithFollowRedirects) wins over the client-level config. Single
