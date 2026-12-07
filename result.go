package httpc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// resultBuilderPool reduces buffer allocations in Result.String().
// It pools *bytes.Buffer, NOT strings.Builder:
// strings.Builder.Reset discards the backing array (buf = nil),
// so a pooled strings.Builder retains nothing but its ~32-byte header,
// and every reuse regrows from zero; bytes.Buffer.Reset keeps the backing slice,
// so reused buffers skip the regrow.
// String() itself returns an independent copy; only Bytes() aliases the live buffer.
var resultBuilderPool = sync.Pool{
	New: func() any {
		return &bytes.Buffer{}
	},
}

const (
	// maxResultBuilderCap bounds the backing array retained by resultBuilderPool.
	// Mirrors the cap guards on formBuilderPool and the engine text-buffer pool,
	// so a result with an unusually large header set cannot bloat the pooled builder.
	maxResultBuilderCap = 4096
)

// sensitiveHeaders contains header names that should be masked in String() and audit output.
// Keys use http.CanonicalHeaderKey form (Title-Case).
// Read-only after initialization — must not be mutated (concurrent reads).
var sensitiveHeaders = map[string]bool{
	"Authorization":       true,
	"Cookie":              true,
	"Set-Cookie":          true,
	"X-Api-Key":           true,
	"X-Auth-Token":        true,
	"Proxy-Authorization": true,
}

// cachedSensitiveHeaderNames is a pre-computed slice of sensitive header names.
// Avoids map iteration and allocation on every DefaultAuditConfig() call.
var cachedSensitiveHeaderNames = func() []string {
	names := make([]string, 0, len(sensitiveHeaders))
	for k := range sensitiveHeaders {
		names = append(names, k)
	}
	return names
}()

// Result wraps an HTTP response with request metadata and convenience methods.
// Obtain a Result from Client.Request or package-level functions such as Get and Post.
// A Result is safe to retain after the request returns;
// internal pooling is transparent to callers.
// Prefer the nil-safe accessors (StatusCode, Body, RawBody, IsSuccess, GetCookie, ...);
// the Request, Response, and Meta fields are exported mainly for tests and mocks;
// when reading them directly, nil-check the nested pointer (Response may be nil when the request errored).
type Result struct {
	// Request describes the request as finally sent, after redirects, retries, and middleware.
	// See RequestInfo.Headers for the TLS-fingerprint-path caveat.
	Request *RequestInfo
	// Response carries the final response data;
	// nil when the request errored before a response arrived.
	Response *ResponseInfo
	// Meta carries request metadata (duration, attempts, proxy used);
	// nil only for zero-value Results constructed by callers.
	Meta *RequestMeta

	// extraSensitiveHeaders extends the built-in mask set with the client's
	// Security.SensitiveHeaders names (canonical, deduped). Set by the client
	// at construction time; nil on hand-built Results, which then mask only
	// the built-in credential names.
	extraSensitiveHeaders map[string]bool
}

// setExtraSensitiveHeaders records additional header names to mask in
// String(). Names are canonicalized; duplicates and blanks are dropped.
func (r *Result) setExtraSensitiveHeaders(names []string) {
	if len(names) == 0 {
		return
	}
	extra := make(map[string]bool, len(names))
	for _, n := range names {
		if n == "" {
			continue
		}
		extra[http.CanonicalHeaderKey(n)] = true
	}
	if len(extra) > 0 {
		r.extraSensitiveHeaders = extra
	}
}

// RequestInfo contains details about the HTTP request that was sent.
type RequestInfo struct {
	// URL is the request URL.
	URL string
	// Method is the HTTP method used.
	Method string
	// Headers contains the request headers;
	// on the TLS-fingerprint path, these are the wire headers written by the fingerprint transport,
	// with browser profile values under browser casing and the magic order keys omitted;
	// otherwise they are the engine-side request headers.
	Headers http.Header
	// Cookies contains the request cookies.
	Cookies []*http.Cookie
}

// ResponseInfo contains the HTTP response data including status, headers, body, and cookies.
type ResponseInfo struct {
	// StatusCode is the HTTP status code.
	StatusCode int
	// Status is the HTTP status text.
	Status string
	// Proto is the HTTP protocol version.
	Proto string
	// Headers contains the response headers.
	Headers http.Header
	// Body is the response body as a string.
	// It is always populated alongside RawBody, so a buffered Result holds the
	// body twice: for large responses, prefer RawBody (or Unmarshal) and avoid
	// touching Body to keep a single copy in memory.
	Body string
	// RawBody is the raw response body bytes.
	RawBody []byte
	// ContentLength is the Content-Length from the response.
	ContentLength int64
	// Cookies contains the response cookies.
	Cookies []*http.Cookie
}

// RequestMeta contains metadata about the request execution including timing and redirect info.
type RequestMeta struct {
	// Duration is the total time from request start to response completion.
	Duration time.Duration
	// Attempts is the number of request attempts including retries.
	Attempts int
	// ProxyURL is the URL of the proxy that served the final attempt of this request,
	// as selected by the configured proxy (a single Connection.ProxyURL or a proxy pool entry).
	// Empty when no proxy was used or the connection was direct.
	// With Connection.EnableSystemProxy, the effective proxy is detected dynamically,
	// so it is not recorded here;
	// the field stays empty even when the system proxy carried the request.
	// With proxy rotation, each retry attempt may use a different proxy;
	// this field reports the proxy that produced the returned response (see Attempts).
	ProxyURL string
	// RedirectChain contains the URLs followed during redirects.
	RedirectChain []string
	// RedirectCount is the number of redirects followed.
	RedirectCount int
}

// Body returns the response body as a string.
// Returns an empty string if the Result or Response is nil.
func (r *Result) Body() string {
	if r == nil || r.Response == nil {
		return ""
	}
	return r.Response.Body
}

// RawBody returns the response body as a byte slice.
// Returns nil if the Result or Response is nil.
func (r *Result) RawBody() []byte {
	if r == nil || r.Response == nil {
		return nil
	}
	return r.Response.RawBody
}

// StatusCode returns the HTTP status code from the response.
// Returns 0 if the Result or Response is nil.
func (r *Result) StatusCode() int {
	if r == nil || r.Response == nil {
		return 0
	}
	return r.Response.StatusCode
}

// Proto returns the HTTP protocol version (e.g., "HTTP/1.1", "HTTP/2.0").
func (r *Result) Proto() string {
	if r == nil || r.Response == nil {
		return ""
	}
	return r.Response.Proto
}

// RequestCookies returns the cookies that were sent with the request.
// Returns nil if the Result or Request is nil.
func (r *Result) RequestCookies() []*http.Cookie {
	if r == nil || r.Request == nil {
		return nil
	}
	return r.Request.Cookies
}

// ResponseCookies returns the cookies from the response.
// Returns nil if the Result or Response is nil.
func (r *Result) ResponseCookies() []*http.Cookie {
	if r == nil || r.Response == nil {
		return nil
	}
	return r.Response.Cookies
}

// Unmarshal parses the JSON-encoded response body and stores the result in v.
// It follows the same conventions as json.Unmarshal.
//
// Returns ErrResponseBodyEmpty if the body is nil or empty;
// returns ErrResponseBodyTooLarge if the body exceeds 50MB.
func (r *Result) Unmarshal(v any) error {
	if r == nil || r.Response == nil {
		return ErrResponseBodyEmpty
	}

	bodyLen := len(r.Response.RawBody)
	if bodyLen == 0 {
		return ErrResponseBodyEmpty
	}

	if bodyLen > maxJSONSize {
		// Render the limit from the constant so the message cannot drift from
		// the check when maxJSONSize changes (the former "50MB" was a second,
		// hand-maintained copy of the same fact).
		return fmt.Errorf("%w: %d bytes exceeds the %d-byte limit", ErrResponseBodyTooLarge, bodyLen, maxJSONSize)
	}

	return json.Unmarshal(r.Response.RawBody, v)
}

// statusInRange returns true if the response status code is in [lo, hi).
func (r *Result) statusInRange(lo, hi int) bool {
	if r == nil || r.Response == nil {
		return false
	}
	return r.Response.StatusCode >= lo && r.Response.StatusCode < hi
}

// IsSuccess returns true if the response status code indicates success (2xx).
func (r *Result) IsSuccess() bool {
	return r.statusInRange(200, 300)
}

// IsRedirect returns true if the response status code indicates a redirect (3xx).
func (r *Result) IsRedirect() bool {
	return r.statusInRange(300, 400)
}

// IsClientError returns true if the response status code indicates a client error (4xx).
func (r *Result) IsClientError() bool {
	return r.statusInRange(400, 500)
}

// IsServerError returns true if the response status code indicates a server error (5xx).
func (r *Result) IsServerError() bool {
	return r.statusInRange(500, 600)
}

// GetCookie returns a response cookie by name, or nil if not found.
func (r *Result) GetCookie(name string) *http.Cookie {
	if r == nil || r.Response == nil {
		return nil
	}
	// Hand-built Results (blessed for tests/mocks) may carry nil cookie elements;
	// skip them instead of dereferencing.
	for _, cookie := range r.Response.Cookies {
		if cookie != nil && cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// HasCookie returns true if a response cookie with the given name exists.
func (r *Result) HasCookie(name string) bool {
	return r.GetCookie(name) != nil
}

// GetRequestCookie returns a request cookie by name, or nil if not found.
func (r *Result) GetRequestCookie(name string) *http.Cookie {
	if r == nil || r.Request == nil {
		return nil
	}
	for _, cookie := range r.Request.Cookies {
		if cookie != nil && cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// HasRequestCookie returns true if a request cookie with the given name exists.
func (r *Result) HasRequestCookie(name string) bool {
	return r.GetRequestCookie(name) != nil
}

// String returns a human-readable representation of the Result.
// Sensitive headers are masked; body content is never included, only its size,
// because response bodies frequently carry credentials (OAuth token endpoints,
// session payloads) that must not reach logs.
func (r *Result) String() string {
	if r == nil || r.Response == nil {
		return "Result{}"
	}

	// Pre-calculate approximate size to reduce allocations
	estimatedSize := 128 + len(r.Response.Status) // Base size for status, content length
	if r.Meta != nil {
		estimatedSize += 64 // Duration and attempts
	}
	if len(r.Response.Headers) > 0 {
		estimatedSize += 32 + len(r.Response.Headers)*16 // Headers
	}
	if len(r.Response.Cookies) > 0 {
		estimatedSize += 32 // Cookies count
	}
	if len(r.Response.Body) > 0 {
		estimatedSize += 32 // "Body: [N bytes omitted]"
	}

	// Use the pooled buffer (see resultBuilderPool for why bytes.Buffer).
	b, ok := resultBuilderPool.Get().(*bytes.Buffer)
	if !ok || b == nil {
		b = &bytes.Buffer{}
	}
	b.Reset()
	b.Grow(estimatedSize)

	var numBuf [20]byte

	b.WriteString("Result{Status: ")
	b.Write(strconv.AppendInt(numBuf[:0], int64(r.Response.StatusCode), 10))
	b.WriteByte(' ')
	b.WriteString(r.Response.Status)
	b.WriteString(", ContentLength: ")
	b.Write(strconv.AppendInt(numBuf[:0], r.Response.ContentLength, 10))

	if r.Meta != nil {
		b.WriteString(", Duration: ")
		b.WriteString(r.Meta.Duration.String())
		b.WriteString(", Attempts: ")
		b.Write(strconv.AppendInt(numBuf[:0], int64(r.Meta.Attempts), 10))
	}

	if len(r.Response.Headers) > 0 {
		b.WriteString(", Headers: ")
		b.Write(strconv.AppendInt(numBuf[:0], int64(len(r.Response.Headers)), 10))
		b.WriteString(" [")
		first := true
		for key := range r.Response.Headers {
			if !first {
				b.WriteString(", ")
			}
			first = false
			// Canonicalize before the lookup:
			// hand-built Results (docs bless constructing Result directly) may carry non-canonical keys,
			// e.g. "authorization", which a raw-key check would miss,
			// printing the credential name unmasked.
			canonical := http.CanonicalHeaderKey(key)
			if sensitiveHeaders[canonical] || r.extraSensitiveHeaders[canonical] {
				b.WriteString(key)
				b.WriteString(": ***")
			} else {
				b.WriteString(key)
			}
		}
		b.WriteByte(']')
	}

	if len(r.Response.Cookies) > 0 {
		b.WriteString(", Cookies: ")
		b.Write(strconv.AppendInt(numBuf[:0], int64(len(r.Response.Cookies)), 10))
	}

	if len(r.Response.Body) > 0 {
		// SECURITY: never include body content in String(),
		// because bodies often carry bearer tokens or session data; size only.
		b.WriteString(", Body: [")
		b.Write(strconv.AppendInt(numBuf[:0], int64(len(r.Response.Body)), 10))
		b.WriteString(" bytes omitted]")
	}

	b.WriteByte('}')

	result := b.String() // String() copies; nothing aliases the pooled buffer
	// Guard against retaining an oversized backing array in the pool,
	// matching the cap guards on formBuilderPool and the engine text-buffer pool.
	if b.Cap() <= maxResultBuilderCap {
		resultBuilderPool.Put(b)
	}
	return result
}

// SaveToFile saves the response body to a file at the specified path.
// Unlike Download, which returns ErrFileExists unless Overwrite is set,
// an existing destination is overwritten unconditionally.
// Returns ErrResponseBodyEmpty if the body is nil or empty,
// or ErrDownloadInProgress when another writer holds the download lock for the same path in this process.
// The file path is validated for security (path traversal, symlinks, and Windows hazards).
//
// The body is written to a "<path>.httpc-tmp" sibling and atomically renamed into place:
// a symlink swapped in after the path check is never opened for writing,
// and an interrupted save never leaves a partial destination file.
func (r *Result) SaveToFile(filePath string) error {
	// len check matches Unmarshal's emptiness rule:
	// a non-nil zero-byte body (e.g. an empty chunked response) must not silently create an empty file,
	// because the documented contract says ErrResponseBodyEmpty.
	if r == nil || r.Response == nil || len(r.Response.RawBody) == 0 {
		return ErrResponseBodyEmpty
	}

	validatedPath, err := prepareFilePath(filePath)
	if err != nil {
		return fmt.Errorf("file path validation failed: %w", err)
	}

	// Serialize with Download on the same destination:
	// both write the same "<path>.httpc-tmp" sibling,
	// and two concurrent writers would interleave writes and double-rename into a corrupt file,
	// with no error to either caller.
	// Same in-process scope as Download's lock:
	// cross-process coordination remains the caller's responsibility.
	release, ok := acquireDownloadLock(validatedPath)
	if !ok {
		return fmt.Errorf("%w: %s", ErrDownloadInProgress, validatedPath)
	}
	defer release()

	// Shared ladder with writeDownloadBody's fresh-download path (see atomicTempFile):
	// the symlink defense and open flags live in one place.
	f, tmpPath, err := atomicTempFile(validatedPath)
	if err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}
	// Write via an explicit handle + Sync rather than os.WriteFile,
	// matching writeDownloadBody's crash-consistency posture:
	// the rename below must not publish content that a power loss could still lose.
	// os.WriteFile never fsyncs.
	if _, err := f.Write(r.Response.RawBody); err != nil {
		_ = f.Close() // best-effort cleanup of a partial write
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to write file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close() // best-effort cleanup
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to sync file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to close file: %w", err)
	}
	return finalizeAtomicReplace(tmpPath, validatedPath)
}
