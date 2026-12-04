package httpc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

// isNilValue reports whether value is nil or a TYPED nil (a nil pointer, map,
// slice, func, or channel held in the interface — the common shape of a nil
// pointer from a conditionally-built struct or JSON decode). Such values
// emit no query parameter, matching the untyped-nil skip and keeping the
// literal "<nil>" that fmt renders for a typed nil out of the URL.
func isNilValue(value any) bool {
	if value == nil {
		return true
	}
	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

// headerOption is the named request-option type backing WithHeader. It exists
// (rather than an anonymous closure) so SessionManager.captureFromOptions can
// statically extract the header without executing the option — executing every
// user option twice was the old capture-pass behavior this avoids.
type headerOption struct {
	key   string
	value string
}

// apply implements the RequestOption contract for headerOption.
func (o *headerOption) apply(r RequestMutator) error {
	if err := validation.ValidateHeaderKeyValue(o.key, o.value); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}
	r.SetHeader(o.key, o.value)
	return nil
}

// headerMapOption is the named request-option type backing WithHeaderMap (see
// headerOption for why it is named rather than an anonymous closure).
type headerMapOption struct {
	headers map[string]string
}

// apply implements the RequestOption contract for headerMapOption.
func (o *headerMapOption) apply(r RequestMutator) error {
	// Validate in sorted key order so the reported offending key is
	// deterministic regardless of map iteration order.
	for _, k := range sortedKeys(o.headers) {
		if err := validation.ValidateHeaderKeyValue(k, o.headers[k]); err != nil {
			return fmt.Errorf("%w %q: %w", ErrInvalidHeader, k, err)
		}
		r.SetHeader(k, o.headers[k])
	}
	return nil
}

// cookieOption is the named request-option type backing WithCookies,
// WithCookieMap, and WithCookieString (see headerOption for why it is named).
// The concrete cookie slice is stored so captureFromOptions can extract it
// statically.
type cookieOption struct {
	cookies []http.Cookie
}

// apply implements the RequestOption contract for cookieOption.
func (o *cookieOption) apply(r RequestMutator) error {
	if len(o.cookies) == 0 {
		return nil
	}

	// Last-set-wins per name: an earlier cookie with the same name — from a
	// previous option in this request, or from session state applied before
	// per-request options — is REPLACED, not appended alongside. Appending
	// produced "Cookie: sid=old; sid=new", and servers (first-match, like
	// net/http's r.Cookie) read the stale value, so a per-request override
	// silently lost.
	existing := ensureCookieCapacity(r.Cookies(), len(o.cookies))

	for i := range o.cookies {
		if err := validation.ValidateCookie(&o.cookies[i]); err != nil {
			return fmt.Errorf("invalid cookie %s: %w", o.cookies[i].Name, err)
		}
		replaced := false
		for j := range existing {
			if existing[j].Name == o.cookies[i].Name {
				existing[j] = o.cookies[i]
				replaced = true
				break
			}
		}
		if !replaced {
			existing = append(existing, o.cookies[i])
		}
	}

	r.SetCookies(existing)
	return nil
}

// proxyOption is the named request-option type backing WithProxy. It is a
// package-level ROUTING option rather than a per-request modifier: the
// package-level dispatch (withDefault / Download) extracts it statically —
// before any request is built — and routes the call to a dedicated proxy
// client instead of the default client. It never reaches the engine.
type proxyOption struct {
	url string
}

// apply implements the RequestOption contract for proxyOption. It always
// returns an error: WithProxy is meaningful only on package-level functions,
// which strip this option during routing. On an explicit client instance
// (client.Get, DomainClient, ...) the option has no per-request meaning, so
// failing loudly is honest — use Config.Connection.ProxyURL there instead.
func (o *proxyOption) apply(r RequestMutator) error {
	return fmt.Errorf("WithProxy is a package-level routing option; set Config.Connection.ProxyURL on the client instance instead")
}

// fingerprintOption is the named request-option type backing WithTLSFingerprint.
// Like proxyOption it is a package-level ROUTING option: the dispatch layer
// extracts it statically and routes the call to a dedicated fingerprinted
// client. It never reaches the engine.
type fingerprintOption struct {
	preset string
}

// apply implements the RequestOption contract for fingerprintOption. It always
// returns an error: WithTLSFingerprint is meaningful only on package-level
// functions, which strip this option during routing. On an explicit client
// instance use Config.Security.TLSFingerprint instead.
func (o *fingerprintOption) apply(r RequestMutator) error {
	return fmt.Errorf("WithTLSFingerprint is a package-level routing option; set Config.Security.TLSFingerprint on the client instance instead")
}

// systemProxyOption is the named request-option type backing WithSystemProxy.
// Like proxyOption and fingerprintOption it is a package-level ROUTING option:
// the dispatch layer extracts it statically and routes the call to a dedicated
// client with system-proxy detection enabled. It never reaches the engine and
// carries no data (a marker).
type systemProxyOption struct{}

// apply implements the RequestOption contract for systemProxyOption. It always
// returns an error: WithSystemProxy is meaningful only on package-level
// functions, which strip this option during routing. On an explicit client
// instance use Config.Connection.EnableSystemProxy instead.
func (o *systemProxyOption) apply(r RequestMutator) error {
	return fmt.Errorf("WithSystemProxy is a package-level routing option; set Config.Connection.EnableSystemProxy on the client instance instead")
}

// WithProxy sets a proxy for a package-level request. It is a routing option:
// the package-level functions (Get, Post, Request, Download, ...) extract it
// and route the call through a dedicated proxy client, leaving the shared
// default client (and any other in-flight requests) untouched.
//
// On an explicit client instance it returns an error — use
// Config.Connection.ProxyURL there instead.
//
// The proxy URL accepts http, https, socks5, and socks5h schemes (the same
// set ValidateProxyURL accepts for Config.Connection.ProxyURL). It takes
// precedence over the default client's own proxy configuration.
//
//	// Route this one request through a proxy, leaving the default client as-is
//	result, err := httpc.Get("https://example.com",
//	    httpc.WithProxy("http://127.0.0.1:7890"),
//	)
//
// SECURITY: like Connection.ProxyURL, the proxy URL may carry credentials
// (user:pass@host). httpc never logs them, but do not embed secrets in source.
func WithProxy(proxyURL string) RequestOption {
	return &proxyOption{url: proxyURL}
}

// WithTLSFingerprint sets a browser TLS fingerprint preset for a package-level
// request. Like WithProxy it is a routing option: the package-level functions
// (Get, Post, Request, Download, ...) extract it and route the call through a
// dedicated fingerprinted client, leaving the shared default client untouched.
//
// On an explicit client instance it returns an error — use
// Config.Security.TLSFingerprint there instead.
//
// The value must be a known preset (case-insensitive, whitespace-trimmed):
// "chrome", "firefox", and their OS/version aliases (see
// SecurityConfig.TLSFingerprint for the full list). An unknown preset fails the
// request with ErrInvalidSecurity, mirroring ValidateConfig.
//
//	// Impersonate Chrome on this one call, leaving the default client as-is
//	result, err := httpc.Get("https://example.com",
//	    httpc.WithTLSFingerprint("chrome-windows"),
//	)
func WithTLSFingerprint(preset string) RequestOption {
	return &fingerprintOption{preset: preset}
}

// WithSystemProxy routes a package-level request through a client that uses
// automatic system proxy detection. Like WithProxy and WithTLSFingerprint it is
// a routing option: the package-level functions (Get, Post, Request, Download,
// ...) extract it and route the call through a dedicated client with
// Connection.EnableSystemProxy set, leaving the shared default client untouched.
//
// On an explicit client instance it returns an error — use
// Config.Connection.EnableSystemProxy there instead.
//
// Detection reads environment variables (HTTP_PROXY/HTTPS_PROXY/NO_PROXY) and
// platform settings (Windows registry, macOS system configuration). Requests to
// localhost/loopback and NO_PROXY-exempt hosts bypass the proxy, matching
// net/http behavior. When no system proxy is configured the request connects
// directly. Only a STATIC proxy is detected: PAC scripts (AutoConfigURL) and
// WPAD auto-detection are not evaluated — on a PAC-only network set the proxy
// explicitly via WithProxy or the environment variables.
//
// It composes with WithProxy and WithTLSFingerprint, but WithProxy takes
// precedence: a call carrying both WithProxy and WithSystemProxy routes through
// the explicit proxy, matching Config's priority (ProxyURL > EnableSystemProxy).
//
//	// Route this one call through the system-configured proxy, if any
//	result, err := httpc.Get("https://example.com",
//	    httpc.WithSystemProxy(),
//	)
func WithSystemProxy() RequestOption {
	return &systemProxyOption{}
}

// WithHeader sets a single HTTP header on the request.
// Returns ErrInvalidHeader if the key or value contains invalid characters
// (CRLF injection prevention).
//
// DomainClient capture: on a DomainClient this header IS captured into
// SessionManager state before the request runs (captureFromOptions
// recognizes the named header option) and persists for every subsequent
// request on that client — even if this request fails. To send a header once
// without persisting it, use a custom option (custom options are never
// captured):
//
//	httpc.RequestOptionFunc(func(r httpc.RequestMutator) error {
//	    r.SetHeader("Range", "bytes=0-1023")
//	    return nil
//	})
func WithHeader(key, value string) RequestOption {
	return &headerOption{key: key, value: value}
}

// WithHeaderMap sets multiple headers from a map.
// Returns ErrInvalidHeader if any key or value contains invalid characters
// (CRLF injection prevention).
//
// DomainClient capture: like WithHeader, every entry here IS captured into
// SessionManager state on a DomainClient and persists for subsequent
// requests; see WithHeader for the one-shot (custom-option) escape hatch.
func WithHeaderMap(headers map[string]string) RequestOption {
	return &headerMapOption{headers: headers}
}

// WithUserAgent sets the User-Agent header.
// This is kept as a convenience function since it's commonly used.
//
// DomainClient capture: this is a WithHeader passthrough, so on a
// DomainClient the value IS captured into the session and pins the UA for
// every subsequent request on that client — one probe request with
// WithUserAgent("probe/1.0") permanently changes the client's UA. See
// WithHeader for the one-shot escape hatch.
func WithUserAgent(userAgent string) RequestOption {
	return WithHeader("User-Agent", userAgent)
}

// WithBasicAuth sets HTTP Basic Authentication using the provided username and password.
// Unlike the equivalent WithHeader("Authorization", "Basic …"), this option is
// NOT captured into SessionManager state (only the named header/cookie option
// types are captured) — credentials deliberately do not
// persist into session snapshots. Re-apply it per request when using a
// DomainClient, or use WithHeader if session capture is wanted.
// Returns ErrInvalidCredentials if username is empty, or if username or password
// exceeds the maximum length or contains invalid characters.
func WithBasicAuth(username, password string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if username == "" {
			return fmt.Errorf("%w: username cannot be empty", ErrInvalidCredentials)
		}
		if err := validation.ValidateCredential(username, validation.MaxCredLen, true, "username"); err != nil {
			return fmt.Errorf("%w: invalid username: %w", ErrInvalidCredentials, err)
		}
		if err := validation.ValidateCredential(password, validation.MaxCredLen, false, "password"); err != nil {
			return fmt.Errorf("%w: invalid password: %w", ErrInvalidCredentials, err)
		}

		// Efficient string concatenation and encoding
		creds := username + ":" + password
		r.SetHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
		return nil
	})
}

// WithBearerToken sets the Authorization header to "Bearer <token>".
// Like WithBasicAuth (and unlike the equivalent WithHeader("Authorization", …)),
// this option is NOT captured into SessionManager state — credentials
// deliberately do not persist into session snapshots. Re-apply it per request
// when using a DomainClient, or use WithHeader if session capture is wanted.
// Returns ErrInvalidCredentials if token is empty or fails token format validation.
func WithBearerToken(token string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if token == "" {
			return fmt.Errorf("%w: token cannot be empty", ErrInvalidCredentials)
		}
		if err := validation.ValidateToken(token); err != nil {
			return fmt.Errorf("%w: invalid token: %w", ErrInvalidCredentials, err)
		}

		r.SetHeader("Authorization", "Bearer "+token)
		return nil
	})
}

// WithQuery sets a single query parameter on the request.
// Returns an error if the key is empty, too long, or contains invalid characters,
// or if the formatted value exceeds the maximum allowed length.
func WithQuery(key string, value any) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if err := validation.ValidateQueryKey(key); err != nil {
			return err
		}

		// Skip nil values (untyped or typed — see isNilValue): a nil value
		// emits no parameter. Previously a typed nil was stored raw and
		// rendered as the literal "%3Cnil%3E" in the URL.
		if isNilValue(value) {
			return nil
		}
		if valueLen := queryValueLength(value); valueLen > validation.MaxValueLen {
			return fmt.Errorf("query value too long (max %d)", validation.MaxValueLen)
		}

		params, ok := r.(types.QueryParamsEnsurer)
		if !ok {
			return fmt.Errorf("query option requires a request supporting query-param initialization")
		}
		params.EnsureQueryParams()[key] = value
		return nil
	})
}

// WithQueryMap sets multiple query parameters from a map.
// Returns an error if any key is empty, too long, or contains invalid characters,
// or if any formatted value exceeds the maximum allowed length.
func WithQueryMap(params map[string]any) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		ensurer, ok := r.(types.QueryParamsEnsurer)
		if !ok {
			return fmt.Errorf("query option requires a request supporting query-param initialization")
		}
		existing := ensurer.EnsureQueryParams()

		// Validate in sorted key order so the reported offending key is
		// deterministic regardless of map iteration order (see WithHeaderMap).
		for _, k := range sortedKeys(params) {
			v := params[k]
			if err := validation.ValidateQueryKey(k); err != nil {
				return fmt.Errorf("invalid key %s: %w", k, err)
			}

			// Skip nil values, untyped or typed (see WithQuery / isNilValue):
			// a nil value emits no parameter rather than rendering as the
			// literal "<nil>".
			if isNilValue(v) {
				continue
			}
			if valueLen := queryValueLength(v); valueLen > validation.MaxValueLen {
				return fmt.Errorf("query value too long for key %s (max %d)", k, validation.MaxValueLen)
			}
			existing[k] = v
		}
		return nil
	})
}

// queryValueLength returns the formatted length of a query parameter value
// WITHOUT materializing the formatted string. For numeric and bool types it
// formats into a stack-allocated buffer (strconv.Append*) and measures the
// result, avoiding the heap allocation that FormatQueryParam (strconv.Itoa/
// FormatFloat) would incur. The value is formatted again later during encoding,
// so computing the length this way removes a redundant per-WithQuery allocation.
// The returned length is identical to len(FormatQueryParam(v)) for all inputs.
//
// MAINTENANCE: This type switch mirrors engine.FormatQueryParam (request.go)
// and engine.writeQueryParamValue (pools.go). If a new type is added to one,
// add it to all three so validation and encoding stay consistent.
func queryValueLength(v any) int {
	switch val := v.(type) {
	case nil:
		return 0
	case string:
		return len(val)
	case bool:
		if val {
			return 4 // "true"
		}
		return 5 // "false"
	case int:
		var buf [20]byte
		return len(strconv.AppendInt(buf[:0], int64(val), 10))
	case int64:
		var buf [20]byte
		return len(strconv.AppendInt(buf[:0], val, 10))
	case int32:
		var buf [20]byte
		return len(strconv.AppendInt(buf[:0], int64(val), 10))
	case uint:
		var buf [20]byte
		return len(strconv.AppendUint(buf[:0], uint64(val), 10))
	case uint64:
		var buf [20]byte
		return len(strconv.AppendUint(buf[:0], val, 10))
	case uint32:
		var buf [20]byte
		return len(strconv.AppendUint(buf[:0], uint64(val), 10))
	case float64:
		var buf [32]byte
		return len(strconv.AppendFloat(buf[:0], val, 'f', -1, 64))
	case float32:
		var buf [32]byte
		return len(strconv.AppendFloat(buf[:0], float64(val), 'f', -1, 32))
	default:
		// fmt.Stringer and other types: fall back to FormatQueryParam.
		return len(engine.FormatQueryParam(v))
	}
}

// WithJSON sets the request body as JSON and sets Content-Type to application/json.
// This is a convenience method; the equivalent is WithBody(data, BodyJSON).
// The value is JSON-encoded regardless of input type: a string "hello" is
// sent as the JSON value "hello" (quoted). To send raw
// JSON text or bytes verbatim, use WithBody(data) (auto) with an explicit
// Content-Type header instead.
// Returns an error if data is nil or cannot be encoded.
func WithJSON(data any) RequestOption {
	if data == nil {
		// Keep the format-specific nil message; delegating to WithBody would
		// surface its generic "request body cannot be nil" instead.
		return RequestOptionFunc(func(RequestMutator) error {
			return fmt.Errorf("JSON data cannot be nil")
		})
	}
	// Delegate the encode→SetBody→SetHeader sequence to WithBody's BodyJSON
	// branch: one implementation for both entry points (the applyFormBody
	// pattern — the former copy here had already drifted from WithBody's
	// nil error message).
	return WithBody(data, BodyJSON)
}

// WithXML sets the request body as XML and sets Content-Type to application/xml.
// This is a convenience method; the equivalent is WithBody(data, BodyXML).
// The value is XML-encoded regardless of input type.
// Returns an error if data is nil or cannot be encoded.
func WithXML(data any) RequestOption {
	if data == nil {
		// Keep the format-specific nil message; see WithJSON.
		return RequestOptionFunc(func(RequestMutator) error {
			return fmt.Errorf("XML data cannot be nil")
		})
	}
	// Delegate to WithBody's BodyXML branch; see WithJSON.
	return WithBody(data, BodyXML)
}

// encodeExplicitBody enforces the documented "forces JSON/XML encoding
// regardless of input type" contract of the explicit body kinds: string and
// []byte inputs are passed through the encoder (a raw "hello" becomes the
// JSON value "hello"; a []byte becomes its base64 JSON form) instead of
// reaching the engine's verbatim string/[]byte branches — which used to put
// invalid JSON on the wire under a Content-Type: application/json header.
// Every other type passes through unchanged: the engine's Build already
// marshals those per the kind, and io.Reader bodies keep their pass-through
// semantics (an encoder cannot consume a stream).
func encodeExplicitBody(data any, encode func(any) ([]byte, error)) (any, error) {
	switch data.(type) {
	case string, []byte:
		return encode(data)
	default:
		return data, nil
	}
}

// WithBody sets the request body with automatic or explicit type detection.
// When kind is BodyAuto (or omitted), the body type is auto-detected based on the input:
//   - string → text/plain
//   - []byte → application/octet-stream
//   - map[string]string → application/x-www-form-urlencoded
//   - *FormData → multipart/form-data
//   - io.Reader → passed through (no Content-Type set)
//   - other types → application/json (default)
//
// Note: when Security.MaxRequestBodySize is configured, io.Reader bodies are
// enforced at send time by a counting reader that aborts the transfer once
// the limit is crossed (known body types are sized before sending).
//
// Explicit kinds (BodyJSON, BodyXML, BodyForm, BodyBinary, BodyMultipart) override auto-detection.
//
// Example:
//
//	// Auto-detect (JSON for struct/map)
//	result, err := client.Post(url, httpc.WithBody(data, httpc.BodyAuto))
//
//	// Explicit XML
//	result, err := client.Post(url, httpc.WithBody(data, httpc.BodyXML))
//
//	// Auto-detect omitted (same as BodyAuto)
//	result, err := client.Post(url, httpc.WithBody(data))
//
// Returns an error if data is nil, or if the body type is incompatible with the
// specified BodyKind (e.g., BodyMultipart requires *FormData, BodyForm requires
// map[string]string or url.Values, BodyBinary requires []byte or string).
// Under BodyAuto an EMPTY []byte (len 0) is also rejected ("binary data
// cannot be empty") while an empty string is sent as a zero-length
// text/plain body — for an intentionally empty request body, omit the body
// option entirely or pass WithBody("").
func WithBody(data any, kind ...BodyKind) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if data == nil {
			return fmt.Errorf("request body cannot be nil")
		}

		bodyKind := BodyAuto
		if len(kind) > 0 {
			bodyKind = kind[0]
		}
		// Reject out-of-range kinds instead of silently treating them as
		// BodyAuto (BodyKind is an untyped int enum; a computed value like
		// BodyKind(42) would otherwise send an unintended Content-Type).
		// Every other numeric option in this file range-checks; this one
		// previously did not.
		if bodyKind != BodyAuto && (bodyKind < BodyJSON || bodyKind > BodyMultipart) {
			return fmt.Errorf("invalid body kind: %d", bodyKind)
		}

		switch bodyKind {
		case BodyJSON:
			v, err := encodeExplicitBody(data, json.Marshal)
			if err != nil {
				return fmt.Errorf("JSON encode failed: %w", err)
			}
			r.SetBody(v)
			r.SetHeader("Content-Type", "application/json")
		case BodyXML:
			v, err := encodeExplicitBody(data, xml.Marshal)
			if err != nil {
				return fmt.Errorf("XML encode failed: %w", err)
			}
			r.SetBody(v)
			r.SetHeader("Content-Type", "application/xml")
		case BodyForm:
			// Shared validate-then-encode path with WithForm (see applyFormBody),
			// so both entry points use identical ordering and cannot drift.
			if err := applyFormBody(r, data); err != nil {
				return err
			}
		case BodyBinary:
			binaryData, err := convertToBinary(data)
			if err != nil {
				return fmt.Errorf("convert to binary: %w", err)
			}
			r.SetBody(binaryData)
			r.SetHeader("Content-Type", "application/octet-stream")
		case BodyMultipart:
			formData, ok := data.(*FormData)
			if !ok || formData == nil {
				// A typed-nil passes the assertion but would panic the
				// encoder at Build time (fd.Fields on a nil pointer).
				return fmt.Errorf("multipart body requires non-nil *FormData, got %T", data)
			}
			r.SetBody(formData)
		case BodyAuto:
			fallthrough
		default:
			contentType, err := setAutoDetectedBody(r, data)
			if err != nil {
				return err
			}
			if contentType != "" {
				r.SetHeader("Content-Type", contentType)
			}
		}

		return nil
	})
}

// formBuilderPool reduces buffer allocations for building form-encoded
// strings. It pools *bytes.Buffer — NOT strings.Builder (whose Reset
// discards the backing array, retaining only the ~32-byte header);
// bytes.Buffer.Reset keeps the backing slice. String() itself returns an
// independent copy (the []byte→string conversion) — only Bytes() aliases
// the live buffer.
var formBuilderPool = sync.Pool{
	New: func() any { return &bytes.Buffer{} },
}

// formKeysPool reduces allocations for the scratch key slice used to sort
// multi-field form maps in encodeFormFields — the facade twin of the engine's
// queryKeysPool. Stores *[]string for the same reason: the stable pointer lets
// the backing array be reused (boxing a bare slice value into any would
// allocate a fresh slice header on every Put, defeating the pool).
var formKeysPool = sync.Pool{
	New: func() any {
		s := make([]string, 0, 4)
		return &s
	},
}

// maxFormKeys caps the pooled scratch slice to prevent memory bloat,
// matching the engine's maxQueryKeys guard.
const maxFormKeys = 64

// getFormKeys returns a pointer to a zero-length scratch slice for collecting
// form keys. Append through the pointer (*kp = append(*kp, ...)) so growth
// updates the shared header.
func getFormKeys() *[]string {
	kp, ok := formKeysPool.Get().(*[]string)
	if !ok || kp == nil {
		s := make([]string, 0, 4)
		return &s
	}
	*kp = (*kp)[:0]
	return kp
}

// putFormKeys returns a scratch key slice to the pool after clearing the live
// string references. clear zeroes len(*kp) slots only: key strings from
// earlier, larger forms remain reachable in the backing array up to cap
// (bounded at maxFormKeys = 64) until overwritten by later use — the same
// bounded-residue trade-off the engine's putQueryKeys documents.
func putFormKeys(kp *[]string) {
	if kp == nil || cap(*kp) > maxFormKeys {
		return // oversized scratch is left for GC
	}
	clear(*kp)
	*kp = (*kp)[:0]
	formKeysPool.Put(kp)
}

// encodeFormFields encodes a map[string]string to url-encoded form string.
// Uses a pooled *bytes.Buffer (formBuilderPool) and a pooled scratch key slice
// (formKeysPool) to avoid the intermediate url.Values map and per-call key
// allocations. Writes escaped keys/values straight into the builder via
// AppendQueryEscape, avoiding the intermediate string allocations that
// QueryEscape would incur.
//
// Keys are sorted alphabetically before encoding, producing deterministic output
// for the same input — matching url.Values.Encode() semantics. This ensures
// consistent wire format across calls, which is important for test determinism,
// request signing/HMAC, and caching.
func encodeFormFields(data map[string]string) string {
	if len(data) == 0 {
		return ""
	}

	sb, ok := formBuilderPool.Get().(*bytes.Buffer)
	if !ok || sb == nil {
		sb = &bytes.Buffer{}
	}
	sb.Reset()
	sb.Grow(len(data) * 32)

	if len(data) == 1 {
		// Single field skips the key scratch slice: nothing to sort, and the
		// one-field form is the common case (mirrors the engine's
		// appendQueryParams single fast path).
		for k, v := range data {
			engine.AppendQueryEscape(sb, k)
			sb.WriteByte('=')
			engine.AppendQueryEscape(sb, v)
		}
	} else {
		// Sort keys for deterministic encoding (matches url.Values.Encode behavior).
		kp := getFormKeys()
		for k := range data {
			*kp = append(*kp, k)
		}
		slices.Sort(*kp)

		for i, k := range *kp {
			if i > 0 {
				sb.WriteByte('&')
			}
			engine.AppendQueryEscape(sb, k)
			sb.WriteByte('=')
			engine.AppendQueryEscape(sb, data[k])
		}
		putFormKeys(kp)
	}

	result := sb.String() // String() copies; nothing aliases the pooled buffer
	if sb.Cap() <= 4096 {
		formBuilderPool.Put(sb)
	}
	return result
}

// convertToForm converts data to url-encoded form string.
func convertToForm(data any) (string, error) {
	switch v := data.(type) {
	case map[string]string:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		return encodeFormFields(v), nil
	case url.Values:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		return v.Encode(), nil
	default:
		return "", fmt.Errorf("form body requires map[string]string or url.Values, got %T", data)
	}
}

// applyFormBody validates, URL-encodes, and sets a form body on the request.
// It is the single shared implementation for the two form-body entry points
// (WithForm and WithBody(data, BodyForm)). Both now use the same
// validate-then-encode ordering — validation runs first, so invalid input is
// rejected before any encoding work — which removes the previous duplication
// and the inconsistent ordering that existed between the two paths.
func applyFormBody(r RequestMutator, data any) error {
	if err := validateFormInput(data); err != nil {
		return err
	}
	encoded, err := convertToForm(data)
	if err != nil {
		return err
	}
	r.SetBody(encoded)
	r.SetHeader("Content-Type", "application/x-www-form-urlencoded")
	return nil
}

// convertToBinary converts data to []byte for binary body.
func convertToBinary(data any) ([]byte, error) {
	switch v := data.(type) {
	case []byte:
		if len(v) == 0 {
			return nil, fmt.Errorf("binary data cannot be empty")
		}
		return v, nil
	case string:
		if v == "" {
			return nil, fmt.Errorf("binary data cannot be empty")
		}
		return []byte(v), nil
	default:
		return nil, fmt.Errorf("binary body requires []byte or string, got %T", data)
	}
}

// setAutoDetectedBody sets body with auto-detected content type.
// Returns the content type to set, or empty string if no Content-Type should be set.
func setAutoDetectedBody(r RequestMutator, data any) (string, error) {
	switch v := data.(type) {
	case string:
		r.SetBody(v)
		return "text/plain; charset=utf-8", nil
	case []byte:
		// Empty and nil are rejected by the shared gate (convertToBinary) —
		// one owner of "binary data cannot be empty", previously three
		// hand-synced copies (here, WithBinary, and BodyBinary's branch).
		if _, err := convertToBinary(v); err != nil {
			return "", err
		}
		r.SetBody(v)
		return "application/octet-stream", nil
	case *FormData:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		r.SetBody(v)
		// Content-Type will be set by multipart writer with boundary
		return "", nil
	case io.Reader:
		r.SetBody(v)
		// Don't set Content-Type for raw reader, let caller handle it
		return "", nil
	case map[string]string:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		// Reuse the shared validate-then-encode path (applyFormBody) so the
		// auto-detected form body gets the same field validation as WithForm /
		// WithBody(BodyForm). Previously this branch called encodeFormFields
		// directly, skipping control-character and size validation.
		// Returns "" because applyFormBody already sets the Content-Type header,
		// avoiding a redundant SetHeader call by the caller.
		if err := applyFormBody(r, v); err != nil {
			return "", err
		}
		return "", nil
	default:
		// Default to JSON for all other types
		r.SetBody(data)
		return "application/json", nil
	}
}

// WithForm sets the request body as URL-encoded form data.
// Each field key and value is validated for control characters and size limits.
// This is a convenience method with per-field validation; the general-purpose
// alternative is WithBody(data, BodyForm).
// Returns an error if data is nil, or if any field key or value contains control
// characters or exceeds the maximum length.
func WithForm(data map[string]string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if data == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		// Shared validate-then-encode path with WithBody(BodyForm) (see applyFormBody).
		return applyFormBody(r, data)
	})
}

// validateFormKey checks a form field key (name) for emptiness, length, and
// control characters. Less restrictive than header validation — allows
// underscores, dots, brackets, and other characters valid in form field names.
func validateFormKey(key string) error {
	if key == "" {
		return fmt.Errorf("form field key cannot be empty")
	}
	if len(key) > validation.MaxHeaderKeyLen {
		return fmt.Errorf("form field key too long: %s (max %d)", key, validation.MaxHeaderKeyLen)
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] == 0x7F {
			return fmt.Errorf("form field key %q contains control characters", key)
		}
	}
	return nil
}

// validateFormValue checks a single form field value for size and control
// characters. The key is used only for error context.
func validateFormValue(key, value string) error {
	if len(value) > validation.MaxValueLen {
		return fmt.Errorf("form field value too long for key %s (max %d)", key, validation.MaxValueLen)
	}
	for i := 0; i < len(value); i++ {
		if (value[i] < 0x20 && value[i] != 0x09) || value[i] == 0x7F {
			return fmt.Errorf("form field value for key %q contains control characters", key)
		}
	}
	return nil
}

// validateFormField checks form field key and value for control characters
// and size limits. Convenience wrapper around validateFormKey + validateFormValue.
func validateFormField(key, value string) error {
	if err := validateFormKey(key); err != nil {
		return err
	}
	return validateFormValue(key, value)
}

// validateFormInput validates all fields in form input data.
// Handles both map[string]string and url.Values to ensure consistent
// validation regardless of the input type used. Rejects nil inputs so that
// validation (not encoding) is the single gatekeeper for invalid data.
// Fields are validated in sorted key order so the reported offending field is
// deterministic regardless of map iteration order (see WithHeaderMap).
func validateFormInput(data any) error {
	switch v := data.(type) {
	case map[string]string:
		if v == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		keys := sortedKeys(v)
		for _, k := range keys {
			if err := validateFormField(k, v[k]); err != nil {
				return err
			}
		}
	case url.Values:
		if v == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		keys := sortedKeys(v)
		for _, k := range keys {
			// Validate the key once (covers the case of a key with no values,
			// which the per-value loop below would skip).
			if err := validateFormKey(k); err != nil {
				return err
			}
			for _, val := range v[k] {
				if err := validateFormValue(k, val); err != nil {
					return err
				}
			}
		}
	default:
		return fmt.Errorf("form data must be map[string]string or url.Values, got %T", data)
	}
	return nil
}

// sortedKeys returns the keys of m in ascending order. Shared by the
// sorted-validation paths (WithHeaderMap, WithQueryMap, WithCookieMap,
// validateFormInput, SessionManager.SetHeaders) so the first offending key
// reported is stable across runs.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// WithFormData sets the request body as multipart/form-data.
// This is a convenience method; the equivalent is WithBody(data, BodyMultipart).
//
// Concurrency: the *FormData is used as-is, not copied. A single FormData
// value must not be shared across concurrently executing requests — the
// WithFile option mutates its Files map in place, and concurrent requests
// sharing one value would race on that map.
//
// Validation: field names, filenames, and per-file ContentType values
// containing control characters (CR/LF/NUL/DEL, etc.) are rejected — they
// would otherwise allow MIME header injection in the outgoing body. The same
// check runs at the encoding layer, so a FormData constructed directly (not
// via WithFile) is subject to identical limits. A nil *FileData map entry
// fails the request rather than silently dropping the file.
// Returns an error if data is nil.
func WithFormData(data *FormData) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if data == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		r.SetBody(data)
		return nil
	})
}

// WithFile adds a file upload to the request as multipart/form-data.
// Multiple WithFile options merge their files into a single multipart body;
// the same field name is overwritten. Any non-form body set earlier is replaced.
// The merge mutates the request's existing *FormData in place — see the
// WithFormData doc for why a FormData value must not be shared across
// concurrent requests.
// Only bare filenames are accepted: field names and filenames containing
// path separators or traversal sequences ("..") are rejected outright (not
// resolved), and the name "." is rejected as well.
func WithFile(fieldName, filename string, content []byte) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if fieldName == "" {
			return fmt.Errorf("field name cannot be empty")
		}
		if filename == "" {
			return fmt.Errorf("filename cannot be empty")
		}
		if err := validation.ValidateFieldName(fieldName, "field name"); err != nil {
			return fmt.Errorf("invalid field name: %w", err)
		}
		if err := validation.ValidateFieldName(filename, "filename"); err != nil {
			return fmt.Errorf("invalid filename: %w", err)
		}

		// ValidateFieldName has already rejected separators and ".."
		// components, so the filename is a bare name here; the only surviving
		// degenerate is the current-directory spelling.
		if filename == "." {
			return fmt.Errorf("invalid filename: %q", filename)
		}
		cleanFilename := filename

		// Merge into an existing FormData body so multiple WithFile options
		// upload together; any other body type is replaced as before. The
		// nil guard treats a typed-nil *FormData (passable via a custom
		// RequestOptionFunc) like any other replaceable body — every sibling
		// body path carries the same guard.
		if existing, ok := r.Body().(*FormData); ok && existing != nil {
			if existing.Files == nil {
				existing.Files = make(map[string]*FileData, 1)
			}
			existing.Files[fieldName] = &FileData{
				Filename: cleanFilename,
				Content:  content,
			}
		} else {
			r.SetBody(&FormData{
				Files: map[string]*FileData{
					fieldName: {
						Filename: cleanFilename,
						Content:  content,
					},
				},
			})
		}
		return nil
	})
}

// WithFileStream adds a STREAMED file upload to the request as
// multipart/form-data: the content is read from src at send time and never
// buffered in memory, so uploads of arbitrary size cost constant memory.
// Merge semantics mirror WithFile (appended to the request's existing
// *FormData; any non-form body set earlier is replaced; the same field name
// must not appear in Files or twice in streams).
//
// io.Reader sources are single-shot: the request is sent with
// Transfer-Encoding: chunked (no exact Content-Length), 307/308 redirects
// are returned unfollowed (the body cannot be replayed), and enabling
// retries on the request fails fast — the reader is exhausted after the
// first attempt. Use WithFileFromPath for exact Content-Length, redirect
// replay, and retry support.
func WithFileStream(fieldName, filename string, src io.Reader) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if fieldName == "" {
			return fmt.Errorf("field name cannot be empty")
		}
		if filename == "" {
			return fmt.Errorf("filename cannot be empty")
		}
		if err := validation.ValidateFieldName(fieldName, "field name"); err != nil {
			return fmt.Errorf("invalid field name: %w", err)
		}
		if err := validation.ValidateFieldName(filename, "filename"); err != nil {
			return fmt.Errorf("invalid filename: %w", err)
		}
		if filename == "." {
			return fmt.Errorf("invalid filename: %q", filename)
		}
		if src == nil {
			return fmt.Errorf("stream source cannot be nil")
		}
		return appendStreamFile(r, StreamFileData{
			FieldName: fieldName,
			Filename:  filename,
			Reader:    src,
		})
	})
}

// WithFileFromPath adds a file upload streamed from disk: the file is opened
// at send time (never loaded into memory), the request carries an exact
// Content-Length derived from the file size, 307/308 redirects replay by
// re-opening the file, and retries re-open it per attempt. A file that
// changes size between request build and send fails the request instead of
// uploading truncated content.
//
// filename defaults to the base name of path and is validated like
// WithFile's (bare names only: no separators, no ".."). Merge semantics
// mirror WithFileStream.
func WithFileFromPath(fieldName, path string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if fieldName == "" {
			return fmt.Errorf("field name cannot be empty")
		}
		if err := validation.ValidateFieldName(fieldName, "field name"); err != nil {
			return fmt.Errorf("invalid field name: %w", err)
		}
		if path == "" {
			return fmt.Errorf("file path cannot be empty")
		}
		if path == "." || strings.HasSuffix(path, "/") || strings.HasSuffix(path, "\\") {
			return fmt.Errorf("invalid file path: %q", path)
		}
		// The derived filename is what lands in Content-Disposition, so it
		// must pass the same bare-name gates as WithFile's. filepath.Base is
		// GOOS-specific (backslashes are not separators on Unix), so both
		// separator styles are checked explicitly rather than relying on the
		// token validator to catch them.
		filename := filepath.Base(filepath.Clean(path))
		if filename == "." || filename == string(filepath.Separator) ||
			strings.ContainsAny(filename, `/\`) || strings.Contains(filename, "..") {
			return fmt.Errorf("path %q does not end in a usable filename", path)
		}
		if err := validation.ValidateFieldName(filename, "filename"); err != nil {
			return fmt.Errorf("invalid filename derived from path: %w", err)
		}
		return appendStreamFile(r, StreamFileData{
			FieldName: fieldName,
			Filename:  filename,
			Path:      path,
		})
	})
}

// appendStreamFile merges one StreamFileData into the request's FormData,
// mirroring WithFile's in-place merge and rejecting a field name that would
// produce two same-named parts (one in Files, one in Streams — servers
// disagree on which wins, so the ambiguity is refused).
func appendStreamFile(r RequestMutator, sf StreamFileData) error {
	existing, ok := r.Body().(*FormData)
	if !ok || existing == nil {
		existing = &FormData{}
		r.SetBody(existing)
	}
	if _, dup := existing.Files[sf.FieldName]; dup {
		return fmt.Errorf("stream field %q already used by a buffered file part", sf.FieldName)
	}
	for i := range existing.Streams {
		if existing.Streams[i].FieldName == sf.FieldName {
			return fmt.Errorf("stream field %q already used by another stream part", sf.FieldName)
		}
	}
	existing.Streams = append(existing.Streams, sf)
	return nil
}

// WithTimeout sets a per-request timeout that overrides the client's default timeout.
// Returns ErrInvalidTimeout if timeout is zero, negative, or exceeds 30 minutes.
// Zero is rejected because the engine reads it as "not set" — the request would
// silently fall back to the client's default timeout; use WithNoTimeout to
// disable the timeout for a request.
func WithTimeout(timeout time.Duration) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if timeout < 0 {
			return fmt.Errorf("%w: cannot be negative", ErrInvalidTimeout)
		}
		if timeout == 0 {
			return fmt.Errorf("%w: zero is not a valid timeout (it would silently fall back to the client default); use WithNoTimeout", ErrInvalidTimeout)
		}
		if timeout > maxTimeout {
			return fmt.Errorf("%w: exceeds %v", ErrInvalidTimeout, maxTimeout)
		}
		r.SetTimeout(timeout)
		return nil
	})
}

// WithContext sets the context for the request, enabling timeout and cancellation control.
// A context deadline NARROWS the client's default request timeout: the shorter
// of the two applies (a context deadline farther out leaves the client default
// in force, and a deadline-free context never lifts it — combine with
// WithNoTimeout for that). Use WithTimeout to override the budget explicitly.
// When the call also passes a ctx parameter (Request(ctx, url, opts...)), the
// context set by this option replaces it — options apply after the parameter,
// last write wins.
// Returns an error if ctx is nil.
func WithContext(ctx context.Context) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if ctx == nil {
			return fmt.Errorf("context cannot be nil")
		}
		r.SetContext(ctx)
		return nil
	})
}

// WithMaxRetries sets the maximum number of retry attempts for this request.
// A request with retries enabled buffers its io.Reader body once (capped by
// Retry.MaxRetryBodySize, default 100MB) so retries can replay it.
// Returns ErrInvalidRetry if maxRetries is negative or exceeds 10.
//
// Zero-value semantics across the numeric options differ by design: 0 here
// DISABLES retries for the request (overriding the client default), while
// WithMaxRedirects(0) disables redirect following for the request and
// WithTimeout(0) is an error — check each option's doc before relying on 0.
//
// Note: retrying follows the client's idempotency policy — non-idempotent
// methods (POST, PATCH, custom) are not retried unless the client sets
// Retry.RetryNonIdempotent or this request passes WithRetryNonIdempotent(true);
// without either of those, MaxRetries only bounds idempotent requests.
func WithMaxRetries(maxRetries int) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if maxRetries < 0 || maxRetries > maxRetryAttempts {
			return fmt.Errorf("%w: must be 0-%d, got %d", ErrInvalidRetry, maxRetryAttempts, maxRetries)
		}
		r.SetMaxRetries(maxRetries)
		return nil
	})
}

// WithRetryNonIdempotent overrides, for this single request, whether
// non-idempotent methods (POST, PATCH, custom methods) may be retried. It
// takes precedence over the client-level Retry.RetryNonIdempotent setting in
// both directions: WithRetryNonIdempotent(true) retries a POST on a
// client that otherwise forbids it, and WithRetryNonIdempotent(false) pins a
// single attempt on a client that allows it.
//
// SAFETY: enabling retries for a non-idempotent request means a timeout or
// retryable 5xx may cause the request body to be sent more than once. Only
// use it against endpoints that tolerate replay (or protect them with an
// idempotency key). See RetryConfig.RetryNonIdempotent for the default policy.
func WithRetryNonIdempotent(allow bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		// No-op on a RequestMutator that does not expose the override: the
		// per-request override is optional, and only the engine request carries
		// the field (see internal/types/interfaces.go).
		if s, ok := r.(types.RetryNonIdempotentSetter); ok {
			s.SetRetryNonIdempotent(&allow)
		}
		return nil
	})
}

// WithNoTimeout disables the client-level request timeout (Config.Timeouts.Request)
// for this single request, allowing it to run as long as the server takes.
// It does not affect dial/TLS/response-header timeouts, and two limits still
// apply: an explicit WithTimeout on the same request, and any deadline on the
// caller-provided context (via WithContext or the ctx parameter) are always
// honored.
//
// Use for long-running calls (large uploads/downloads, slow reports) on a
// client whose default timeout would otherwise cut them off.
func WithNoTimeout() RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		// No-op on a RequestMutator without the override (see
		// WithRetryNonIdempotent).
		if s, ok := r.(types.NoTimeoutSetter); ok {
			s.SetNoTimeout(true)
		}
		return nil
	})
}

// WithFollowRedirects controls whether HTTP redirects are followed for this request.
func WithFollowRedirects(follow bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		r.SetFollowRedirects(&follow)
		return nil
	})
}

// WithAllowPrivateIPs overrides the client's SSRF policy for this single request.
// When allow is true, the request may target localhost and private/reserved IP
// ranges (127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16, etc.) and may
// follow redirects to such addresses. When allow is false, SSRF protection is
// enforced for this request even if the client was configured with
// Security.AllowPrivateIPs=true.
//
// This is a per-request escape hatch from SSRF protection. It is intended for
// cases where a client that uses secure defaults (AllowPrivateIPs=false) must
// occasionally reach an internal service, loopback address, or local development
// server — without relaxing the security posture of the whole client.
//
// SECURITY: Only enable this on requests whose URL is trusted and not derived
// from untrusted user input. SSRF protection exists to prevent an attacker from
// making your process reach private/internal endpoints; disabling it per request
// reopens that risk for this call. For whole-client access to internal services,
// prefer setting Security.AllowPrivateIPs=true on the Config. Clients built
// with Security.DisablePerRequestSSRFOverride=true ignore this option in both
// directions (the configured stance always applies).
//
// Example (default client blocks private IPs; this call opts in per request):
//
//	result, err := httpc.Get("http://localhost:8080/health",
//	    httpc.WithAllowPrivateIPs(true),
//	)
func WithAllowPrivateIPs(allow bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		// No-op on a RequestMutator without the override (see
		// WithRetryNonIdempotent).
		if s, ok := r.(types.PrivateIPSetter); ok {
			s.SetAllowPrivateIPs(&allow)
		}
		return nil
	})
}

// WithStreamBody enables streaming mode where the response body is not buffered
// into memory; the body is read directly via the engine Response's RawBodyReader.
//
// IMPORTANT: streaming is only effective through Download (and any other path
// that consumes the engine Response directly). When used with the standard
// request methods — Get, Post, Put, Patch, Delete, Head, Options, or Request —
// the request fails with ErrStreamBodyRequiresDownload: those methods buffer
// the body into a Result and cannot hand the stream to the caller, so an empty
// body would be returned silently. To stream a large body without buffering,
// use Download.
func WithStreamBody(stream bool) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		r.SetStreamBody(stream)
		return nil
	})
}

// WithMaxRedirects sets the maximum number of redirects to follow for this request.
// Returns ErrInvalidMaxRedirects if maxRedirects is negative or exceeds 50.
//
// A value of 0 disables redirect following for this request: the first
// redirect is not followed and the call fails with a "stopped after 0
// redirects" error — the *Result is nil, the redirect response itself is not
// handed back to the caller (the same error shape as exceeding any other
// limit). For a variant that hands back the redirect response without an
// error, use WithFollowRedirects(false). This per-request zero differs from
// the config-level Security.MaxRedirects, where 0 means "not configured" and
// maps to the default limit of 10.
//
// Counting matches net/http: the limit includes the initial request, so
// WithMaxRedirects(n) follows at most n-1 redirects (the default 10 follows 9).
func WithMaxRedirects(maxRedirects int) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if maxRedirects < 0 {
			return fmt.Errorf("%w: cannot be negative, got %d", ErrInvalidMaxRedirects, maxRedirects)
		}
		if maxRedirects > maxRedirectLimit {
			return fmt.Errorf("%w: exceeds maximum %d", ErrInvalidMaxRedirects, maxRedirectLimit)
		}
		r.SetMaxRedirects(&maxRedirects)
		return nil
	})
}

// WithBinary sets binary data as the request body with an optional content type.
// Returns an error if data is empty (nil or zero length — the shared
// convertToBinary gate, matching WithBody(BodyBinary)) or the content type
// contains invalid characters.
func WithBinary(data []byte, contentType ...string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if _, err := convertToBinary(data); err != nil {
			return err
		}

		ct := "application/octet-stream"
		if len(contentType) > 0 && contentType[0] != "" {
			ct = contentType[0]
		}
		if err := validation.ValidateHeaderKeyValue("Content-Type", ct); err != nil {
			return fmt.Errorf("invalid content type: %w", err)
		}

		r.SetBody(data)
		r.SetHeader("Content-Type", ct)
		return nil
	})
}

// ensureCookieCapacity grows the slice if needed to accommodate additional entries.
// The minimum capacity of 4 avoids repeated regrowth when cookies are added in
// several small options (the per-request slice starts empty every time).
func ensureCookieCapacity(existing []http.Cookie, additional int) []http.Cookie {
	if cap(existing) < len(existing)+additional {
		newCap := max(len(existing)+additional, 4)
		grown := make([]http.Cookie, len(existing), newCap)
		copy(grown, existing)
		return grown
	}
	return existing
}

// WithCookies adds one or more cookies to the request after validation.
// It pre-allocates capacity and validates all cookies in a single pass.
// Returns an error if any cookie fails validation (empty name, control
// characters, or invalid characters). The error message includes the
// cookie name that failed.
//
// DomainClient capture: on a DomainClient these cookies ARE captured into
// SessionManager state before the request runs and persist for subsequent
// requests (response cookies update them further). See WithHeader for the
// one-shot escape hatch (a custom RequestOptionFunc calling SetCookies is
// never captured).
//
// Example:
//
//	// Single cookie
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithCookies([]http.Cookie{{Name: "session_id", Value: "abc123"}}),
//	)
//
//	// Multiple cookies
//	cookies := []http.Cookie{
//	    {Name: "session_id", Value: "abc123"},
//	    {Name: "user_pref", Value: "dark_mode"},
//	    {Name: "lang", Value: "en"},
//	}
//	result, err = client.Get("https://api.example.com",
//	    httpc.WithCookies(cookies),
//	)
func WithCookies(cookies []http.Cookie) RequestOption {
	if len(cookies) == 0 {
		// No-op option rather than nil: consumers here skip nil options, but
		// callers storing or forwarding the result should not have to defend
		// against a nil RequestOption.
		return RequestOptionFunc(func(RequestMutator) error { return nil })
	}
	return &cookieOption{cookies: cookies}
}

// WithCookieMap sets multiple cookies from a map of name-value pairs.
// This is a convenience method for setting multiple simple cookies at once.
// For cookies with additional attributes (Domain, Path, Secure, etc.),
// use WithCookies or WithCookieString instead.
// Returns an error if any cookie name or value fails validation. The error
// message includes the cookie name that failed.
//
// DomainClient capture: like WithCookies, these cookies ARE captured into
// the session on a DomainClient and persist for subsequent requests.
//
// Example:
//
//	cookies := map[string]string{
//	    "session_id": "abc123",
//	    "user_pref":  "dark_mode",
//	    "lang":       "en",
//	}
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithCookieMap(cookies),
//	)
func WithCookieMap(cookies map[string]string) RequestOption {
	if cookies == nil {
		return RequestOptionFunc(func(RequestMutator) error { return nil }) // no-op, see WithCookies
	}

	// Pre-parse the map into a slice so the option can be captured statically
	// (see cookieOption); iteration stays in sorted name order so both the
	// reported offending cookie and the resulting Cookie header order are
	// deterministic regardless of map iteration order.
	parsed := make([]http.Cookie, 0, len(cookies))
	for _, name := range sortedKeys(cookies) {
		parsed = append(parsed, http.Cookie{Name: name, Value: cookies[name]})
	}

	o := &cookieOption{cookies: parsed}
	return o
}

// WithCookieString adds cookies from a raw Cookie header string to the request.
// Returns an error if the cookie string is malformed (missing '=' separator,
// empty name) or if any parsed cookie fails validation.
//
// DomainClient capture: like WithCookies, these cookies ARE captured into
// the session on a DomainClient and persist for subsequent requests.
func WithCookieString(cookieString string) RequestOption {
	if cookieString == "" {
		return RequestOptionFunc(func(RequestMutator) error { return nil }) // no-op, see WithCookies
	}

	cookies, err := parseCookieString(cookieString)
	if err != nil {
		return RequestOptionFunc(func(r RequestMutator) error { return fmt.Errorf("failed to parse cookie string: %w", err) })
	}

	if len(cookies) == 0 {
		return RequestOptionFunc(func(RequestMutator) error { return nil }) // no-op, see WithCookies
	}

	o := &cookieOption{cookies: cookies}
	return o
}

func parseCookieString(cookieString string) ([]http.Cookie, error) {
	// Quick validation for common malformed cases
	if strings.IndexByte(cookieString, '=') < 0 {
		return nil, fmt.Errorf("malformed cookie: missing '=' separator")
	}

	// An empty NAME in ANY segment is malformed. The leading-byte check this
	// replaces only caught "=" as the first byte of the whole string, so
	// " =a" / ";=a" parsed to an empty list — a silent no-op with no error,
	// while "=a" errored. A segment with NO '=' at all is likewise rejected:
	// the lenient parseCookieHeader below would silently drop it, losing a
	// mistyped cookie (e.g. a CSRF token) with no diagnostic.
	for segment := range strings.SplitSeq(cookieString, ";") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue // stray separator between pairs
		}
		idx := strings.IndexByte(segment, '=')
		if idx < 0 {
			return nil, fmt.Errorf("malformed cookie: missing '=' separator in segment %q", segment)
		}
		if strings.TrimSpace(segment[:idx]) == "" {
			return nil, fmt.Errorf("malformed cookie: empty name before '='")
		}
	}

	parsedCookies := parseCookieHeader(cookieString)
	if parsedCookies == nil {
		return nil, nil
	}

	cookies := make([]http.Cookie, 0, len(parsedCookies))
	for _, cookie := range parsedCookies {
		cookies = append(cookies, http.Cookie{
			Name:  cookie.Name,
			Value: cookie.Value,
		})
	}

	return cookies, nil
}

// WithOnRequest registers a callback invoked before the request is sent.
// The callback receives the request mutator, allowing inspection or modification
// of the request before it's transmitted.
//
// Multiple callbacks can be chained - they are executed in the order added.
// If any callback returns an error, the request is aborted.
//
// Example:
//
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithOnRequest(func(req httpc.RequestMutator) error {
//	        log.Printf("Sending %s request to %s", req.Method(), req.URL())
//	        return nil
//	    }),
//	)
//
// Returns an error if callback is nil.
func WithOnRequest(callback func(req RequestMutator) error) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if callback == nil {
			return fmt.Errorf("onRequest callback cannot be nil")
		}

		// The engine request satisfies RequestCallbackSetter; other RequestMutator
		// implementations do not carry callbacks, so the option is a no-op for
		// them (see internal/types/interfaces.go).
		setter, ok := r.(types.RequestCallbackSetter)
		if !ok {
			return nil
		}

		existing := setter.OnRequestMutator()
		setter.SetOnRequestMutator(func(req RequestMutator) error {
			if existing != nil {
				if err := existing(req); err != nil {
					return err
				}
			}
			return callback(req)
		})
		return nil
	})
}

// WithAuthFunc installs a per-attempt dynamic Authorization hook: f runs
// before the request is built (so headers it writes are validated and
// serialized like any other) and again on every retry attempt, so
// time-based (HMAC signatures) or nonce-based schemes refresh naturally.
// f runs BEFORE WithOnRequest callbacks; an onRequest that also writes
// Authorization wins (SetHeader last-write semantics).
//
// The hook is the escape hatch for auth schemes beyond the built-in
// WithBasicAuth/WithBearerToken — typically paired with the stateless
// Digest helpers:
//
//	var challenge httpc.DigestChallenge
//	client.Get(url, httpc.WithOnResponse(func(resp httpc.ResponseMutator) error {
//		challenge, _ = httpc.ParseWWWAuthenticate(resp.Headers().Get("WWW-Authenticate"))
//		return nil
//	}))
//	// Second request answers the challenge:
//	cnonce, err := httpc.NewDigestCNonce()
//	if err != nil {
//		return err
//	}
//	auth, err := httpc.BuildDigestAuthorization(challenge, "user", "pass", "GET", path, cnonce, 1)
//	if err != nil {
//		return err
//	}
//	client.Get(url, httpc.WithAuthFunc(func(ctx context.Context, req httpc.RequestMutator) error {
//		req.SetHeader("Authorization", auth)
//		return nil
//	}))
//
// Semantics: the closure is NOT captured into Session/DomainClient state
// (only the named header options are); cross-origin redirects strip the
// Authorization header exactly as for static auth options; a same-origin
// 307/308 keeps the ORIGINAL header — a digest's uri/nonce are bound to the
// first request, so expect the replay to draw a fresh 401.
//
// Returns an error if f is nil.
func WithAuthFunc(f func(ctx context.Context, req RequestMutator) error) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if f == nil {
			return fmt.Errorf("auth function cannot be nil")
		}
		setter, ok := r.(types.AuthFuncSetter)
		if !ok {
			return nil
		}
		setter.SetAuthFuncMutator(func(req RequestMutator) error {
			// The engine request exposes its (deadline-carrying) context;
			// the hook sees the same budget the attempt itself runs under.
			return f(req.Context(), req)
		})
		return nil
	})
}

// WithOnResponse registers a callback invoked after the response is received.
// The callback receives the response mutator, allowing inspection or modification
// of the response before it's returned to the caller.
//
// Multiple callbacks can be chained - they are executed in the order added.
// If any callback returns an error, the request fails with that error.
//
// Example:
//
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithOnResponse(func(resp httpc.ResponseMutator) error {
//	        log.Printf("Received response: %d %s", resp.StatusCode(), resp.Status())
//	        return nil
//	    }),
//	)
//
// Returns an error if callback is nil.
func WithOnResponse(callback func(resp ResponseMutator) error) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if callback == nil {
			return fmt.Errorf("onResponse callback cannot be nil")
		}

		// See WithOnRequest: no-op for RequestMutator implementations that do
		// not carry callbacks.
		setter, ok := r.(types.RequestCallbackSetter)
		if !ok {
			return nil
		}

		existing := setter.OnResponseMutator()
		setter.SetOnResponseMutator(func(resp ResponseMutator) error {
			if existing != nil {
				if err := existing(resp); err != nil {
					return err
				}
			}
			return callback(resp)
		})
		return nil
	})
}

// WithSecureCookie creates a request option that enforces cookie security attributes
// on cookies already added to the request. The securityConfig defines the required
// security attributes (Secure, HttpOnly, SameSite).
//
// IMPORTANT: This option validates only cookies present at the time it is applied.
// Place WithSecureCookie AFTER all WithCookies/WithCookieMap options:
//
//	// Correct order: add cookies first, then validate
//	result, err := client.Get(url,
//	    httpc.WithCookies(sessionCookies),
//	    httpc.WithCookieMap(otherCookies),
//	    httpc.WithSecureCookie(securityConfig),
//	)
//
// For session-level cookie security that validates all cookies regardless of order,
// use SessionManager.SetCookieSecurity instead.
//
// Example:
//
//	security := &httpc.CookieSecurityConfig{
//	    RequireSecure:     true,
//	    RequireHttpOnly:   true,
//	    RequireSameSite:   "Strict",
//	    AllowSameSiteNone: false,
//	}
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithSecureCookie(security),
//	)
//
// Returns an error if securityConfig is nil, or if any cookie on the request
// fails the security validation check.
func WithSecureCookie(securityConfig *CookieSecurityConfig) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if securityConfig == nil {
			return fmt.Errorf("security config cannot be nil")
		}

		existing := r.Cookies()
		for i := range existing {
			if err := validation.ValidateCookieSecurity(&existing[i], securityConfig); err != nil {
				return fmt.Errorf("cookie '%s' failed security validation: %w", existing[i].Name, err)
			}
		}

		return nil
	})
}
