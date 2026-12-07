package httpc

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

// isNilValue reports whether value is nil or a TYPED nil (a nil pointer, map, slice,
// func, or channel held in the interface —
// the common shape of a nil pointer from a conditionally-built struct or JSON decode).
// Such values emit no query parameter,
// matching the untyped-nil skip,
// and keeping the literal "<nil>" that fmt renders for a typed nil out of the URL.
// The Interface kind in the switch is unreachable — reflect.ValueOf unwraps
// one interface level, so Kind never reports Interface — and is kept
// defensively alongside the other nilable kinds.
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

// WithHeader sets a single HTTP header on the request.
// Returns ErrInvalidHeader if the key or value contains invalid characters —
// CRLF injection prevention.
//
// DomainClient capture: on a DomainClient this header IS captured into session state;
// captureFromOptions recognizes the named header option,
// so it persists for every subsequent request on that client, even if this request fails.
// To send a header once without persisting it, use a custom option —
// custom options are never captured:
//
//	result, err := client.Get(url, httpc.RequestOptionFunc(func(r httpc.RequestMutator) error {
//	    r.SetHeader("Range", "bytes=0-1023")
//	    return nil
//	}))
func WithHeader(key, value string) RequestOption {
	return &headerOption{key: key, value: value}
}

// WithHeaderMap sets multiple headers from a map.
// Returns ErrInvalidHeader if any key or value contains invalid characters —
// CRLF injection prevention.
//
// DomainClient capture: captured into session state and persists for later requests on the client;
// see WithHeader for the one-shot escape hatch.
func WithHeaderMap(headers map[string]string) RequestOption {
	return &headerMapOption{headers: headers}
}

// WithUserAgent sets the User-Agent header. It is a shortcut for WithHeader("User-Agent", userAgent).
//
// DomainClient capture: captured into session state and persists for later requests on the client.
// It is a WithHeader passthrough —
// one probe request with WithUserAgent("probe/1.0") permanently changes the client's UA.
// See WithHeader for the one-shot escape hatch.
func WithUserAgent(userAgent string) RequestOption {
	return WithHeader("User-Agent", userAgent)
}

// WithQuery sets a single query parameter on the request.
// Returns an error if the key is empty, too long, or contains invalid characters,
// or if the formatted value exceeds the maximum allowed length.
func WithQuery(key string, value any) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if err := validation.ValidateQueryKey(key); err != nil {
			return err
		}

		// nil values (untyped or typed — see isNilValue) emit no parameter,
		// keeping the literal "%3Cnil%3E" out of the URL.
		if isNilValue(value) {
			return nil
		}
		if valueLen := queryValueLength(value); valueLen > validation.MaxValueLen {
			return fmt.Errorf("%w: query value too long (max %d)", ErrInvalidQuery, validation.MaxValueLen)
		}

		params, ok := r.(types.QueryParamsEnsurer)
		if !ok {
			return fmt.Errorf("%w: query option requires a request supporting query-param initialization", ErrInvalidQuery)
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
			return fmt.Errorf("%w: query option requires a request supporting query-param initialization", ErrInvalidQuery)
		}
		existing := ensurer.EnsureQueryParams()

		// Validate in sorted key order:
		// the reported offending key is deterministic,
		// regardless of map iteration order (see WithHeaderMap).
		for _, k := range sortedKeys(params) {
			v := params[k]
			if err := validation.ValidateQueryKey(k); err != nil {
				return fmt.Errorf("%w: invalid key %s: %w", ErrInvalidQuery, k, err)
			}

			// Skip nil values, untyped or typed (see WithQuery / isNilValue):
			// a nil value emits no parameter rather than rendering as the literal "<nil>".
			if isNilValue(v) {
				continue
			}
			if valueLen := queryValueLength(v); valueLen > validation.MaxValueLen {
				return fmt.Errorf("%w: query value too long for key %s (max %d)", ErrInvalidQuery, k, validation.MaxValueLen)
			}
			existing[k] = v
		}
		return nil
	})
}

// WithQueryValues sets query parameters with repeated-key support (url.Values
// semantics): "tag=a&tag=b" is inexpressible via WithQuery/WithQueryMap, whose
// map holds one value per key. Validation follows WithQuery — key charset and
// length, per-element value length; an empty element emits as an empty value
// ("k="), including a nil element inside a []any (asymmetric by design: a
// top-level nil VALUE emits nothing, a nil element inside a slice is a
// position that still carries the key). Keys merge into the request's query
// map: a key already set via WithQuery keeps its existing value first, then
// the values given here; conversely a later WithQuery on the same key
// overwrites what this option set. Supplied slices are copied, so callers may
// reuse or mutate their url.Values while the request is in flight.
// Returns an error if any key is empty, too long, or contains invalid
// characters, or if any element exceeds the maximum allowed length.
func WithQueryValues(values url.Values) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if len(values) == 0 {
			return nil
		}
		ensurer, ok := r.(types.QueryParamsEnsurer)
		if !ok {
			return fmt.Errorf("%w: query option requires a request supporting query-param initialization", ErrInvalidQuery)
		}
		existing := ensurer.EnsureQueryParams()

		// Validate in sorted key order: the reported offending key is
		// deterministic, regardless of map iteration order (see WithQueryMap).
		for _, k := range sortedKeys(values) {
			elems := values[k]
			if err := validation.ValidateQueryKey(k); err != nil {
				return fmt.Errorf("%w: invalid key %s: %w", ErrInvalidQuery, k, err)
			}
			for _, e := range elems {
				if len(e) > validation.MaxValueLen {
					return fmt.Errorf("%w: query value too long for key %s (max %d)", ErrInvalidQuery, k, validation.MaxValueLen)
				}
			}
			if len(elems) == 0 {
				continue
			}
			// Merge with any value already set for the key: both parts emit.
			// Values stay FLAT — this option appends elements, never a slice
			// value. A nested slice the caller supplied is expanded into
			// repeated key=value pairs by the engine's wire path
			// (writeQueryParamPairs recurses into []string/[]any); it is NOT
			// rendered via the %v default. The caller's slice is copied
			// (SetQueryParams' copy contract) so a later same-key append can
			// never write into the caller's backing array.
			switch prev := existing[k].(type) {
			case nil:
				copied := make([]string, len(elems))
				copy(copied, elems)
				existing[k] = copied
			case []string:
				copied := make([]string, 0, len(prev)+len(elems))
				copied = append(copied, prev...)
				copied = append(copied, elems...)
				existing[k] = copied
			case []any:
				combined := make([]any, 0, len(prev)+len(elems))
				combined = append(combined, prev...)
				for _, e := range elems {
					combined = append(combined, e)
				}
				existing[k] = combined
			default:
				combined := make([]any, 0, 1+len(elems))
				combined = append(combined, prev)
				for _, e := range elems {
					combined = append(combined, e)
				}
				existing[k] = combined
			}
		}
		return nil
	})
}

// queryValueLength returns the formatted length of a query parameter value,
// WITHOUT materializing the formatted string. For numeric and bool types,
// it formats into a stack-allocated buffer (strconv.Append*) and measures the result,
// avoiding the heap allocation that FormatQueryParam (strconv.Itoa/FormatFloat) would incur.
// The value is formatted again later during encoding,
// so computing the length this way removes a redundant per-WithQuery allocation.
// The returned length is identical to len(FormatQueryParam(v)) for scalars;
// for multi-value slices ([]string, []any) it returns the LONGEST element,
// matching the per-element value cap the wire path enforces one pair at a time.
//
// MAINTENANCE: This type switch mirrors engine.FormatQueryParam (request.go),
// and engine.writeQueryParamValue (pools.go). If a new type is added to one,
// add it to all three so validation and encoding stay consistent.
func queryValueLength(v any) int {
	switch val := v.(type) {
	case nil:
		return 0
	case string:
		return len(val)
	case []string:
		maxLen := 0
		for _, e := range val {
			if len(e) > maxLen {
				maxLen = len(e)
			}
		}
		return maxLen
	case []any:
		maxLen := 0
		for _, e := range val {
			if l := queryValueLength(e); l > maxLen {
				maxLen = l
			}
		}
		return maxLen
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

// sortedKeys returns the keys of m in ascending order.
// Shared by the sorted-validation paths:
// WithHeaderMap, WithQueryMap, WithCookieMap, validateFormInput, SessionManager.SetHeaders.
// The first offending key reported is stable across runs.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ensureCookieCapacity grows the slice if needed to accommodate additional entries.
// The minimum capacity of 4 avoids repeated regrowth:
// when cookies arrive in several small options (the per-request slice starts empty every time).
func ensureCookieCapacity(existing []http.Cookie, additional int) []http.Cookie {
	if cap(existing) < len(existing)+additional {
		newCap := max(len(existing)+additional, 4)
		grown := make([]http.Cookie, len(existing), newCap)
		copy(grown, existing)
		return grown
	}
	return existing
}

// WithCookies adds cookies to the request after validation.
// Returns an error if any cookie fails validation (empty name, control or invalid characters);
// the message names the offending cookie.
// An empty slice is a no-op, not an error.
//
// DomainClient capture: captured into session state and persists for later requests on the client;
// see WithHeader for the one-shot escape hatch.
//
//	result, err := client.Get("https://api.example.com",
//	    httpc.WithCookies([]http.Cookie{{Name: "session_id", Value: "abc123"}}),
//	)
func WithCookies(cookies []http.Cookie) RequestOption {
	if len(cookies) == 0 {
		// No-op option rather than nil: consumers here skip nil options,
		// but callers storing or forwarding the result should not have to defend,
		// against a nil RequestOption.
		return RequestOptionFunc(func(RequestMutator) error { return nil })
	}
	return &cookieOption{cookies: cookies}
}

// WithCookieMap sets multiple cookies from a map of name-value pairs.
// For cookies with additional attributes (Domain, Path, Secure, etc.),
// use WithCookies or WithCookieString instead.
// Returns an error if any cookie name or value fails validation;
// the error message includes the cookie name that failed.
// A nil map is a no-op, not an error.
//
// DomainClient capture: captured into session state and persists for later requests on the client;
// see WithHeader for the one-shot escape hatch.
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

	// Pre-parse the map into a slice so the option can be captured statically (see cookieOption);
	// iteration stays in sorted name order,
	// so the reported offending cookie and the resulting Cookie header order stay deterministic —
	// regardless of map iteration order.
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
// An empty string is a no-op, not an error.
//
// DomainClient capture: captured into session state and persists for later requests on the client;
// see WithHeader for the one-shot escape hatch.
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

// parseCookieString parses a raw "Name=Value; Name=Value" header string into cookies,
// rejecting malformed segments (missing '=' or empty name) per the WithCookieString
// contract. The gate consumes parseCookieHeaderReport's drop list — the parser is
// the single grammar owner, so validation cannot drift from parsing.
func parseCookieString(cookieString string) ([]http.Cookie, error) {
	// Fast path, and the historical wording for a string that can never yield a
	// pair: "" and whitespace-only inputs error here rather than succeed with
	// zero cookies, as they always have.
	if strings.IndexByte(cookieString, '=') < 0 {
		return nil, fmt.Errorf("malformed cookie: missing '=' separator")
	}

	parsed, dropped := parseCookieHeaderReport(cookieString)

	// The historical gate trimmed unicode whitespace, quoted the trimmed text,
	// and passed unicode-whitespace-only segments as stray separators —
	// reproduce exactly that on the reported drops.
	for _, pair := range dropped {
		segment := strings.TrimSpace(pair)
		if segment == "" {
			continue // stray separator between pairs (outside cookie OWS)
		}
		idx := strings.IndexByte(segment, '=')
		if idx < 0 {
			return nil, fmt.Errorf("malformed cookie: missing '=' separator in segment %q", segment)
		}
		if strings.TrimSpace(segment[:idx]) == "" {
			return nil, fmt.Errorf("malformed cookie: empty name before '='")
		}
	}
	if parsed == nil {
		return nil, nil
	}

	cookies := make([]http.Cookie, 0, len(parsed))
	for _, cookie := range parsed {
		// TrimSpace guard: the parser's OWS-only trim admits a name of pure
		// non-OWS whitespace (e.g. "\n=v" → Name "\n"), which the historical
		// unicode-trim gate rejected — keep rejecting it.
		if strings.TrimSpace(cookie.Name) == "" {
			return nil, fmt.Errorf("malformed cookie: empty name before '='")
		}
		cookies = append(cookies, http.Cookie{
			Name:  cookie.Name,
			Value: cookie.Value,
		})
	}

	return cookies, nil
}

// WithSecureCookie validates cookies already added to the request —
// against the required security attributes in securityConfig (Secure, HttpOnly, SameSite).
//
// It validates only cookies present when it is applied — place it AFTER all WithCookies/WithCookieMap options.
// For order-independent session-level enforcement use SessionManager.SetCookieSecurity.
//
//	security := &httpc.CookieSecurityConfig{RequireSecure: true, RequireHttpOnly: true, RequireSameSite: "Strict"}
//	result, err := client.Get(url, httpc.WithSecureCookie(security))
//
// Returns an error if securityConfig is nil, or if any cookie on the request fails the security check.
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
