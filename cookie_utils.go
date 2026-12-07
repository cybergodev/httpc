package httpc

import (
	"net/http"
	"strings"
)

// parseCookieHeader parses a Cookie header value into an []*http.Cookie.
// Malformed segments (missing '=', empty name) are dropped silently;
// parseCookieString (public_options_header.go) rejects them instead via
// parseCookieHeaderReport — one grammar owner, two consumption policies.
func parseCookieHeader(cookieHeader string) []*http.Cookie {
	cookies, _ := parseCookieHeaderReport(cookieHeader)
	return cookies
}

// parseCookieHeaderReport is parseCookieHeader with a drop report: dropped
// carries the OWS-trimmed texts of segments skipped as malformed (no '=' or
// empty name), in input order. Whitespace outside cookie OWS (e.g. a raw "\n"
// between pairs) is reported too — consumers reclassify it as an ignorable
// stray separator or an error.
// Allocation strategy: index-based trimming into one contiguous backing array,
// sized from the semicolon count, mirroring SessionManager.GetCookies.
// SECURITY: returns newly allocated slices — never shared or pooled memory —
// so the result cannot alias another request's cookies.
func parseCookieHeaderReport(cookieHeader string) ([]*http.Cookie, []string) {
	if cookieHeader == "" {
		return nil, nil
	}

	// One allocation holds every parsed cookie.
	// The semicolon count sizes the capacity exactly for well-formed headers.
	// The clamp of 16 guards against allocation amplification:
	// a hostile header of pure separators is legal within the 8KB value limit,
	// but would otherwise grow the capacity to ~1MB.
	// Headers with more than 16 real cookies grow via append.
	capHint := min(strings.Count(cookieHeader, ";")+1, 16)
	backing := make([]http.Cookie, 0, capHint)

	var dropped []string // nil until the first malformed segment (clean input stays allocation-free)

	headerLen := len(cookieHeader)
	start := 0

	for i := 0; i <= headerLen; i++ {
		if i == headerLen || cookieHeader[i] == ';' {
			if i > start {
				// Trim whitespace from the pair using indices (no allocation)
				pairStart, pairEnd := trimSpaceIndices(cookieHeader, start, i)
				if pairStart < pairEnd {
					pair := cookieHeader[pairStart:pairEnd]
					if idx := strings.IndexByte(pair, '='); idx > 0 {
						// Trim whitespace from name
						nameStart, nameEnd := trimSpaceIndices(pair, 0, idx)
						// Trim whitespace from value
						valueStart, valueEnd := trimSpaceIndices(pair, idx+1, len(pair))

						if nameStart < nameEnd {
							// Strip one DQUOTE pair (mirrors net/http readCookies):
							// the engine's writer quotes SP/comma values,
							// so quotes must not survive as value bytes and re-quote on the next send.
							if valueEnd-valueStart > 1 &&
								pair[valueStart] == '"' && pair[valueEnd-1] == '"' {
								valueStart++
								valueEnd--
							}
							backing = append(backing, http.Cookie{
								Name:  pair[nameStart:nameEnd],
								Value: pair[valueStart:valueEnd],
							})
						} else {
							// Defensive: unreachable for an OWS-trimmed pair (the
							// name region cannot be OWS-only), but a drop must not
							// silently vanish if that ever changes.
							dropped = append(dropped, pair)
						}
					} else {
						// No '=' or '=' at pair start: malformed.
						dropped = append(dropped, pair)
					}
				}
			}
			start = i + 1
		}
	}

	if len(backing) == 0 {
		return nil, dropped
	}

	result := make([]*http.Cookie, len(backing))
	for i := range backing {
		result[i] = &backing[i]
	}
	return result, dropped
}

// trimSpaceIndices returns the start and end indices of s[low:high] after trimming whitespace.
// This avoids allocating a new string.
func trimSpaceIndices(s string, low, high int) (int, int) {
	// Trim leading whitespace
	for low < high && isWhitespace(s[low]) {
		low++
	}
	// Trim trailing whitespace
	for high > low && isWhitespace(s[high-1]) {
		high--
	}
	return low, high
}

// isWhitespace reports whether byte c is a cookie OWS (optional whitespace).
// RFC 6265 Section 4.1.1 only permits SP and HTAB as OWS.
func isWhitespace(c byte) bool {
	return c == ' ' || c == '\t'
}
