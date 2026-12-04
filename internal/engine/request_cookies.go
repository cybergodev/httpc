package engine

import (
	"net/http"
	"strings"
)

// buildCookieHeader constructs a "name=value; name2=value2" string from cookies,
// applying the same sanitization rules as net/http.AddCookie. It uses a pooled
// buffer (textBufferPool) and a fast-path scan so that already-valid values
// (the common case after ValidateCookie) incur zero intermediate allocations.
func buildCookieHeader(cookies []http.Cookie) string {
	sb := getTextBuffer()
	// Pre-grow to the estimated size so the buffer's backing array is
	// allocated (or reused from the pool) once instead of growing
	// incrementally.
	sb.Grow(len(cookies) * 32)
	for i := range cookies {
		if sb.Len() > 0 {
			sb.WriteString("; ")
		}
		sb.WriteString(sanitizeCookieName(cookies[i].Name))
		sb.WriteByte('=')
		sb.WriteString(sanitizeCookieValue(cookies[i].Value))
	}
	result := sb.String() // String() copies; nothing aliases the pooled buffer
	putTextBuffer(sb, maxTextBufferCap)
	return result
}

// sanitizeCookieName sanitizes a cookie name for the Cookie request header,
// matching net/http.sanitizeCookieName: \n and \r are REPLACED with "-"
// (net/http replaces, it does not delete) so the header stays one line.
// Fast path: returns the original string when the name is clean.
func sanitizeCookieName(name string) string {
	for i := 0; i < len(name); i++ {
		if name[i] == '\n' || name[i] == '\r' {
			return strings.NewReplacer("\n", "-", "\r", "-").Replace(name)
		}
	}
	return name
}

// sanitizeCookieValue sanitizes a cookie value for the Cookie request header,
// matching net/http.sanitizeCookieValue: bytes invalid in a cookie value are
// DROPPED (net/http drops them with a warning; the former octal \ooo escaping
// here was pre-RFC-6265 stdlib behavior and produced values strict servers
// mis-parse), and a value containing a space or comma is wrapped in double
// quotes — RFC 6265's quoted-string form, which an unquoted space violates.
// Fast path: returns the original string when the value is clean and needs
// no quoting.
func sanitizeCookieValue(v string) string {
	for i := 0; i < len(v); i++ {
		if !validCookieValueByte(v[i]) {
			return sanitizeCookieValueSlow(v, i)
		}
	}
	if strings.ContainsAny(v, " ,") {
		return `"` + v + `"`
	}
	return v
}

func sanitizeCookieValueSlow(v string, start int) string {
	b := make([]byte, 0, len(v))
	b = append(b, v[:start]...)
	for i := start; i < len(v); i++ {
		if c := v[i]; validCookieValueByte(c) {
			b = append(b, c)
		}
		// Invalid bytes are dropped, matching net/http's sanitizeOrWarn.
	}
	s := string(b)
	if strings.ContainsAny(s, " ,") {
		return `"` + s + `"`
	}
	return s
}

// validCookieValueByte reports whether b is a valid byte in a Cookie
// request-header value, matching net/http.validCookieValueByte.
func validCookieValueByte(b byte) bool {
	return 0x20 <= b && b < 0x7f && b != '"' && b != ';' && b != '\\'
}

// escapeQuotes escapes backslashes and double quotes in filenames per RFC 7578.
// Optimized to use a pooled buffer (see textBufferPool).
func escapeQuotes(s string) string {
	// Fast path: no escapes needed - use direct byte scanning
	var hasEscape bool
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '"' {
			hasEscape = true
			break
		}
	}
	if !hasEscape {
		return s
	}

	// Slow path: build escaped string using the pooled buffer
	sb := getTextBuffer()
	sb.Grow(len(s) + len(s)/10) // Pre-allocate ~10% extra for escapes

	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			sb.WriteString("\\\\")
		case '"':
			sb.WriteString("\\\"")
		default:
			sb.WriteByte(s[i])
		}
	}

	result := sb.String() // String() copies; nothing aliases the pooled buffer
	// Discard oversized buffers so a malicious multipart filename (user-controlled,
	// full of escape chars) can't grow the pooled backing array and bloat memory.
	putTextBuffer(sb, maxTextBufferCap)
	return result
}
