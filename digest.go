package httpc

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// DigestChallenge is a parsed Digest challenge from a WWW-Authenticate (or Proxy-Authenticate) header value.
// Zero-value fields are absent from the challenge; Algorithm defaults to "MD5" per RFC 7616 §3.3
// when the challenge omits it (ParseWWWAuthenticate applies that default).
//
// The struct is deliberately stateless: httpc does not track nonce counts,
// and it does not issue automatic challenge/response round trips.
// Callers capture a 401's challenge (WithOnResponse reading the WWW-Authenticate header),
// compute an Authorization value with BuildDigestAuthorization,
// and send the follow-up request with WithAuthFunc or WithHeader.
// The nonce counter (nc) is the caller's responsibility across that sequence.
type DigestChallenge struct {
	// Realm is the protection-space identifier the server quoted.
	Realm string
	// Nonce is the server-generated challenge nonce.
	Nonce string
	// Opaque is echoed back verbatim when the challenge supplies it.
	Opaque string
	// Algorithm is the hash algorithm name: "MD5" (the default applied when the challenge omits it),
	// "MD5-sess", "SHA-256", or "SHA-256-sess".
	Algorithm string
	// QOP is the raw quality-of-protection list, e.g. `auth,auth-int`.
	QOP string
	// Charset is the challenge's charset directive, if present.
	Charset string
	// Stale marks a challenge issued for an expired nonce:
	// the same credentials may be re-sent without re-prompting the user.
	Stale bool
	// Userhash records a userhash=true request (RFC 7616 §3.4.4);
	// it is parsed for completeness but username hashing is not implemented —
	// the plain username is sent.
	Userhash bool
}

// ParseWWWAuthenticate parses a WWW-Authenticate header value and returns its Digest challenge.
// Comma-separated multi-challenge values (`Basic realm="x", Digest realm="y"`) are handled:
// a scheme word plus its first parameter (`Digest realm="..."`) forms one comma-token,
// so the leading word is split off before parameter matching.
// Quoted-string values honor backslash escaping;
// param and scheme names are matched case-insensitively.
//
// Errors: a value without any Digest challenge;
// a Digest challenge missing realm or nonce (both mandatory per RFC 7616 §3.3).
func ParseWWWAuthenticate(headerValue string) (DigestChallenge, error) {
	var (
		ch        DigestChallenge
		inDigest  bool
		sawDigest bool
	)
	setScheme := func(word string) {
		inDigest = strings.EqualFold(word, "digest")
		if inDigest {
			sawDigest = true
		}
	}
	storeParam := func(tok string) {
		name, value, hasValue := strings.Cut(tok, "=")
		if !hasValue {
			return // bare fragment of a non-Digest challenge
		}
		if !inDigest {
			return // parameter of a non-Digest challenge
		}
		value = strings.TrimLeft(value, " \t")
		if unq, ok := unquoteAuthParam(value); ok {
			value = unq
		}
		switch strings.ToLower(strings.TrimRight(name, " \t")) {
		case "realm":
			ch.Realm = value
		case "nonce":
			ch.Nonce = value
		case "opaque":
			ch.Opaque = value
		case "algorithm":
			ch.Algorithm = value
		case "qop":
			ch.QOP = value
		case "charset":
			ch.Charset = value
		case "stale":
			ch.Stale = strings.EqualFold(value, "true")
		case "userhash":
			ch.Userhash = strings.EqualFold(value, "true")
		}
	}
	for _, tok := range splitAuthTokens(headerValue) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		// A scheme word prefix is a leading run without '=' or '"' followed by whitespace:
		// e.g. `Digest realm="..."` or `Bearer realm=...`.
		if sp := strings.IndexAny(tok, " \t"); sp > 0 {
			if head, rest := tok[:sp], strings.TrimSpace(tok[sp+1:]); !strings.ContainsAny(head, "=\"") && rest != "" {
				setScheme(head)
				storeParam(rest)
				continue
			}
		}
		if !strings.Contains(tok, "=") {
			// A whole comma-token that is a bare word is a scheme on its own (e.g. a trailing `Bearer`),
			// never a Digest parameter.
			setScheme(tok)
			continue
		}
		storeParam(tok)
	}
	if !sawDigest {
		return DigestChallenge{}, fmt.Errorf("%w: no Digest challenge in WWW-Authenticate value", ErrInvalidDigestChallenge)
	}
	if ch.Realm == "" || ch.Nonce == "" {
		return DigestChallenge{}, fmt.Errorf("%w: digest challenge missing mandatory realm/nonce", ErrInvalidDigestChallenge)
	}
	if ch.Algorithm == "" {
		ch.Algorithm = "MD5" // RFC 7616 §3.3 default
	}
	return ch, nil
}

// splitAuthTokens splits a header value on commas that are outside quoted-string values;
// a nonce containing ',' inside quotes stays whole.
func splitAuthTokens(v string) []string {
	var (
		parts   []string
		cur     strings.Builder
		inQuote bool
		escaped bool
	)
	for _, r := range v {
		switch {
		case escaped:
			escaped = false
			cur.WriteRune(r)
		case inQuote && r == '\\':
			escaped = true
			cur.WriteRune(r)
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ',' && !inQuote:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

// unquoteAuthParam strips surrounding double quotes and resolves backslash escapes;
// ok is false for bare tokens, which the caller returns as-is (RFC 7616 quoted-string).
func unquoteAuthParam(v string) (string, bool) {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return v, false
	}
	body := v[1 : len(v)-1]
	var out strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && i+1 < len(body) {
			i++
		}
		out.WriteByte(body[i])
	}
	return out.String(), true
}

// NewDigestCNonce returns a fresh 64-hex-character client nonce from crypto/rand,
// the only randomness source appropriate for an authentication secret;
// RFC 7616 §3.2.2 requires an unguessable cnonce.
//
// Returns an error if the system random source fails.
func NewDigestCNonce() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate cnonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// BuildDigestAuthorization computes the Authorization header value answering ch for one request.
// The value starts with "Digest ". method and uri are the request's method and path-with-query —
// the uri as it will appear on the wire, matching what the server signs.
// cnonce and nc are the client nonce and nonce-count for this reuse of ch.Nonce (nc starts at 1).
//
// Supported algorithms: MD5, MD5-sess, SHA-256, SHA-256-sess.
// The algorithm name is echoed back as the challenge spelled it.
// qop "auth" is used when the challenge offers it;
// the emitted nc/cnonce pair keeps the response valid under qop.
// A challenge offering only "auth-int" is rejected.
// Hashing the body is the caller's protocol choice and is deliberately not implemented.
// A challenge without qop falls back to the legacy RFC 2069 response form.
//
// Errors: unknown algorithm, missing realm/nonce, empty username/uri, and auth-int-only qop.
// Send it as the Authorization header (WithAuthFunc or WithHeader) on the follow-up request.
func BuildDigestAuthorization(ch DigestChallenge, username, password, method, uri, cnonce string, nc uint64) (string, error) {
	if ch.Realm == "" || ch.Nonce == "" {
		return "", fmt.Errorf("%w: digest challenge missing realm/nonce", ErrInvalidDigestChallenge)
	}
	if username == "" {
		return "", fmt.Errorf("%w: digest username cannot be empty", ErrInvalidDigestInput)
	}
	if uri == "" {
		return "", fmt.Errorf("%w: digest uri cannot be empty", ErrInvalidDigestInput)
	}

	sess := false
	hashFn := md5.New
	switch strings.ToLower(ch.Algorithm) {
	case "md5":
	case "md5-sess":
		sess = true
	case "sha-256":
		hashFn = sha256.New
	case "sha-256-sess":
		hashFn = sha256.New
		sess = true
	default:
		return "", fmt.Errorf("unsupported digest algorithm: %s", ch.Algorithm)
	}
	h := func(parts ...string) string {
		w := hashFn()
		for i, p := range parts {
			if i > 0 {
				_, _ = w.Write([]byte(":")) // hash writes never fail
			}
			_, _ = w.Write([]byte(p))
		}
		return hex.EncodeToString(w.Sum(nil))
	}

	useQOP := false
	for _, q := range strings.Split(ch.QOP, ",") {
		if strings.EqualFold(strings.TrimSpace(q), "auth") {
			useQOP = true
			break
		}
	}
	if !useQOP && strings.Contains(strings.ToLower(ch.QOP), "auth-int") {
		return "", fmt.Errorf("digest qop %q offers only auth-int (body hashing is not supported)", ch.QOP)
	}

	ha1 := h(username, ch.Realm, password)
	if sess {
		ha1 = h(ha1, ch.Nonce, cnonce)
	}
	ha2 := h(method, uri)

	var response string
	// nc is the 8-digit zero-padded hex nonce-count (RFC 7616 §3.2.2);
	// the same padded form feeds both the hash and the emitted header.
	ncHex := fmt.Sprintf("%08x", nc)
	if useQOP {
		response = h(ha1, ch.Nonce, ncHex, cnonce, "auth", ha2)
	} else {
		response = h(ha1, ch.Nonce, ha2) // legacy RFC 2069 form
	}

	var b strings.Builder
	b.WriteString(`Digest username="`)
	b.WriteString(escapeAuthQuotes(username))
	b.WriteString(`", realm="`)
	b.WriteString(escapeAuthQuotes(ch.Realm))
	b.WriteString(`", nonce="`)
	b.WriteString(escapeAuthQuotes(ch.Nonce))
	b.WriteString(`", uri="`)
	b.WriteString(escapeAuthQuotes(uri))
	b.WriteString(`", response="`)
	b.WriteString(response)
	b.WriteString(`"`)
	if ch.Algorithm != "" {
		b.WriteString(`, algorithm=`)
		b.WriteString(ch.Algorithm) // echoed as the challenge spelled it
	}
	if useQOP {
		b.WriteString(`, qop=auth, nc=`)
		b.WriteString(ncHex)
		b.WriteString(`, cnonce="`)
		b.WriteString(escapeAuthQuotes(cnonce))
		b.WriteString(`"`)
	}
	if ch.Opaque != "" {
		b.WriteString(`, opaque="`)
		b.WriteString(escapeAuthQuotes(ch.Opaque))
		b.WriteString(`"`)
	}
	return b.String(), nil
}

// escapeAuthQuotes escapes backslashes and double quotes per the RFC 7616 quoted-string production,
// so a crafted username/realm/uri cannot inject parameters into the Authorization value.
func escapeAuthQuotes(s string) string {
	if !strings.ContainsAny(s, `"\`) {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return r.Replace(s)
}
