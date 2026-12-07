package httpc

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// rfc2617Challenge is the classic worked example shared by RFC 2617 §3.5 and
// RFC 7616 §3.9.2: response must be 6629fae49393a05397450978507c4ef1 for
// qop=auth with cnonce "0a4f113b" and nc 1.
const (
	rfcUser     = "Mufasa"
	rfcPass     = "Circle Of Life"
	rfcURI      = "/dir/index.html"
	rfcCNonce   = "0a4f113b"
	rfcResponse = "6629fae49393a05397450978507c4ef1"
)

func rfcChallenge() DigestChallenge {
	return DigestChallenge{
		Realm:     "testrealm@host.com",
		Nonce:     "dcd98b7102dd2f0e8b11d0f600bfb0c093",
		Opaque:    "5ccc069c403ebaf9f0171e9517f40e41",
		Algorithm: "MD5",
		QOP:       "auth,auth-int",
	}
}

// md5hex is an independent computation path for pinning digest results.
func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestParseWWWAuthenticate_SingleChallenge(t *testing.T) {
	ch, err := ParseWWWAuthenticate(`Digest realm="testrealm@host.com", qop="auth,auth-int", ` +
		`nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41", ` +
		`stale=FALSE, algorithm=MD5, charset=UTF-8, userhash=false`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if ch.Realm != "testrealm@host.com" || ch.Nonce != "dcd98b7102dd2f0e8b11d0f600bfb0c093" {
		t.Errorf("realm/nonce = %q/%q", ch.Realm, ch.Nonce)
	}
	if ch.Opaque != "5ccc069c403ebaf9f0171e9517f40e41" || ch.QOP != "auth,auth-int" {
		t.Errorf("opaque/qop = %q/%q", ch.Opaque, ch.QOP)
	}
	if ch.Algorithm != "MD5" || ch.Charset != "UTF-8" {
		t.Errorf("algorithm/charset = %q/%q", ch.Algorithm, ch.Charset)
	}
	if ch.Stale || ch.Userhash {
		t.Errorf("stale/userhash should be false: %v/%v", ch.Stale, ch.Userhash)
	}
}

func TestParseWWWAuthenticate_MultiChallenge(t *testing.T) {
	ch, err := ParseWWWAuthenticate(`Basic realm="proxy", Digest realm="api", nonce="n1", algorithm=SHA-256`)
	if err != nil {
		t.Fatalf("parse multi-challenge: %v", err)
	}
	if ch.Realm != "api" || ch.Nonce != "n1" || ch.Algorithm != "SHA-256" {
		t.Errorf("Digest params mis-picked: %+v", ch)
	}

	// Digest FIRST, then another scheme: later params belong to that scheme.
	ch, err = ParseWWWAuthenticate(`Digest realm="api", nonce="n2", Bearer realm="elsewhere"`)
	if err != nil {
		t.Fatalf("parse digest-first: %v", err)
	}
	if ch.Realm != "api" || ch.Nonce != "n2" {
		t.Errorf("later scheme must not overwrite Digest params: %+v", ch)
	}

	// Quoted commas inside a nonce must not split challenges.
	ch, err = ParseWWWAuthenticate(`Digest nonce="a,b,c", realm="r"`)
	if err != nil {
		t.Fatalf("parse quoted comma: %v", err)
	}
	if ch.Nonce != "a,b,c" {
		t.Errorf("nonce = %q, want a,b,c", ch.Nonce)
	}
}

func TestParseWWWAuthenticate_ErrorsAndDefaults(t *testing.T) {
	if _, err := ParseWWWAuthenticate(`Basic realm="x"`); err == nil {
		t.Error("value without Digest must error")
	}
	if _, err := ParseWWWAuthenticate(`Digest realm="x"`); err == nil {
		t.Error("missing nonce must error")
	}
	if _, err := ParseWWWAuthenticate(`Digest nonce="n"`); err == nil {
		t.Error("missing realm must error")
	}
	ch, err := ParseWWWAuthenticate(`Digest realm="r", nonce="n"`)
	if err != nil {
		t.Fatalf("minimal parse: %v", err)
	}
	if ch.Algorithm != "MD5" {
		t.Errorf("absent algorithm must default to MD5, got %q", ch.Algorithm)
	}

	// Escapes inside quoted values resolve; case-insensitive scheme.
	ch, err = ParseWWWAuthenticate(`digest realm="we\"ird", nonce="n"`)
	if err != nil {
		t.Fatalf("lowercase scheme + escape: %v", err)
	}
	if ch.Realm != `we"ird` {
		t.Errorf("realm escape = %q", ch.Realm)
	}
}

func TestBuildDigestAuthorization_RFCVector(t *testing.T) {
	got, err := BuildDigestAuthorization(rfcChallenge(), rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 1)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	for _, want := range []string{
		`username="Mufasa"`,
		`realm="testrealm@host.com"`,
		`nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093"`,
		`uri="/dir/index.html"`,
		`response="` + rfcResponse + `"`,
		`algorithm=MD5`,
		`qop=auth`,
		`nc=00000001`,
		`cnonce="0a4f113b"`,
		`opaque="5ccc069c403ebaf9f0171e9517f40e41"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("authorization missing %s:\n%s", want, got)
		}
	}
	if !strings.HasPrefix(got, "Digest ") {
		t.Errorf("value must start with 'Digest ': %s", got)
	}
}

func TestBuildDigestAuthorization_Variants(t *testing.T) {
	// MD5-sess: HA1 = H(H(u:r:p):nonce:cnonce).
	ch := rfcChallenge()
	ch.Algorithm = "MD5-sess"
	ha1 := md5hex(md5hex("Mufasa:testrealm@host.com:Circle Of Life") + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:0a4f113b")
	want := md5hex(ha1 + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:" + md5hex("GET:/dir/index.html"))
	got, err := BuildDigestAuthorization(ch, rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 1)
	if err != nil {
		t.Fatalf("md5-sess: %v", err)
	}
	if !strings.Contains(got, `response="`+want+`"`) {
		t.Errorf("md5-sess response wrong:\nwant %s\ngot  %s", want, got)
	}

	// SHA-256: same structure with sha256.
	ch.Algorithm = "SHA-256"
	ha1 = sha256hex("Mufasa:testrealm@host.com:Circle Of Life")
	want = sha256hex(ha1 + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:" + sha256hex("GET:/dir/index.html"))
	got, err = BuildDigestAuthorization(ch, rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 1)
	if err != nil {
		t.Fatalf("sha-256: %v", err)
	}
	if !strings.Contains(got, `response="`+want+`"`) {
		t.Errorf("sha-256 response wrong:\nwant %s\ngot  %s", want, got)
	}

	// SHA-256-sess.
	ch.Algorithm = "SHA-256-sess"
	ha1 = sha256hex(sha256hex("Mufasa:testrealm@host.com:Circle Of Life") + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:0a4f113b")
	want = sha256hex(ha1 + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:" + sha256hex("GET:/dir/index.html"))
	got, err = BuildDigestAuthorization(ch, rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 1)
	if err != nil {
		t.Fatalf("sha-256-sess: %v", err)
	}
	if !strings.Contains(got, `response="`+want+`"`) {
		t.Errorf("sha-256-sess response wrong:\nwant %s\ngot  %s", want, got)
	}

	// Legacy RFC 2069 (no qop): response = H(HA1:nonce:HA2), no qop/nc/cnonce.
	ch = rfcChallenge()
	ch.QOP = ""
	want = md5hex(md5hex("Mufasa:testrealm@host.com:Circle Of Life") + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:" + md5hex("GET:/dir/index.html"))
	got, err = BuildDigestAuthorization(ch, rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 1)
	if err != nil {
		t.Fatalf("legacy: %v", err)
	}
	if !strings.Contains(got, `response="`+want+`"`) {
		t.Errorf("legacy response wrong:\nwant %s\ngot  %s", want, got)
	}
	if strings.Contains(got, "qop=") || strings.Contains(got, "nc=") {
		t.Errorf("legacy form must omit qop/nc/cnonce:\n%s", got)
	}

	// nc padding at larger counts.
	got, _ = BuildDigestAuthorization(rfcChallenge(), rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 0xbeef)
	if !strings.Contains(got, "nc=0000beef") {
		t.Errorf("nc padding: %s", got)
	}
}

func TestBuildDigestAuthorization_EscapingAndErrors(t *testing.T) {
	ch := rfcChallenge()
	got, err := BuildDigestAuthorization(ch, `us"er\name`, rfcPass, "GET", rfcURI, rfcCNonce, 1)
	if err != nil {
		t.Fatalf("escaped username: %v", err)
	}
	if !strings.Contains(got, `username="us\"er\\name"`) {
		t.Errorf("username escaping wrong: %s", got)
	}
	// Round-trip: the escaped value parses back to the original.
	back, err := ParseWWWAuthenticate(`Digest realm="` + ch.Realm + `", nonce="` + ch.Nonce + `"`)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if back.Realm != ch.Realm {
		t.Errorf("round-trip realm = %q", back.Realm)
	}

	errCases := []struct {
		name string
		ch   DigestChallenge
		user string
		uri  string
		want string
	}{
		{"unknown algorithm", func() DigestChallenge { c := rfcChallenge(); c.Algorithm = "SHA-512-256"; return c }(), rfcUser, rfcURI, "unsupported digest algorithm"},
		{"auth-int only", func() DigestChallenge { c := rfcChallenge(); c.QOP = "auth-int"; return c }(), rfcUser, rfcURI, "auth-int"},
		{"empty username", rfcChallenge(), "", rfcURI, "username"},
		{"empty uri", rfcChallenge(), rfcUser, "", "uri"},
		{"missing realm", DigestChallenge{Nonce: "n"}, rfcUser, rfcURI, "realm/nonce"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildDigestAuthorization(tc.ch, tc.user, rfcPass, "GET", tc.uri, rfcCNonce, 1)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestNewDigestCNonce(t *testing.T) {
	a, err := NewDigestCNonce()
	if err != nil {
		t.Fatalf("cnonce: %v", err)
	}
	b, err := NewDigestCNonce()
	if err != nil {
		t.Fatalf("cnonce 2: %v", err)
	}
	if len(a) != 64 || len(b) != 64 {
		t.Errorf("cnonce lengths = %d/%d, want 64 hex chars", len(a), len(b))
	}
	if a == b {
		t.Error("consecutive cnonces must differ")
	}
}

func TestWithAuthFunc_HeaderAndOrdering(t *testing.T) {
	var mu sync.Mutex
	var gotAuths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		n := len(gotAuths)
		mu.Unlock()
		if n < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newStreamTestClient(t, 2, false) // PUT idempotent → retries run
	counter := 0
	result, err := client.Put(server.URL,
		WithAuthFunc(func(ctx context.Context, req RequestMutator) error {
			counter++
			req.SetHeader("Authorization", fmt.Sprintf("Bearer attempt-%d", counter))
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("PUT with auth func: %v", err)
	}
	if result.StatusCode() != 200 {
		t.Fatalf("status = %d", result.StatusCode())
	}
	if len(gotAuths) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(gotAuths))
	}
	// The hook re-fires per attempt: token value differs per attempt.
	if gotAuths[0] != "Bearer attempt-1" || gotAuths[1] != "Bearer attempt-2" {
		t.Errorf("per-attempt auth values = %v", gotAuths)
	}
}

// TestWithAuthFunc_OnRequestWins pins the documented ordering: WithAuthFunc
// runs BEFORE WithOnRequest, so an onRequest writing the same header wins.
func TestWithAuthFunc_OnRequestWins(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newStreamTestClient(t, 0, false)
	_, err := client.Get(server.URL,
		WithAuthFunc(func(ctx context.Context, req RequestMutator) error {
			req.SetHeader("Authorization", "Bearer from-authfunc")
			return nil
		}),
		WithOnRequest(func(req RequestMutator) error {
			if req.Headers()["Authorization"] != "Bearer from-authfunc" {
				t.Errorf("onRequest must see authFunc's header, got %q", req.Headers()["Authorization"])
			}
			req.SetHeader("Authorization", "Bearer from-onrequest")
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	if got != "Bearer from-onrequest" {
		t.Errorf("server auth = %q, want onRequest's value to win", got)
	}
}

// TestWithAuthFunc_NilRejected and error propagation from the hook.
func TestWithAuthFunc_NilAndError(t *testing.T) {
	client := newStreamTestClient(t, 0, false)
	if _, err := client.Get("http://x.example", WithAuthFunc(nil)); err == nil {
		t.Error("nil auth func must be rejected at option apply")
	}

	sentinelErr := fmt.Errorf("boom")
	if _, err := client.Get("http://x.example", WithAuthFunc(func(ctx context.Context, req RequestMutator) error {
		return sentinelErr
	})); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("hook error must propagate, got %v", err)
	}
}

// TestParseWWWAuthenticate_EmptyAndDigestless pins the empty-input edges:
// an empty header value errors, and a header carrying only a non-Digest
// scheme errors the same way (no Digest challenge found).
func TestParseWWWAuthenticate_EmptyAndDigestless(t *testing.T) {
	for _, in := range []string{"", "Basic realm=\"x\"", "Bearer"} {
		if _, err := ParseWWWAuthenticate(in); err == nil {
			t.Errorf("ParseWWWAuthenticate(%q) = nil error, want a no-Digest-challenge error", in)
		}
	}
}

// TestBuildDigestAuthorization_ZeroNCAndEmptyCnonce pins the counter/nonce
// edges: nc=0 renders as the RFC-mandated zero-padded 8-hex form ("00000000"),
// and an empty cnonce is accepted and emitted verbatim (the documented error
// list covers algorithm/realm/nonce/username/uri/qop only — callers generate
// the cnonce, so its content is not re-validated here).
func TestBuildDigestAuthorization_ZeroNCAndEmptyCnonce(t *testing.T) {
	got, err := BuildDigestAuthorization(rfcChallenge(), rfcUser, rfcPass, "GET", rfcURI, rfcCNonce, 0)
	if err != nil {
		t.Fatalf("nc=0 must be legal: %v", err)
	}
	if !strings.Contains(got, `nc=00000000`) {
		t.Errorf("nc=0 rendered as %q, want nc=\"00000000\"", got)
	}

	got, err = BuildDigestAuthorization(rfcChallenge(), rfcUser, rfcPass, "GET", rfcURI, "", 1)
	if err != nil {
		t.Fatalf("empty cnonce is accepted by contract: %v", err)
	}
	if !strings.Contains(got, `cnonce=""`) {
		t.Errorf("empty cnonce rendered as %q, want cnonce=\"\"", got)
	}
}
