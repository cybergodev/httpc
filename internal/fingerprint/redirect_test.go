package fingerprint

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	ehttp "github.com/bogdanfinn/fhttp"
)

// TestRegistrableDomain pins the eTLD+1 approximation: two-label hosts are
// themselves, three-label hosts under a known multi-part suffix keep three
// labels, IP literals and single labels match only exactly.
func TestRegistrableDomain(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"example.com", "example.com"},
		{"www.example.com", "example.com"},
		{"a.b.example.com", "example.com"},
		{"example.co.uk", "example.co.uk"},
		{"shop.example.co.uk", "example.co.uk"},
		{"example.com.au", "example.com.au"},
		{"EXAMPLE.COM.", "example.com"}, // case + trailing dot
		{"localhost", "localhost"},
		{"127.0.0.1", "127.0.0.1"}, // IP literals never strip labels
		{"::1", "::1"},
	}
	for _, tc := range cases {
		if got := registrableDomain(tc.host); got != tc.want {
			t.Errorf("registrableDomain(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

// TestFetchSite pins the sec-fetch-site classification between one hop's
// initiator URL and the next target: origin equality (with scheme-default
// port normalization), registrable-domain sharing, and everything else.
func TestFetchSite(t *testing.T) {

	cases := []struct {
		prev, cur string
		want      string
	}{
		// same-origin: scheme, host, port identical
		{"https://example.com/a", "https://example.com/b", fetchSiteSameOrigin},
		// default ports normalize (443 == unstated under https)
		{"https://example.com/a", "https://example.com:443/b", fetchSiteSameOrigin},
		{"http://example.com/a", "http://example.com:80/b", fetchSiteSameOrigin},
		// scheme or port change: same host, different origin → same-site
		{"http://example.com/a", "https://example.com/b", fetchSiteSameSite},
		{"https://example.com:8443/a", "https://example.com/b", fetchSiteSameSite},
		// subdomains share the registrable domain → same-site
		{"https://www.example.com/", "https://api.example.com/v1", fetchSiteSameSite},
		{"https://example.com/", "https://shop.example.co.uk/", fetchSiteCrossSite},
		{"https://shop.example.co.uk/", "https://api.example.co.uk/", fetchSiteSameSite},
		// multi-part suffixes: different registrable domains → cross-site
		{"https://foo.co.uk/", "https://bar.co.uk/", fetchSiteCrossSite},
		// different registrable domains → cross-site
		{"https://example.com/", "https://example.org/", fetchSiteCrossSite},
		{"https://accounts.google.com/", "https://example.com/", fetchSiteCrossSite},
		// scheme case-insensitive
		{"HTTPS://example.com/a", "https://example.com/b", fetchSiteSameOrigin},
	}
	for _, tc := range cases {
		got := fetchSite(mustParseURL(t, tc.prev), mustParseURL(t, tc.cur))
		if got != tc.want {
			t.Errorf("fetchSite(%q → %q) = %q, want %q", tc.prev, tc.cur, got, tc.want)
		}
	}

	// An empty host on either side classifies cross-site (unreachable through
	// the engine's URL validation; pinned as defense in depth).
	if got := fetchSite(&url.URL{}, mustParseURL(t, "https://example.com/")); got != fetchSiteCrossSite {
		t.Errorf("fetchSite(empty host → example.com) = %q, want %q", got, fetchSiteCrossSite)
	}
	if got := fetchSite(mustParseURL(t, "https://example.com/"), &url.URL{}); got != fetchSiteCrossSite {
		t.Errorf("fetchSite(example.com → empty host) = %q, want %q", got, fetchSiteCrossSite)
	}
}

// hopRequest builds a redirect-hop request linked to its previous hop the
// way net/http does: the hop request carries Response, whose Request is the
// request that produced the redirect.
func hopRequest(t *testing.T, method, target string, prev *http.Request) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.Response = &http.Response{Request: prev, StatusCode: http.StatusFound}
	return req
}

// TestRedirectFactsFor pins hop detection and chain classification: no
// Response means first hop; the fetch/navigation classification comes from
// the chain's first request, not the current method.
func TestRedirectFactsFor(t *testing.T) {
	t.Run("first hop", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		f := redirectFactsFor(req)
		if f.hop || f.site != "" || f.fetchChain {
			t.Errorf("redirectFactsFor(first hop) = %+v, want zero facts", f)
		}
	})

	t.Run("navigation chain", func(t *testing.T) {
		hop1 := httptest.NewRequest(http.MethodGet, "https://a.com/", nil)
		hop2 := hopRequest(t, http.MethodGet, "https://b.com/", hop1)
		f := redirectFactsFor(hop2)
		if !f.hop {
			t.Fatal("hop not detected")
		}
		if f.site != fetchSiteCrossSite {
			t.Errorf("site = %q, want %q", f.site, fetchSiteCrossSite)
		}
		if f.fetchChain {
			t.Error("GET→GET navigation chain classified as fetch")
		}
	})

	t.Run("fetch chain survives method downgrade", func(t *testing.T) {
		hop1 := httptest.NewRequest(http.MethodPost, "https://a.com/login", nil)
		hop2 := hopRequest(t, http.MethodGet, "https://a.com/welcome", hop1)
		f := redirectFactsFor(hop2)
		if !f.fetchChain {
			t.Error("POST→GET hop must keep fetch classification")
		}

		// Deep chain: the classification sticks to the chain's first hop.
		hop3 := hopRequest(t, http.MethodGet, "https://cdn.a.com/asset", hop2)
		if f := redirectFactsFor(hop3); !f.fetchChain {
			t.Error("POST→GET→GET chain must stay fetch-classified")
		}
	})

	t.Run("defensive against synthetic response", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.Response = &http.Response{Request: nil} // not a net/http redirect
		if f := redirectFactsFor(req); f.hop {
			t.Error("Response without Request must not count as a hop")
		}
	})
}

// TestInitiatorSite pins the first-hop initiator derivation: a request that
// declares where it comes from (an Origin header, or a Referer when Origin is
// absent) must not ship the fetch table's static "same-origin" alongside a
// contradictory declaration — a header pair no browser emits and a standard
// bot-detection signal. A request with no declaration keeps the profile's
// static value untouched.
func TestInitiatorSite(t *testing.T) {
	cases := []struct {
		name   string
		seed   map[string]string
		target string
		want   string // wanted override; "" keeps the POST profile's same-origin
	}{
		{
			name:   "cross-origin Origin",
			seed:   map[string]string{"Origin": "https://shop.example.com"},
			target: "https://api.vendor.com/v1/charge",
			want:   fetchSiteCrossSite,
		},
		{
			name:   "same-site Origin (shared registrable domain)",
			seed:   map[string]string{"Origin": "https://shop.example.com"},
			target: "https://api.example.com/v1",
			want:   fetchSiteSameSite,
		},
		{
			name:   "same-origin Origin with explicit port",
			seed:   map[string]string{"Origin": "https://app.example.com:8443"},
			target: "https://app.example.com:8443/submit",
			want:   fetchSiteSameOrigin,
		},
		{
			name:   "opaque Origin null classifies cross-site",
			seed:   map[string]string{"Origin": "null"},
			target: "https://api.vendor.com/",
			want:   fetchSiteCrossSite,
		},
		{
			name:   "Referer fallback",
			seed:   map[string]string{"Referer": "https://other.example.net/page"},
			target: "https://api.example.com/",
			want:   fetchSiteCrossSite,
		},
		{
			name:   "no declaration keeps profile value",
			seed:   nil,
			target: "https://api.vendor.com/",
			want:   "",
		},
		{
			name:   "unparseable Origin ignored",
			seed:   map[string]string{"Origin": "://not-a-url"},
			target: "https://api.vendor.com/",
			want:   "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.target, nil)
			for k, v := range tc.seed {
				req.Header.Set(k, v)
			}

			facts := redirectFactsFor(req)
			if facts.hop {
				t.Fatal("first-hop request classified as a redirect hop")
			}

			// Full pipeline: facts computed before the profile pass, the
			// override applied after it (mirrors Adapter.RoundTrip's order).
			h := ehttp.Header{}
			for k, v := range tc.seed {
				h[k] = []string{v}
			}
			applyProfileHeaders(&h, http.MethodPost, chrome152Desktop, osWindows)
			applyRedirectOverrides(&h, facts)

			want := tc.want
			if want == "" {
				want = "same-origin" // the POST table's static value
			}
			if got := wire(h, "Sec-Fetch-Site"); got != want {
				t.Errorf("Sec-Fetch-Site = %q, want %q", got, want)
			}
		})
	}
}

// TestTableMethodFor pins the table selection: the request's own method,
// except GET hops of a fetch chain (a 301/302/303 downgrade) keep the
// fetch-style POST tables.
func TestTableMethodFor(t *testing.T) {
	cases := []struct {
		method string
		facts  redirectFacts
		want   string
	}{
		{http.MethodGet, redirectFacts{}, http.MethodGet},
		{http.MethodPost, redirectFacts{}, http.MethodPost},
		{http.MethodPut, redirectFacts{}, http.MethodPut},
		{http.MethodGet, redirectFacts{hop: true}, http.MethodGet}, // navigation hop
		{http.MethodGet, redirectFacts{fetchChain: true}, http.MethodGet},
		{http.MethodGet, redirectFacts{hop: true, fetchChain: true}, http.MethodPost},
		{http.MethodPost, redirectFacts{hop: true, fetchChain: true}, http.MethodPost},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "https://example.com/", nil)
		if got := tableMethodFor(req, tc.facts); got != tc.want {
			t.Errorf("tableMethodFor(%s, %+v) = %q, want %q", tc.method, tc.facts, got, tc.want)
		}
	}
}

// TestApplyRedirectOverrides_Hop pins the hop corrections over a fully
// assembled profile header block: sec-fetch-site is replaced with the
// recomputed value, sec-fetch-user is dropped from the wire while staying
// listed in HeaderOrderKey (listed-but-absent, like the placeholders).
func TestApplyRedirectOverrides_Hop(t *testing.T) {
	h := ehttp.Header{}
	applyProfileHeaders(&h, http.MethodGet, chrome152Desktop, osWindows)

	applyRedirectOverrides(&h, redirectFacts{hop: true, site: fetchSiteCrossSite})

	if got := h.Get("sec-fetch-site"); got != fetchSiteCrossSite {
		t.Errorf("sec-fetch-site = %q, want %q", got, fetchSiteCrossSite)
	}
	if vs := h.Values("sec-fetch-user"); len(vs) != 0 {
		t.Errorf("sec-fetch-user sent on a hop: %v", vs)
	}
	inOrder := false
	for _, name := range h[ehttp.HeaderOrderKey] {
		if name == "sec-fetch-user" {
			inOrder = true
		}
	}
	if !inOrder {
		t.Error("sec-fetch-user lost from HeaderOrderKey (order slot must be kept)")
	}
}

// TestApplyRedirectOverrides_FirstHop pins the zero-facts no-op: a
// first-hop request keeps the profile's own sec-fetch values.
func TestApplyRedirectOverrides_FirstHop(t *testing.T) {
	h := ehttp.Header{}
	applyProfileHeaders(&h, http.MethodGet, chrome152Desktop, osWindows)

	applyRedirectOverrides(&h, redirectFacts{})

	if got := h.Get("sec-fetch-site"); got != "none" {
		t.Errorf("sec-fetch-site = %q, want the profile value none", got)
	}
	if got := h.Get("sec-fetch-user"); got != "?1" {
		t.Errorf("sec-fetch-user = %q, want the profile value ?1", got)
	}
}

// TestRedirectFetchChainHeaderShape assembles a downgraded fetch hop the
// way the adapter does (profile pipeline under tableMethodFor, then the
// overrides) and pins the wire shape: fetch-style insert values, no
// navigation-only headers, recomputed sec-fetch-site.
func TestRedirectFetchChainHeaderShape(t *testing.T) {
	hop1 := httptest.NewRequest(http.MethodPost, "https://api.example.com/login", nil)
	hop2 := hopRequest(t, http.MethodGet, "https://cdn.example.net/asset", hop1)

	facts := redirectFactsFor(hop2)
	h := ehttp.Header{}
	applyProfileHeaders(&h, tableMethodFor(hop2, facts), chrome152Desktop, osWindows)
	applyRedirectOverrides(&h, facts)

	if got := h.Get("accept"); got != "*/*" {
		t.Errorf("accept = %q, want the fetch-style */*", got)
	}
	if got := h.Get("sec-fetch-dest"); got != "empty" {
		t.Errorf("sec-fetch-dest = %q, want empty", got)
	}
	if got := h.Get("sec-fetch-mode"); got != "cors" {
		t.Errorf("sec-fetch-mode = %q, want cors", got)
	}
	if got := h.Get("sec-fetch-site"); got != fetchSiteCrossSite {
		t.Errorf("sec-fetch-site = %q, want %q", got, fetchSiteCrossSite)
	}
	if vs := h.Values("Upgrade-Insecure-Requests"); len(vs) != 0 {
		t.Errorf("navigation-only upgrade-insecure-requests sent on a fetch hop: %v", vs)
	}
	if vs := h.Values("sec-fetch-user"); len(vs) != 0 {
		t.Errorf("sec-fetch-user sent on a hop: %v", vs)
	}
}

// ============================================================================
// Origin/Referer cross-origin rewrite (Security.DisableRedirectOriginRefererRewrite)
// ============================================================================

// TestParseReferrerPolicy pins the Fetch parsing algorithm: comma list, first
// recognized token wins, unknown tokens skipped, absent/all-unknown = default.
func TestParseReferrerPolicy(t *testing.T) {
	cases := []struct {
		value string
		want  referrerPolicy
	}{
		{"no-referrer", policyNoReferrer},
		{"  Strict-Origin-When-Cross-Origin ", policyStrictOriginWhenCrossOrigin},
		{"no-referrer, strict-origin-when-cross-origin", policyNoReferrer},        // first recognized wins
		{"unknown-policy, no-referrer", policyNoReferrer},                         // unknown tokens skipped
		{"unknown-policy-1, unknown-policy-2", policyStrictOriginWhenCrossOrigin}, // all unknown → default
		{"", policyStrictOriginWhenCrossOrigin},                                   // absent → default
		{"unsafe-url", policyUnsafeURL},
		{"same-origin", policySameOrigin},
		{"no-referrer-when-downgrade", policyNoReferrerWhenDowngrade},
		{"origin-when-cross-origin", policyOriginWhenCrossOrigin},
		{"origin", policyOrigin},
		{"strict-origin", policyStrictOrigin},
	}
	for _, tc := range cases {
		if got := parseReferrerPolicy(tc.value); got != tc.want {
			t.Errorf("parseReferrerPolicy(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

// TestRedirectFactsFor_CrossOriginFields pins the Origin/Referer fact
// extraction: prevURL/crossOrigin/policy come from the linked previous hop;
// the first hop keeps all three zero-valued.
func TestRedirectFactsFor_CrossOriginFields(t *testing.T) {
	t.Run("first hop zero facts", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		f := redirectFactsFor(req)
		if f.crossOrigin || f.prevURL != nil || f.policy != policyStrictOriginWhenCrossOrigin {
			t.Errorf("first-hop facts = %+v, want zero origin/referer facts", f)
		}
	})

	t.Run("cross-origin hop with declared policy", func(t *testing.T) {
		hop1 := httptest.NewRequest(http.MethodPost, "https://api.example.com/login", nil)
		hop2 := hopRequest(t, http.MethodPost, "https://other.example.net/step2", hop1)
		hop2.Response.Header = http.Header{"Referrer-Policy": {"no-referrer"}}

		f := redirectFactsFor(hop2)
		if !f.crossOrigin {
			t.Error("example.com → other.example.net must classify cross-origin")
		}
		if f.prevURL == nil || f.prevURL.Host != "api.example.com" {
			t.Errorf("prevURL = %v, want the previous hop's URL", f.prevURL)
		}
		if f.policy != policyNoReferrer {
			t.Errorf("policy = %v, want no-referrer from the previous response", f.policy)
		}
	})

	t.Run("same-origin hop is not cross-origin", func(t *testing.T) {
		hop1 := httptest.NewRequest(http.MethodPost, "https://example.com:443/login", nil)
		hop2 := hopRequest(t, http.MethodPost, "https://example.com/step2", hop1)
		if f := redirectFactsFor(hop2); f.crossOrigin {
			t.Error("same scheme/host/port hop must not classify cross-origin")
		}
	})

	t.Run("policy carried forward from an earlier response", func(t *testing.T) {
		hop1 := httptest.NewRequest(http.MethodPost, "https://a.com/step1", nil)
		hop2 := hopRequest(t, http.MethodPost, "https://b.org/step2", hop1)
		hop2.Response.Header = http.Header{"Referrer-Policy": {"unsafe-url"}}
		hop3 := hopRequest(t, http.MethodPost, "https://c.net/step3", hop2)
		// hop3's own (previous) response — hop2's — declared no policy:
		// the browser carries hop1's declaration forward through hop2.
		hop3.Response.Request.Response.Header = http.Header{"Referrer-Policy": {"unsafe-url"}}

		if f := redirectFactsFor(hop3); f.policy != policyUnsafeURL {
			t.Errorf("policy = %v, want unsafe-url carried from the earlier response", f.policy)
		}
	})
}

// TestApplyOriginRefererOverrides table-drives the cross-origin rewrite:
// same-origin hops and first hops keep their bytes; on a cross-origin hop
// Origin becomes "null" only when present, and Referer follows the declared
// policy.
func TestApplyOriginRefererOverrides(t *testing.T) {
	prev := mustParseURL(t, "https://api.example.com:8443/login?next=/dashboard")
	facts := func(policy referrerPolicy) redirectFacts {
		return redirectFacts{
			hop:         true,
			site:        fetchSiteCrossSite,
			crossOrigin: true,
			prevURL:     prev,
			policy:      policy,
		}
	}

	tests := []struct {
		name        string
		facts       redirectFacts
		enabled     bool
		origin      string
		referer     string
		wantOrigin  string
		wantReferer string
	}{
		{
			name:        "cross-origin Origin becomes null",
			facts:       facts(policyStrictOriginWhenCrossOrigin),
			enabled:     true,
			origin:      "https://api.example.com:8443",
			wantOrigin:  "null",
			wantReferer: "",
		},
		{
			name:       "request without Origin never gains one",
			facts:      facts(policyStrictOriginWhenCrossOrigin),
			enabled:    true,
			wantOrigin: "",
		},
		{
			name:        "default policy rewrites Referer to origin form",
			facts:       facts(policyStrictOriginWhenCrossOrigin),
			enabled:     true,
			referer:     "https://api.example.com:8443/login?next=/dashboard",
			wantReferer: "https://api.example.com:8443",
		},
		{
			name:        "origin-family policies rewrite to origin form",
			facts:       facts(policyOrigin),
			enabled:     true,
			referer:     "https://api.example.com:8443/login",
			wantReferer: "https://api.example.com:8443",
		},
		{
			name:    "no-referrer deletes Referer",
			facts:   facts(policyNoReferrer),
			enabled: true,
			referer: "https://api.example.com:8443/login",
		},
		{
			name:    "same-origin policy deletes Referer on a cross-origin hop",
			facts:   facts(policySameOrigin),
			enabled: true,
			referer: "https://api.example.com:8443/login",
		},
		{
			name:        "unsafe-url keeps the full URL",
			facts:       facts(policyUnsafeURL),
			enabled:     true,
			referer:     "https://api.example.com:8443/login",
			wantReferer: "https://api.example.com:8443/login",
		},
		{
			name:        "no-referrer-when-downgrade keeps the full URL",
			facts:       facts(policyNoReferrerWhenDowngrade),
			enabled:     true,
			referer:     "https://api.example.com:8443/login",
			wantReferer: "https://api.example.com:8443/login",
		},
		{
			name:        "disabled flag restores plain inheritance",
			facts:       facts(policyStrictOriginWhenCrossOrigin),
			enabled:     false,
			origin:      "https://api.example.com:8443",
			referer:     "https://api.example.com:8443/login",
			wantOrigin:  "https://api.example.com:8443",
			wantReferer: "https://api.example.com:8443/login",
		},
		{
			name:        "same-origin hop keeps bytes even when enabled",
			facts:       redirectFacts{hop: true, site: fetchSiteSameOrigin, prevURL: prev, policy: policyNoReferrer},
			enabled:     true,
			origin:      "https://api.example.com:8443",
			referer:     "https://api.example.com:8443/login",
			wantOrigin:  "https://api.example.com:8443",
			wantReferer: "https://api.example.com:8443/login",
		},
		{
			name:       "first hop keeps bytes even when enabled",
			facts:      redirectFacts{},
			enabled:    true,
			origin:     "https://example.com",
			wantOrigin: "https://example.com",
		},
		{
			name:    "missing Referer stays missing",
			facts:   facts(policyStrictOriginWhenCrossOrigin),
			enabled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := ehttp.Header{}
			if tt.origin != "" {
				h.Set("Origin", tt.origin)
			}
			if tt.referer != "" {
				h.Set("Referer", tt.referer)
			}
			applyOriginRefererOverrides(&h, tt.facts, tt.enabled)

			if got := h.Get("Origin"); got != tt.wantOrigin {
				t.Errorf("Origin = %q, want %q", got, tt.wantOrigin)
			}
			if got := h.Get("Referer"); got != tt.wantReferer {
				t.Errorf("Referer = %q, want %q", got, tt.wantReferer)
			}
		})
	}
}

// TestApplyOriginRefererOverrides_OrderKeysSurvive pins that a deleted
// Referer keeps its slot in HeaderOrderKey, matching the sec-fetch-user
// precedent — the fork transports skip listed-but-absent headers.
func TestApplyOriginRefererOverrides_OrderKeysSurvive(t *testing.T) {
	h := ehttp.Header{}
	h.Set("Origin", "https://a.com")
	h.Set("Referer", "https://a.com/page")
	h[ehttp.HeaderOrderKey] = []string{"Host", "Origin", "Referer", "User-Agent"}

	applyOriginRefererOverrides(&h, redirectFacts{
		hop: true, site: fetchSiteCrossSite, crossOrigin: true,
		prevURL: mustParseURL(t, "https://a.com/page"),
		policy:  policyNoReferrer,
	}, true)

	if vs := h.Values("Referer"); len(vs) != 0 {
		t.Errorf("Referer should be deleted, got %v", vs)
	}
	inOrder := false
	for _, name := range h[ehttp.HeaderOrderKey] {
		if name == "Referer" {
			inOrder = true
		}
	}
	if !inOrder {
		t.Error("Referer lost from HeaderOrderKey (order slot must be kept)")
	}
}
