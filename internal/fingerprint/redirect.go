// Redirect-hop header realism: browsers recompute sec-fetch-site on every
// redirect hop (against the previous hop's URL, not the chain's origin),
// drop sec-fetch-user after the first hop (it marks user activation, which
// does not carry across redirects), and keep fetch/XHR header semantics
// when a 301/302/303 turns a non-GET request into a GET. The static
// profile tables model a first hop and cannot express any of this, so the
// adapter applies these corrections after the profile pipeline.
//
// Hop detection rides on net/http: every redirect request it hands to the
// RoundTripper carries Response set, whose Request is the previous hop.
// A request that is not a net/http redirect hop (Response nil, or a synthetic
// Response without Request) keeps the profile's first-hop values — corrected
// only by the initiator derivation when the request declares one.
//
// Origin/Referer realism: on a redirect hop that CROSSES an origin, browsers
// rewrite both headers the way the Fetch redirect rules dictate — Origin (when
// the chain's first request carried one) becomes "null", and Referer is
// recomputed under the previous response's Referrer-Policy (the browser
// default strict-origin-when-cross-origin sends only the previous hop's
// origin form). Same-origin hops and first hops keep their bytes untouched.
// This mirrors what the sec-fetch-* corrections do for fetch metadata, and
// removes the inconsistency a consistency probe could detect (an original
// Origin riding next to a recomputed sec-fetch-site on a cross-origin 307
// POST chain — a combination no real browser emits).
//
// Known residual: the https→http downgrade semantics of
// no-referrer-when-downgrade are not modeled; net/http's own copier already
// strips the Referer on such downgrades, which approximates the browser.

package fingerprint

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	ehttp "github.com/bogdanfinn/fhttp"

	"github.com/cybergodev/httpc/internal/validation"
)

// sec-fetch-site values a browser emits for one hop (Fetch Standard
// §headers-sfk; "none" is first-hop-only and comes from the profile tables).
const (
	fetchSiteSameOrigin = "same-origin"
	fetchSiteSameSite   = "same-site"
	fetchSiteCrossSite  = "cross-site"
)

// multipartPublicSuffixes lists the high-traffic public-suffix second
// levels for which the registrable domain is three labels, not two
// (publicsuffix.org rules like "*.co.uk"). It is an approximation of the
// PSL's dominant entries, deliberately not the full list: this package
// links into every httpc binary, and a miss only blurs same-site vs
// cross-site for an exotic suffix — a low-weight corner of an already
// heuristic header.
var multipartPublicSuffixes = map[string]bool{
	// *.uk
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	// *.au
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true,
	// *.jp
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true,
	// *.br, *.cn
	"com.br": true, "net.br": true, "org.br": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
	// Americas
	"com.mx": true, "org.mx": true, "net.mx": true,
	"com.ar": true, "net.ar": true, "org.ar": true,
	// Asia-Pacific
	"co.nz": true, "net.nz": true, "org.nz": true,
	"co.za": true, "net.za": true, "org.za": true, "web.za": true,
	"com.sg": true, "net.sg": true, "org.sg": true,
	"co.in": true, "net.in": true, "org.in": true, "firm.in": true, "gen.in": true,
	"com.hk": true, "net.hk": true, "org.hk": true, "edu.hk": true,
	"com.tw": true, "org.tw": true, "net.tw": true,
	"co.kr": true, "ne.kr": true, "or.kr": true, "re.kr": true, "pe.kr": true,
	"co.il": true, "org.il": true, "net.il": true, "ac.il": true,
	"com.my": true, "net.my": true, "org.my": true,
	"com.ph": true, "net.ph": true, "org.ph": true,
	"com.pk": true, "net.pk": true, "org.pk": true,
	"co.th": true, "in.th": true, "or.th": true,
	"com.tr": true, "net.tr": true, "org.tr": true,
	"com.vn": true, "net.vn": true, "org.vn": true,
	"co.id": true, "or.id": true, "web.id": true,
	// Middle East
	"com.eg": true, "net.eg": true, "org.eg": true,
	"com.sa": true, "net.sa": true, "org.sa": true,
	"com.qa": true, "net.qa": true, "org.qa": true,
	"com.kw": true, "net.kw": true, "org.kw": true,
	// Americas (south)
	"com.co": true, "net.co": true, "org.co": true,
	"com.pe": true, "net.pe": true, "org.pe": true,
	"com.ve": true, "net.ve": true, "org.ve": true,
	"com.ec": true, "net.ec": true, "org.ec": true,
}

// redirectFacts describes the redirect-hop corrections for one wire
// request. The zero value means "first hop — profile values stand".
type redirectFacts struct {
	// hop reports that this request follows a redirect (net/http set
	// Response on it).
	hop bool

	// site is the browser's sec-fetch-site value for this request: on a
	// redirect hop, the relationship between the previous hop's URL and this
	// one; on the first hop, the relationship derived from the request's own
	// initiator declaration (Origin/Referer — see initiatorSite), empty when
	// the request declares no initiator.
	site string

	// fetchChain reports that the chain's first request was not GET, so
	// this hop keeps fetch/XHR header semantics even when the method was
	// downgraded to GET by a 301/302/303.
	fetchChain bool

	// crossOrigin reports that this hop crosses an origin
	// (!validation.SameOrigin(prevURL, req.URL)) — the only branch on which
	// Origin/Referer may be rewritten. Same-origin hops never touch either
	// header. Deliberately NOT derived from site: fetchSite collapses
	// same-origin into a string shared with same-site classification.
	crossOrigin bool

	// prevURL is the previous hop's URL (nil on the first hop): the source
	// for the recomputed Referer's origin form.
	prevURL *url.URL

	// policy is the nearest Referrer-Policy declared on the redirect chain
	// behind this hop (the browser default when absent or all-unknown).
	policy referrerPolicy
}

// redirectFactsFor inspects a wire request for redirect-hop corrections. It
// walks the Response chain back to the first hop to classify the chain
// (navigation vs fetch); the chain is net/http's own linked list, so the
// walk is bounded by the engine's redirect cap.
func redirectFactsFor(req *http.Request) redirectFacts {
	var f redirectFacts
	if req.Response == nil || req.Response.Request == nil || req.Response.Request.URL == nil || req.URL == nil {
		f.site = initiatorSite(req)
		return f
	}

	f.hop = true
	f.site = fetchSite(req.Response.Request.URL, req.URL)
	f.prevURL = req.Response.Request.URL
	f.crossOrigin = !validation.SameOrigin(f.prevURL, req.URL)
	f.policy = chainReferrerPolicy(req.Response)

	first := req.Response.Request
	for first.Response != nil && first.Response.Request != nil {
		first = first.Response.Request
	}
	f.fetchChain = first.Method != http.MethodGet

	return f
}

// initiatorSite derives a first-hop sec-fetch-site value from the request's
// own initiator declaration, if it carries one. The static profile tables
// model an initiator-less first hop ("none" for the navigation/GET tables,
// "same-origin" for the fetch/POST tables) — correct for a top-level
// navigation, incoherent the moment the caller declares where the request
// really comes from: a POST to api.vendor.com carrying
// Origin: https://shop.example.com would ship "Sec-Fetch-Site: same-origin"
// next to it, a pair no browser emits and a standard bot-detection signal.
// A browser computes the header from the initiator on every request, so the
// declaration wins: Origin (fetch/XHR, CORS) or, absent that, Referer
// (navigation from a page) is classified against the target URL. "Origin:
// null" (opaque initiator, e.g. a sandboxed iframe) classifies cross-site,
// matching browsers. No declaration — or an unparseable one — leaves the
// profile's static value on the wire (site "").
func initiatorSite(req *http.Request) string {
	initiator := req.Header.Get("Origin")
	if initiator == "" {
		initiator = req.Header.Get("Referer")
	}
	if initiator == "" {
		return ""
	}
	if strings.EqualFold(initiator, "null") {
		return fetchSiteCrossSite
	}
	u, err := url.Parse(initiator)
	if err != nil || u.Host == "" {
		return ""
	}
	return fetchSite(u, req.URL)
}

// tableMethodFor returns the profile-table method for a wire request: the
// request's own method, except that a redirect hop which began as a non-GET
// request keeps the fetch-style (POST) tables after a 301/302/303 downgraded
// it to GET — fetch() redirects keep fetch metadata class.
func tableMethodFor(req *http.Request, f redirectFacts) string {
	if f.hop && f.fetchChain && req.Method == http.MethodGet {
		return http.MethodPost
	}
	return req.Method
}

// applyRedirectOverrides applies the hop and initiator corrections to the
// fork header map after the profile pipeline: on a redirect hop,
// sec-fetch-site is recomputed against the previous hop and sec-fetch-user
// is dropped; on a first hop that declares its initiator (Origin/Referer),
// sec-fetch-site is recomputed against the declaration instead of the fetch
// table's static "same-origin" (see initiatorSite). Names removed from the
// map stay listed in HeaderOrderKey; the fork transports skip listed-but-
// absent headers the same way they skip the profile's empty placeholders.
func applyRedirectOverrides(dst *ehttp.Header, f redirectFacts) {
	if !f.hop {
		if f.site != "" {
			dst.Set("sec-fetch-site", f.site)
		}
		return
	}
	dst.Set("sec-fetch-site", f.site)
	dst.Del("sec-fetch-user")
}

// fetchSite returns the sec-fetch-site value a browser sends for a request
// to cur initiated from prev: "same-origin" when origins match (scheme,
// host, port — scheme-default ports normalized), "same-site" when the hosts
// share a registrable domain, "cross-site" otherwise. Either host empty
// (unreachable through the engine's URL validation) classifies cross-site.
func fetchSite(prev, cur *url.URL) string {
	if validation.SameOrigin(prev, cur) {
		return fetchSiteSameOrigin
	}
	ph, ch := prev.Hostname(), cur.Hostname()
	if ph == "" || ch == "" {
		return fetchSiteCrossSite
	}
	if registrableDomain(ph) == registrableDomain(ch) {
		return fetchSiteSameSite
	}
	return fetchSiteCrossSite
}

// registrableDomain approximates a host's eTLD+1: the last two labels, or
// the last three when the last two match a known multi-part public suffix.
// IP literals and single-label hosts return themselves so they only match
// exactly.
func registrableDomain(host string) string {
	if host == "" || net.ParseIP(host) != nil {
		return strings.ToLower(host)
	}
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if len(labels) <= 2 {
		return strings.Join(labels, ".")
	}
	if multipartPublicSuffixes[strings.Join(labels[len(labels)-2:], ".")] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// referrerPolicy is the parsed Referrer-Policy token set a browser applies to
// one redirect hop. The zero value is the browser default
// (strict-origin-when-cross-origin); no-referrer-when-downgrade keeps its
// legacy cross-origin behavior (full URL) rather than being folded into the
// default — net/http's own https→http strip covers the downgrade corner.
type referrerPolicy int

const (
	policyStrictOriginWhenCrossOrigin referrerPolicy = iota // browser default
	policyNoReferrer
	policyNoReferrerWhenDowngrade
	policySameOrigin
	policyOrigin
	policyOriginWhenCrossOrigin
	policyStrictOrigin
	policyUnsafeURL
)

// referrerPolicyNames maps the Referrer-Policy tokens browsers recognize.
var referrerPolicyNames = map[string]referrerPolicy{
	"no-referrer":                     policyNoReferrer,
	"no-referrer-when-downgrade":      policyNoReferrerWhenDowngrade,
	"same-origin":                     policySameOrigin,
	"origin":                          policyOrigin,
	"origin-when-cross-origin":        policyOriginWhenCrossOrigin,
	"strict-origin":                   policyStrictOrigin,
	"strict-origin-when-cross-origin": policyStrictOriginWhenCrossOrigin,
	"unsafe-url":                      policyUnsafeURL,
}

// parseReferrerPolicy applies the Fetch spec's parsing algorithm to a
// Referrer-Policy header value: split on commas, keep the first recognized
// token; absent or all-unknown values leave the browser default.
func parseReferrerPolicy(value string) referrerPolicy {
	for _, tok := range strings.Split(value, ",") {
		if p, ok := referrerPolicyNames[strings.ToLower(strings.TrimSpace(tok))]; ok {
			return p
		}
	}
	return policyStrictOriginWhenCrossOrigin
}

// chainReferrerPolicy walks the redirect chain behind resp backward — nearest
// response first — and returns the nearest declared Referrer-Policy: browsers
// carry the last declared policy forward until a new response declares one,
// so a response with no header lets the earlier one's policy stand.
// The walk is bounded by the engine's redirect cap.
func chainReferrerPolicy(resp *http.Response) referrerPolicy {
	for resp != nil {
		if resp.Header != nil {
			if v := resp.Header.Get("Referrer-Policy"); v != "" {
				return parseReferrerPolicy(v)
			}
		}
		if resp.Request == nil {
			return policyStrictOriginWhenCrossOrigin
		}
		resp = resp.Request.Response
	}
	return policyStrictOriginWhenCrossOrigin
}

// originFormFor renders u's origin the way a browser writes a cross-origin
// Referer: scheme://host[:port], with userinfo and path/query/fragment
// dropped. u.Host already omits an explicit default port.
func originFormFor(u *url.URL) string {
	if u == nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// applyOriginRefererOverrides applies the browser Fetch redirect semantics to
// Origin and Referer after the profile pipeline, on the cross-origin branch
// only. Same-origin hops and first hops keep their bytes untouched, and the
// profile's empty Origin/Referer placeholders keep passing caller-set values
// through. Origin: a cross-origin redirect of a request that carried Origin
// makes it opaque ("null"); one without Origin never gains it. Referer: is
// recomputed from the previous hop's URL under the previous response's
// Referrer-Policy — origin form under the default
// strict-origin-when-cross-origin (and the origin-family policies), deleted
// under no-referrer and same-origin, full URL kept under unsafe-url and
// no-referrer-when-downgrade. enabled=false
// (Security.DisableRedirectOriginRefererRewrite) restores the byte-for-byte
// inheritance of previous releases.
func applyOriginRefererOverrides(dst *ehttp.Header, f redirectFacts, enabled bool) {
	if !enabled || !f.hop || !f.crossOrigin || f.prevURL == nil {
		return // first hop and same-origin hop: bytes untouched
	}
	if dst.Get("Origin") != "" {
		dst.Set("Origin", "null")
	}
	switch f.policy {
	case policyNoReferrer, policySameOrigin:
		dst.Del("Referer")
	case policyUnsafeURL, policyNoReferrerWhenDowngrade:
		// keep the full URL net/http's redirect copier wrote
	default:
		if dst.Get("Referer") != "" {
			dst.Set("Referer", originFormFor(f.prevURL))
		}
	}
}
