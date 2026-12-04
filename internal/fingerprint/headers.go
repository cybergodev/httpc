// Per-request header assembly for the browser profiles: apply the profile's
// precomputed header plan (header_plan.go — merged set, wire order, ownership)
// to the outgoing header map with Set semantics (the profile is authoritative
// for every header it defines), and publish the order through the transport's
// magic keys.
//
// Casing is a fingerprint axis on HTTP/1.1: the browser writes lower-case
// sec-ch-ua and Title-Case Sec-Fetch-*, and the transport writes map keys
// verbatim instead of canonicalising them. Three rules follow, each pinned by a
// subtest of TestApplyProfileHeaders:
//   - header values land under the profile's exact spelling, written by direct
//     map assignment (Header.Set would canonicalise the key);
//   - the order-key list carries lower-case names, because the transport's
//     order lookup lower-cases each map key before matching;
//   - a caller header whose name matches a profile header that carries a
//     value is deleted before the profile value is written, or both spellings
//     would go out and the browser would emit the header twice; empty
//     placeholders never own their name, so engine-set Cookie/Referer/
//     Authorization values survive under their own key.
//
// Semantics pinned by tests (and by the HTTP/2 fingerprint in the network e2e):
//   - The order-key lists are built from the FULL sorted key set including
//     empty placeholders (authorization/cookie/origin/referer/content-type/
//     content-length) — placeholders occupy wire slots but are not sent, so
//     the relative order of the headers that ARE sent is unaffected.
//   - Only the Set pass skips empty values and pseudo-headers; engine-set
//     Cookie/Referer/Authorization values land at their profile positions
//     because those names are listed.
//   - Names absent from the profile order (caller's custom headers) are left
//     untouched on the map; the transport sorts them after all listed
//     headers, lexicographically.
//   - The magic keys are written only to the per-trip clone built by
//     prepareWireRequest; they never reach the engine's request object
//     (net/http's redirect copier would otherwise propagate them to every
//     redirect hop).
//
// Pipeline ported from github.com/enetx/surf (request.go
// updateRequestHeaderOrder + profiles/headers.go), Copyright enetx/surf
// authors, MIT License.

package fingerprint

import (
	"strings"

	ehttp "github.com/bogdanfinn/fhttp"
)

// applyProfileHeaders applies the profile's precomputed header plan for one
// request onto dst, the header map of the per-trip request clone: profile
// values overwrite same-name caller headers, and the wire order is published
// via the HeaderOrderKey/PHeaderOrderKey magic keys consumed by the
// transport. method only selects the pipeline class (POST table vs GET
// table); every other method falls back to GET, as before.
func applyProfileHeaders(dst *ehttp.Header, method string, p *browserProfile, os osKey) {
	plan := headerPlanFor(p, os, method == "POST")

	// A bare *http.Request built without a Header (direct adapter use; the
	// engine always installs a map) must not panic on the first write below
	// or on the order-key assignments at the end — materialize up front.
	if *dst == nil {
		*dst = make(ehttp.Header, len(plan.ranked)+2)
	}

	// Only a name the profile actually writes a value for owns the wire
	// exclusively, so caller keys can be matched against it without regard
	// to their spelling. Empty placeholders (Cookie, Authorization, Origin,
	// Referer, Content-Type, Content-Length) reserve order slots for engine-
	// and caller-set values; marking them owned would delete those values
	// and then skip rewriting them — the header would never reach the wire.
	//
	// Drop caller entries the profile is about to write. Without this pass a
	// caller header spelled "Sec-Ch-Ua" would survive alongside the profile's
	// "sec-ch-ua" and the request would carry the field twice — a shape no
	// browser produces, and one that defeats the Set semantics this pipeline
	// promises. Deleting before writing also keeps the map from holding two
	// keys for one field while the order list names only one of them.
	//
	// ownedExact is checked first: a caller key spelled exactly as the profile
	// spells it (User-Agent, Sec-Fetch-*, …) resolves without the ToLower
	// allocation the lower-cased map's lookup needs.
	for name := range *dst {
		if plan.ownedExact[name] || plan.owned[strings.ToLower(name)] {
			delete(*dst, name)
		}
	}

	for i := range plan.ranked {
		f := &plan.ranked[i]
		// Pseudo-headers (":method", ":authority", ...) are placeholders that
		// only the HTTP/2 transport consumes via the pseudo-order key; they
		// must never land in the regular header map. Shipped profiles carry
		// them as empty placeholders so the values check below already skips
		// them — this guard keeps that true by construction rather than by
		// data, for the day a profile edit gives one a value.
		if strings.HasPrefix(f.field.Name, ":") {
			continue
		}
		if f.values != nil {
			// Direct assignment: Header.Set canonicalises the key, and the
			// key's exact spelling is what reaches the wire on HTTP/1.1.
			//
			// values is a shared, immutable plan entry (see headerPlan).
			// Appends to a cap-1 slice allocate a fresh array and direct
			// index writes are the same read-only-by-convention every shared
			// header backing here relies on: the transports and redirect
			// copiers deep-copy or read, and the engine's wireHeaders clones
			// values before the map reaches the caller-visible Result.
			(*dst)[f.field.Name] = f.values
		}
	}

	// plan.regular/plan.pseudo are shared, immutable cache entries — the
	// transports consume the order lists read-only (see headerPlan).
	if len(plan.regular) > 0 {
		(*dst)[ehttp.HeaderOrderKey] = plan.regular
	}
	if len(plan.pseudo) > 0 {
		(*dst)[ehttp.PHeaderOrderKey] = plan.pseudo
	}
}
