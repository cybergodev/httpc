package fingerprint

import (
	"sort"
	"strings"
	"sync"
)

// headerPlan is the per-(profile, OS, method-class) form of the header
// pipeline: merged set in wire order, the ownership map, and the two
// order-key lists. All fields are immutable after build — the fhttp and
// tls-client transports copy or re-key the order slices rather than mutate
// them (fhttp's HTTP/1 writer builds a local order map, fhttp2 clones
// req.Header, tls-client's allToLower allocates a fresh slice).
type headerPlan struct {
	ranked  []headerField   // merged set in wire order
	owned   map[string]bool // lower-cased name → the profile writes a value
	regular []string        // Header-Order value (lower-case names)
	pseudo  []string        // PHeader-Order value
}

// planKey keys the plan cache. Profile pointers are package singletons, so
// the key space is small and bounded (~profiles × OS keys × {GET, POST}).
type planKey struct {
	p      *browserProfile
	os     osKey
	isPost bool
}

// headerPlanCache shares plans across requests: rebuilding the merged set,
// ownership map, and sorted order lists per request cost ~200 allocs/op
// (profiled), all for data that never changes between requests.
var headerPlanCache sync.Map

// headerPlanFor returns the shared plan for p/os/method-class. LoadOrStore
// lets concurrent first requests each build; the losers' results are
// identical and dropped.
func headerPlanFor(p *browserProfile, os osKey, isPost bool) *headerPlan {
	key := planKey{p: p, os: os, isPost: isPost}
	if v, ok := headerPlanCache.Load(key); ok {
		return v.(*headerPlan)
	}
	v, _ := headerPlanCache.LoadOrStore(key, buildHeaderPlan(p, os, isPost))
	return v.(*headerPlan)
}

// buildHeaderPlan runs the per-request pipeline that applyProfileHeaders
// used to execute on every trip — mergedHeaders, the position-indexed
// stable sort by lower-cased name, the ownership map, and the
// regular/pseudo order split — once per key instead of once per request.
// The method-dependent steps key off isPost because order()/inserts() only
// branch on method == "POST".
func buildHeaderPlan(p *browserProfile, os osKey, isPost bool) *headerPlan {
	method := "GET"
	if isPost {
		method = "POST"
	}
	merged := p.mergedHeaders(os, method)

	position := make(map[string]int, len(p.order(method)))
	for i, name := range p.order(method) {
		if _, dup := position[name]; !dup {
			position[name] = i
		}
	}

	// Sort by the lower-cased name so a header's position does not depend on
	// the casing the profile happens to use.
	ranked := make([]headerField, len(merged))
	copy(ranked, merged)
	sort.SliceStable(ranked, func(i, j int) bool {
		ki, kj := strings.ToLower(ranked[i].Name), strings.ToLower(ranked[j].Name)
		pi, iok := position[ki]
		pj, jok := position[kj]
		switch {
		case iok && jok:
			return pi < pj
		case iok:
			return true // listed before unlisted
		case jok:
			return false
		default:
			return ki < kj // unlisted: lexicographic
		}
	})

	plan := &headerPlan{
		ranked:  ranked,
		owned:   make(map[string]bool, len(ranked)),
		regular: make([]string, 0, len(ranked)),
		pseudo:  make([]string, 0, 4),
	}
	for _, f := range ranked {
		name := strings.ToLower(f.Name)
		if f.Value != "" {
			plan.owned[name] = true
		}
		if strings.HasPrefix(name, ":") {
			plan.pseudo = append(plan.pseudo, name)
			continue
		}
		plan.regular = append(plan.regular, name)
	}
	return plan
}
