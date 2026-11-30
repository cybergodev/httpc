package fingerprint

import (
	"testing"

	ehttp "github.com/bogdanfinn/fhttp"
)

// TestHeaderPlan_SharedAndImmutable pins the header-plan sharing contract: the
// order-key slices published onto the request map are the cache's own backing
// arrays (that is the allocation win), and no consumer may mutate them — a
// second application and the cache entry must stay byte-identical.
func TestHeaderPlan_SharedAndImmutable(t *testing.T) {
	plan := headerPlanFor(chrome152Desktop, osWindows, false)

	h := ehttp.Header{}
	h.Set("User-Agent", "httpc/1.0")
	h.Set("X-Custom", "keep-me")
	applyProfileHeaders(&h, "GET", chrome152Desktop, osWindows)

	got := h[ehttp.HeaderOrderKey]
	if len(got) != len(plan.regular) {
		t.Fatalf("order length = %d, plan = %d", len(got), len(plan.regular))
	}
	if &got[0] != &plan.regular[0] {
		t.Fatal("published order slice is not the shared plan backing array")
	}

	h2 := ehttp.Header{}
	applyProfileHeaders(&h2, "GET", chrome152Desktop, osWindows)
	for i := range plan.regular {
		if h2[ehttp.HeaderOrderKey][i] != plan.regular[i] {
			t.Errorf("shared order slice mutated at [%d]: %q != %q", i, h2[ehttp.HeaderOrderKey][i], plan.regular[i])
		}
	}
}

// TestHeaderPlan_CacheKeys pins the cache key space: the same (profile, OS,
// method class) returns the same plan; POST and GET get distinct ones.
func TestHeaderPlan_CacheKeys(t *testing.T) {
	get1 := headerPlanFor(chrome152Desktop, osWindows, false)
	get2 := headerPlanFor(chrome152Desktop, osWindows, false)
	post := headerPlanFor(chrome152Desktop, osWindows, true)
	firefox := headerPlanFor(firefox148Desktop, osWindows, false)

	if get1 != get2 {
		t.Error("same key must return the same cached plan")
	}
	if get1 == post {
		t.Error("POST must have its own plan")
	}
	if get1 == firefox {
		t.Error("different profiles must have their own plans")
	}
}
