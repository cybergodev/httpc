package fingerprint

import (
	"testing"

	ehttp "github.com/bogdanfinn/fhttp"
)

// BenchmarkApplyProfileHeaders isolates the per-request cost of the profile
// header pipeline: merged-set rebuild, wire ordering, ownership pass, and the
// order-key publication. The destination map is seeded once and re-applied —
// applications are idempotent (the ownership pass deletes and rewrites every
// profile-owned name on each call), so the loop measures the pipeline itself
// without per-iteration map-copy noise. This is the before/after gate for the
// header-plan precompute.
func BenchmarkApplyProfileHeaders(b *testing.B) {
	cases := []struct {
		name    string
		profile *browserProfile
		method  string
	}{
		{"chrome-get", chrome152Desktop, "GET"},
		{"chrome-post", chrome152Desktop, "POST"},
		{"firefox-get", firefox148Desktop, "GET"},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			h := ehttp.Header{}
			// Seed the caller shapes the engine produces: one profile-owned
			// default (forces the delete pass) and one unlisted custom header.
			h.Set("User-Agent", "httpc/1.0")
			h.Set("X-Custom", "keep-me")

			b.ReportAllocs()
			for b.Loop() {
				applyProfileHeaders(&h, tc.method, tc.profile, osWindows)
			}
		})
	}
}
