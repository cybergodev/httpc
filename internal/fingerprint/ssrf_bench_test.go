package fingerprint

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// BenchmarkPreflightSSRF_Hostname measures the SSRF pre-flight for a hostname
// target with protection on: one full resolve-and-filter pass per request
// through the injected stub (no real network). This is the before/after gate
// for the opt-in resolve cache.
func BenchmarkPreflightSSRF_Hostname(b *testing.B) {
	a := NewAdapter(Config{
		PresetName:      "chrome",
		AllowPrivateIPs: false,
		DNSLookup: func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
	})

	req := httptest.NewRequest(http.MethodGet, "https://bench.example.com/", nil)

	b.ReportAllocs()
	for b.Loop() {
		if err := a.preflightSSRF(req); err != nil {
			b.Fatalf("preflightSSRF: %v", err)
		}
	}
}
