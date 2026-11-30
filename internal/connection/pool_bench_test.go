package connection

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// BenchmarkSelectProxy_Manual measures the per-request proxy-selection cost
// with one static proxy URL. The fingerprint adapter and the HTTP/2 dispatcher
// route every request through SelectProxy, so this is their per-request floor.
// Measured operation: one selection for a fixed target, including the proxy
// func dispatch and its context/proxy-recorder bookkeeping.
func BenchmarkSelectProxy_Manual(b *testing.B) {
	pm, err := NewPoolManager(&Config{ProxyURL: "http://127.0.0.1:8080"})
	if err != nil {
		b.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = pm.Close() }()

	target := httptest.NewRequest(http.MethodGet, "https://bench.example.com/path", nil)

	b.ReportAllocs()
	for b.Loop() {
		if _, err := pm.SelectProxy(target); err != nil {
			b.Fatalf("SelectProxy: %v", err)
		}
	}
}

// BenchmarkSelectProxy_Pool measures rotation across a four-proxy pool
// (round-robin selection plus circuit-state checks per request).
func BenchmarkSelectProxy_Pool(b *testing.B) {
	pm, err := NewPoolManager(&Config{
		ProxyPool: []string{
			"http://127.0.0.1:8081",
			"http://127.0.0.1:8082",
			"http://127.0.0.1:8083",
			"http://127.0.0.1:8084",
		},
	})
	if err != nil {
		b.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = pm.Close() }()

	target := httptest.NewRequest(http.MethodGet, "https://bench.example.com/path", nil)

	b.ReportAllocs()
	for b.Loop() {
		if _, err := pm.SelectProxy(target); err != nil {
			b.Fatalf("SelectProxy: %v", err)
		}
	}
}
