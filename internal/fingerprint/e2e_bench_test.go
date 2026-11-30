package fingerprint_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cybergodev/httpc"
)

// BenchmarkFingerprintClient_SimpleGET measures the full fingerprint path end
// to end (engine → adapter → profile header pipeline → fingerprinted backend)
// against a local TLS server. This is the E2E gate for the header-plan
// precompute and the report-request shallow copy.
func BenchmarkFingerprintClient_SimpleGET(b *testing.B) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("bench"))
	}))
	defer srv.Close()

	cfg := httpc.DefaultConfig()
	cfg.Security.TLSFingerprint = "chrome"
	cfg.Security.InsecureSkipVerify = true // httptest self-signed cert
	cfg.Security.AllowPrivateIPs = true    // loopback target
	cfg.Timeouts.Request = 30 * time.Second
	cfg.Retry.MaxRetries = 0
	client, err := httpc.New(cfg)
	if err != nil {
		b.Fatalf("httpc.New: %v", err)
	}
	b.Cleanup(func() { _ = client.Close() })

	b.ReportAllocs()
	for b.Loop() {
		res, err := client.Get(srv.URL)
		if err != nil {
			b.Fatalf("GET: %v", err)
		}
		if res.StatusCode() != http.StatusOK {
			b.Fatalf("status = %d, want 200", res.StatusCode())
		}
	}
}
