// Race-safety stress tests for spkiHashPinner: concurrent VerifyPeerCertificate
// calls driving pinCache reads, inserts, and FIFO eviction under full lock
// contention. All goroutines share one pinner whose pin matches every
// generated certificate, so every call must succeed. Run under -race.
package security

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"
)

// buildSameSPKICerts creates count distinct certificates sharing ONE private
// key. Varying only the serial keeps the SubjectPublicKeyInfo — and therefore
// the SPKI pin hash — identical across all of them, while the differing DER
// gives every certificate its own pinCache fingerprint key.
func buildSameSPKICerts(t *testing.T, key *rsa.PrivateKey, count int) []([]byte) {
	t.Helper()

	certs := make([][]byte, count)
	for i := range count {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: "race.example.com"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(nil, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("CreateCertificate(%d): %v", i, err)
		}
		certs[i] = der
	}
	return certs
}

// TestSPKIPinner_ConcurrentVerify (renamed from the task-id-suffixed
// TestSSP002_SPKIPinner_ConcurrentVerify) drives concurrent pinCache reads,
// inserts, and FIFO eviction past the size bound under full lock contention.
func TestSPKIPinner_ConcurrentVerify(t *testing.T) {
	if testing.Short() {
		t.Skip("RSA keygen too slow for -short")
	}

	_, cert, key := generateTestCertificate(t)

	// Pin the shared SPKI: every generated certificate must verify.
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	pin := base64.StdEncoding.EncodeToString(spkiHash[:])
	p, err := newSPKIHashPinner(pin)
	if err != nil {
		t.Fatalf("NewSPKIHashPinner: %v", err)
	}

	// More unique certificates than pinCacheMaxSize so concurrent inserts
	// keep triggering the FIFO eviction branch under lock.
	const count = pinCacheMaxSize + 64
	certs := buildSameSPKICerts(t, key, count)

	const goroutines = 8
	const iterations = 40

	var wg sync.WaitGroup
	errs := make(chan error, goroutines*iterations)

	for range goroutines {
		wg.Go(func() {
			for i := range iterations {
				der := certs[(i*7)%count]
				// verifiedChains == nil exercises the leaf-only eligibility
				// branch (the InsecureSkipVerify trust model).
				if err := p.VerifyPeerCertificate([][]byte{der}, nil); err != nil {
					errs <- fmt.Errorf("VerifyPeerCertificate: %w", err)
					return
				}
			}
		})
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if len(p.pinCache) == 0 {
		t.Fatal("pinCache stayed empty — insert path never ran")
	}
	if len(p.pinCache) > pinCacheMaxSize {
		t.Fatalf("pinCache grew past its bound: %d entries", len(p.pinCache))
	}
	if len(p.pinCacheOrd) != len(p.pinCache) {
		t.Fatalf("pinCacheOrd (%d) and pinCache (%d) diverged", len(p.pinCacheOrd), len(p.pinCache))
	}
}
