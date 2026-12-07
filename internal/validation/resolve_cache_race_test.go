// Race-safety stress test for ResolveCache: concurrent Filtered calls across
// cache-key collision, capacity/eviction pressure, and differing policy keys.
// ResolveFilteredIPs itself is exercised through an injected lookup, so no
// network I/O runs. Run under -race.
package validation

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// TestResolveCache_ConcurrentFiltered (renamed from the task-id-suffixed
// TestSSP002_ResolveCache_ConcurrentFiltered) drives concurrent admissions
// and evictions past the cache bound, half the calls carrying an exemption
// net so the policy-folded cache-key branch races the bare host-key branch.
func TestResolveCache_ConcurrentFiltered(t *testing.T) {
	const (
		goroutines = 8
		iterations = 60
		hosts      = 64 // > max entries: forces admission + evictExpiredLocked under load
		maxEntries = 16
	)

	cache := NewResolveCache(time.Second, maxEntries)
	lookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
		// Distinct public IP per host so verdicts are verifiable per key.
		ip := net.ParseIP(fmt.Sprintf("93.184.216.%d", sumDigits(host)%254+1))
		if ip == nil {
			return nil, fmt.Errorf("bad test ip for %s", host)
		}
		return []net.IPAddr{{IP: ip}}, nil
	}

	names := make([]string, hosts)
	for i := range names {
		names[i] = fmt.Sprintf("race-%d.example.com", i)
	}

	var wg sync.WaitGroup
	errs := make(chan error, goroutines*iterations)

	for g := range goroutines {
		wg.Go(func() {
			for i := range iterations {
				host := names[(g*iterations+i)%hosts]
				var (
					allowed []net.IP
					err     error
				)
				if g%2 == 0 {
					_, allowedNets, _ := net.ParseCIDR("0.0.0.0/0")
					allowed, err = cache.Filtered(context.Background(), host, []*net.IPNet{allowedNets}, false, time.Second, lookup)
				} else {
					allowed, err = cache.Filtered(context.Background(), host, nil, false, time.Second, lookup)
				}
				if err != nil {
					errs <- fmt.Errorf("Filtered(%s): %w", host, err)
					return
				}
				if len(allowed) != 1 {
					errs <- fmt.Errorf("Filtered(%s): got %d IPs, want 1", host, len(allowed))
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
}

// sumDigits folds the decimal digits of s; used to spread test hosts over a
// deterministic set of distinct lookup addresses.
func sumDigits(s string) int {
	sum := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			sum += int(s[i] - '0')
		}
	}
	return sum
}
