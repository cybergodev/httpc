package dns

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// buildDNSWireResponse constructs a valid DNS wire-format response for testing.
// Parameters:
//   - id: transaction ID (2 bytes)
//   - domain: question domain name (e.g., "example.com")
//   - answers: slice of {recordType, ttl, rdata} for each answer
func buildDNSWireResponse(id uint16, domain string, answers []struct {
	recordType uint16
	ttl        uint32
	rdata      []byte
}) []byte {
	var buf []byte

	// Header (12 bytes)
	buf = append(buf, byte(id>>8), byte(id))                     // ID
	buf = append(buf, 0x81, 0x80)                                // Flags: standard response, no error
	buf = append(buf, 0x00, 0x01)                                // QDCOUNT = 1
	buf = append(buf, byte(len(answers)>>8), byte(len(answers))) // ANCOUNT
	buf = append(buf, 0x00, 0x00)                                // NSCOUNT = 0
	buf = append(buf, 0x00, 0x00)                                // ARCOUNT = 0

	// Question section
	for _, label := range append(splitDomain(domain), "") {
		if label == "" {
			buf = append(buf, 0x00) // null terminator
		} else {
			buf = append(buf, byte(len(label)))
			buf = append(buf, []byte(label)...)
		}
	}
	buf = append(buf, 0x00, 0x01) // QTYPE = A
	buf = append(buf, 0x00, 0x01) // QCLASS = IN

	// Answer section
	for _, ans := range answers {
		// Name pointer to offset 12 (the question name)
		buf = append(buf, 0xC0, 0x0C)
		// TYPE
		buf = append(buf, byte(ans.recordType>>8), byte(ans.recordType))
		// CLASS = IN
		buf = append(buf, 0x00, 0x01)
		// TTL
		buf = append(buf, byte(ans.ttl>>24), byte(ans.ttl>>16), byte(ans.ttl>>8), byte(ans.ttl))
		// RDLENGTH
		buf = append(buf, byte(len(ans.rdata)>>8), byte(len(ans.rdata)))
		// RDATA
		buf = append(buf, ans.rdata...)
	}

	return buf
}

// splitDomain splits "example.com" into ["example", "com"].
func splitDomain(domain string) []string {
	var labels []string
	start := 0
	for i := 0; i < len(domain); i++ {
		if domain[i] == '.' {
			labels = append(labels, domain[start:i])
			start = i + 1
		}
	}
	if start < len(domain) {
		labels = append(labels, domain[start:])
	}
	return labels
}

func TestParseDomain(t *testing.T) {
	tests := []struct {
		name       string
		msgHex     string
		offset     int
		wantDomain string
		wantErr    bool
	}{
		{
			name:       "simple domain",
			msgHex:     "076578616d706c6503636f6d00", // example.com\0
			offset:     0,
			wantDomain: "example.com",
			wantErr:    false,
		},
		{
			name:       "single label",
			msgHex:     "096c6f63616c686f737400", // localhost (9 bytes) + null terminator
			offset:     0,
			wantDomain: "localhost",
			wantErr:    false,
		},
		{
			name:    "empty message",
			msgHex:  "",
			offset:  0,
			wantErr: true,
		},
		{
			name:    "offset out of bounds",
			msgHex:  "076578616d706c6500",
			offset:  100,
			wantErr: true,
		},
		{
			name:    "label exceeds message length",
			msgHex:  "ff6578616d706c65", // length=255 but message too short
			offset:  0,
			wantErr: true,
		},
		{
			name:    "compression pointer circular",
			msgHex:  "c000", // pointer to offset 0 (self-referential)
			offset:  0,
			wantErr: true, // Should fail due to recursion depth limit
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, _ := hex.DecodeString(tt.msgHex)
			domain, _, err := parseDomain(msg, tt.offset, 0)

			if tt.wantErr {
				if err == nil {
					t.Errorf("parseDomain() expected error, got nil")
				}
			} else {
				if err != nil {
					t.Errorf("parseDomain() unexpected error: %v", err)
				}
				if domain != tt.wantDomain {
					t.Errorf("parseDomain() = %q, want %q", domain, tt.wantDomain)
				}
			}
		})
	}
}

func TestGetUint16(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    uint16
		wantErr bool
	}{
		{"valid", []byte{0x01, 0x02}, 0x0102, false},
		{"zero", []byte{0x00, 0x00}, 0x0000, false},
		{"max", []byte{0xff, 0xff}, 0xffff, false},
		{"too short - empty", []byte{}, 0, true},
		{"too short - 1 byte", []byte{0x01}, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := getUint16(tt.data)
			if tt.wantErr {
				if err == nil {
					t.Errorf("getUint16() expected error, got nil")
				}
			} else {
				if err != nil {
					t.Errorf("getUint16() unexpected error: %v", err)
				}
				if got != tt.want {
					t.Errorf("getUint16() = %d, want %d", got, tt.want)
				}
			}
		})
	}
}

// parseWireFormatResponse and parseJSONResponse have direct unit tests in this
// file (see the wire-format and parseResponse sections below).

func TestDoHResolver_CacheExpiration(t *testing.T) {
	// Local DoH provider (httptest) keeps this test hermetic; the hit counter
	// proves the second lookup re-queries after the TTL expires.
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"expiry.test","type":1,"data":"9.9.9.9"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, 100*time.Millisecond)
	defer func() { _ = resolver.Close() }()
	ctx := context.Background()

	// One LookupIPAddr round may issue several provider queries (A + AAAA),
	// so the assertions compare hit counts between rounds, not absolute values.
	ips1, err := resolver.LookupIPAddr(ctx, "expiry.test")
	if err != nil {
		t.Fatalf("First lookup failed: %v", err)
	}
	if len(ips1) == 0 || ips1[0].IP.String() != "9.9.9.9" {
		t.Fatalf("First lookup = %v, want 9.9.9.9", ips1)
	}
	firstRound := atomic.LoadInt32(&hits)
	if firstRound == 0 {
		t.Fatal("provider was not queried on first lookup")
	}

	// Cached hit must not re-query the provider.
	if _, err := resolver.LookupIPAddr(ctx, "expiry.test"); err != nil {
		t.Fatalf("Cached lookup failed: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != firstRound {
		t.Errorf("provider hits = %d on cache hit, want %d (cache not used)", got, firstRound)
	}

	// Wait for the TTL to expire, then look up again.
	time.Sleep(150 * time.Millisecond)

	ips2, err := resolver.LookupIPAddr(ctx, "expiry.test")
	if err != nil {
		t.Fatalf("Second lookup failed: %v", err)
	}
	if len(ips2) == 0 {
		t.Fatal("Expected non-empty IP results after expiry")
	}
	if got := atomic.LoadInt32(&hits); got <= firstRound {
		t.Errorf("provider hits = %d after TTL expiry, want > %d (entry should have been re-queried)", got, firstRound)
	}
}

// cacheLen returns the current number of entries in the resolver's cache
// (O(1) via the atomic counter). Test-only helper: production admission
// control reads cacheSize directly. Lives here so it cannot be reached
// from non-test code.
func (r *DoHResolver) cacheLen() int64 {
	return r.cacheSize.Load()
}

func TestDoHResolver_cacheLen(t *testing.T) {
	resolver := NewDoHResolver(nil, 5*time.Minute)
	defer func() { _ = resolver.Close() }()

	// Initial cache size should be 0
	if size := resolver.cacheLen(); size != 0 {
		t.Errorf("Initial cache size = %d, want 0", size)
	}

	// Seed multiple entries directly (no network) to verify multi-host tracking.
	hosts := []string{
		"size-a.test",
		"size-b.test",
		"size-c.test",
		"size-d.test",
		"size-e.test",
	}
	for _, host := range hosts {
		resolver.cache.Store(host, &cacheEntry{
			IPs:     []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}},
			Expires: time.Now().Add(time.Hour),
		})
		resolver.cacheSize.Add(1)
	}

	if size := resolver.cacheLen(); size != int64(len(hosts)) {
		t.Errorf("Cache size after seeding %d hosts = %d", len(hosts), size)
	}

	// Clear cache and verify counter resets
	resolver.ClearCache()
	if resolver.cacheLen() != 0 {
		t.Errorf("Cache size after clear = %d, want 0", resolver.cacheLen())
	}
}

func TestDoHResolver_ConcurrentAccess(t *testing.T) {
	// Local provider keeps this hermetic; the in-flight dedup may coalesce
	// the 20 lookups into one provider hit, but every caller must receive
	// the resolved address.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"concurrent.test","type":1,"data":"4.4.4.4"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, 5*time.Minute)
	defer func() { _ = resolver.Close() }()
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make(chan error, 20)

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, err := resolver.LookupIPAddr(ctx, "concurrent.test")
			if err != nil {
				errs <- err
				return
			}
			if len(ips) == 0 || ips[0].IP.String() != "4.4.4.4" {
				errs <- fmt.Errorf("lookup returned %v, want 4.4.4.4", ips)
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("Concurrent lookup error: %v", err)
	}
}

// TestDoHResolver_BrokenContext covers context cancellation and expiry before
// any provider is contacted (formerly two separate tests with identical
// assertions, differing only in how the context was broken).
func TestDoHResolver_BrokenContext(t *testing.T) {
	tests := []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{"cancelled context", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // Cancel immediately
			return ctx, cancel
		}},
		{"expired context", func() (context.Context, context.CancelFunc) {
			// Deadline already in the past: deterministic, no sleep race.
			ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			return ctx, cancel
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := NewDoHResolver(nil, 5*time.Minute)
			ctx, cancel := tt.ctx()
			defer cancel()

			_, err := resolver.LookupIPAddr(ctx, "www.google.com")
			if err == nil {
				t.Error("Expected error with broken context")
			}
		})
	}
}

func TestDoHResolver_EmptyHost(t *testing.T) {
	resolver := NewDoHResolver(nil, 5*time.Minute)
	defer func() { _ = resolver.Close() }()

	// Short deadline: providers are unreachable on offline machines, and the
	// assertion only needs the error — not a 10s provider timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	// Empty host should fail
	_, err := resolver.LookupIPAddr(ctx, "")
	if err == nil {
		t.Error("Expected error for empty host")
	}
}

// TestDoHResolver_IPAddressInput is retired: its stale comment predated the
// IP-literal fast path, and its accept-success-or-deadline assertion could not
// fail. TestLookupIPAddr_IPLiteralFastPath pins the actual behavior.

func TestDoHResolver_CacheHitSharesSlice(t *testing.T) {
	resolver := NewDoHResolver(nil, 5*time.Minute)
	defer func() { _ = resolver.Close() }()

	// Seed the cache directly (no network); both lookups below are cache hits.
	resolver.cache.Store("copy.test", &cacheEntry{
		IPs:     []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}},
		Expires: time.Now().Add(time.Hour),
	})
	resolver.cacheSize.Add(1)
	ctx := context.Background()

	ips1, err := resolver.LookupIPAddr(ctx, "copy.test")
	if err != nil {
		t.Fatalf("First lookup failed: %v", err)
	}
	if len(ips1) != 1 || ips1[0].IP.String() != "203.0.113.7" {
		t.Fatalf("First lookup = %v, want 203.0.113.7", ips1)
	}

	// Mutate the returned slice.
	ips1[0] = net.IPAddr{IP: net.ParseIP("1.2.3.4")}

	// Second lookup shares the stored slice (same contract as the
	// singleflight miss path: results are read-only), so the misbehaving
	// caller's mutation is visible — every internal caller only reads.
	ips2, err := resolver.LookupIPAddr(ctx, "copy.test")
	if err != nil {
		t.Fatalf("Second lookup failed: %v", err)
	}
	if len(ips2) == 0 {
		t.Fatal("Expected non-empty cached result")
	}
	if ips2[0].IP.String() != "1.2.3.4" {
		t.Fatal("hit path copied the slice, breaking the shared-read-only contract")
	}
}

func TestDoHResolver_Close(t *testing.T) {
	t.Run("CloseOnce", func(t *testing.T) {
		resolver := NewDoHResolver(nil, 5*time.Minute)

		err := resolver.Close()
		if err != nil {
			t.Errorf("Close() returned error: %v", err)
		}
	})

	t.Run("CloseTwice", func(t *testing.T) {
		resolver := NewDoHResolver(nil, 5*time.Minute)

		// First close
		err := resolver.Close()
		if err != nil {
			t.Errorf("First close() returned error: %v", err)
		}

		// Second close should be idempotent
		err = resolver.Close()
		if err != nil {
			t.Errorf("Second close() returned error: %v", err)
		}
	})

	t.Run("LookupAfterClose", func(t *testing.T) {
		resolver := NewDoHResolver(nil, 5*time.Minute)

		// Close the resolver
		_ = resolver.Close()

		ctx := context.Background()
		_, err := resolver.LookupIPAddr(ctx, "www.google.com")
		if err == nil {
			t.Error("Expected error when using closed resolver")
		}
	})
}

func TestDoHResolver_ConcurrentClearCache(t *testing.T) {
	// A local provider keeps even the race-loser lookups (cache cleared before
	// the read) off the network.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"clear.test","type":1,"data":"4.4.4.4"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, 5*time.Minute)
	defer func() { _ = resolver.Close() }()
	ctx := context.Background()

	var wg sync.WaitGroup

	// Concurrent cache operations
	for i := 0; i < 10; i++ {
		wg.Add(2)

		// Goroutine 1: lookup
		go func() {
			defer wg.Done()
			_, _ = resolver.LookupIPAddr(ctx, "clear.test")
		}()

		// Goroutine 2: clear cache
		go func() {
			defer wg.Done()
			resolver.ClearCache()
		}()
	}

	wg.Wait()
	// If we get here without deadlock or panic, the test passes
}

// ============================================================================
// parseWireFormatResponse Unit Tests
// ============================================================================

func TestParseWireFormatResponse(t *testing.T) {
	r := &DoHResolver{}

	// Pre-build bodies that use buildDNSWireResponse helper
	multipleAnswersBody := buildDNSWireResponse(0x0001, "example.com", []struct {
		recordType uint16
		ttl        uint32
		rdata      []byte
	}{
		{recordType: 1, ttl: 300, rdata: []byte{1, 1, 1, 1}}, // 1.1.1.1
		{recordType: 1, ttl: 300, rdata: []byte{8, 8, 8, 8}}, // 8.8.8.8
	})

	ipv6 := net.ParseIP("2001:4860:4860::8888")
	aaaaBody := buildDNSWireResponse(0x0001, "example.com", []struct {
		recordType uint16
		ttl        uint32
		rdata      []byte
	}{
		{recordType: 28, ttl: 300, rdata: ipv6.To16()}, // Type AAAA
	})

	skipsNonIPBody := buildDNSWireResponse(0x0001, "example.com", []struct {
		recordType uint16
		ttl        uint32
		rdata      []byte
	}{
		{recordType: 5, ttl: 300, rdata: []byte{'t', 'e', 's', 't'}}, // Type CNAME (should be skipped)
		{recordType: 1, ttl: 300, rdata: []byte{1, 2, 3, 4}},         // Type A
	})

	tests := []struct {
		name    string
		body    []byte
		wantErr bool
		wantIPs []net.IP
	}{
		// Error cases
		{
			name:    "Empty body",
			body:    []byte{},
			wantErr: true,
		},
		{
			name:    "Too short - 1 byte",
			body:    []byte{0x00},
			wantErr: true,
		},
		{
			name:    "Too short - 11 bytes",
			body:    make([]byte, 11),
			wantErr: true,
		},
		{
			name: "Valid header no answers",
			// DNS header with QDCOUNT=0, ANCOUNT=0
			body:    []byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00},
			wantErr: true, // No IP addresses found
		},
		{
			name: "Truncated after question",
			// DNS header with QDCOUNT=1, but truncated
			body:    []byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x07, 0x65, 0x78},
			wantErr: true,
		},
		// Success case: single A record
		{
			name: "Success - single A record",
			body: []byte{
				// Header (12 bytes)
				0x12, 0x34, // ID
				0x81, 0x80, // Flags: standard query response, no error
				0x00, 0x01, // QDCOUNT = 1
				0x00, 0x01, // ANCOUNT = 1
				0x00, 0x00, // NSCOUNT = 0
				0x00, 0x00, // ARCOUNT = 0
				// Question section
				0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // label "example"
				0x03, 'c', 'o', 'm', // label "com"
				0x00,       // null terminator
				0x00, 0x01, // QTYPE = A (1)
				0x00, 0x01, // QCLASS = IN (1)
				// Answer section
				0xC0, 0x0C, // name: compression pointer to offset 12
				0x00, 0x01, // TYPE = A (1)
				0x00, 0x01, // CLASS = IN (1)
				0x00, 0x00, 0x01, 0x2C, // TTL = 300
				0x00, 0x04, // RDLENGTH = 4
				0x5D, 0xB8, 0xD8, 0x22, // RDATA = 93.184.216.34
			},
			wantErr: false,
			wantIPs: []net.IP{net.IP([]byte{93, 184, 216, 34})},
		},
		// Multiple A records
		{
			name:    "Multiple answers - two A records",
			body:    multipleAnswersBody,
			wantErr: false,
			wantIPs: []net.IP{net.IP([]byte{1, 1, 1, 1}), net.IP([]byte{8, 8, 8, 8})},
		},
		// AAAA record
		{
			name:    "AAAA record - IPv6",
			body:    aaaaBody,
			wantErr: false,
			wantIPs: []net.IP{ipv6},
		},
		// Truncated answer section
		{
			name: "Truncated answer section",
			body: []byte{
				0x00, 0x01, // ID
				0x81, 0x80, // Flags
				0x00, 0x01, // QDCOUNT=1
				0x00, 0x01, // ANCOUNT=1
				0x00, 0x00, // NSCOUNT=0
				0x00, 0x00, // ARCOUNT=0
				// Question: example.com
				0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
				0x03, 'c', 'o', 'm',
				0x00,       // null terminator
				0x00, 0x01, // QTYPE=A
				0x00, 0x01, // QCLASS=IN
				// Answer starts here but is truncated — only name pointer, no TYPE/CLASS/TTL/RDLENGTH
				0xC0, 0x0C, // name pointer
				// Missing remaining 10 bytes (TYPE, CLASS, TTL, RDLENGTH)
			},
			wantErr: true,
		},
		// Truncated RData
		{
			name: "Truncated rdata",
			body: []byte{
				0x00, 0x01, // ID
				0x81, 0x80, // Flags
				0x00, 0x01, // QDCOUNT=1
				0x00, 0x01, // ANCOUNT=1
				0x00, 0x00, // NSCOUNT=0
				0x00, 0x00, // ARCOUNT=0
				// Question: example.com
				0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
				0x03, 'c', 'o', 'm',
				0x00,       // null terminator
				0x00, 0x01, // QTYPE=A
				0x00, 0x01, // QCLASS=IN
				// Answer
				0xC0, 0x0C, // name pointer
				0x00, 0x01, // TYPE=A
				0x00, 0x01, // CLASS=IN
				0x00, 0x00, 0x01, 0x2C, // TTL=300
				0x00, 0x04, // RDLENGTH=4
				// RDATA is missing (should be 4 bytes) — truncated
			},
			wantErr: true,
		},
		// Skips non-IP records (CNAME)
		{
			name:    "Skips non-IP records (CNAME + A)",
			body:    skipsNonIPBody,
			wantErr: false,
			wantIPs: []net.IP{net.IP([]byte{1, 2, 3, 4})},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := r.parseWireFormatResponse(tt.body, "example.com")
			if (err != nil) != tt.wantErr {
				t.Errorf("parseWireFormatResponse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}
			if len(ips) != len(tt.wantIPs) {
				t.Fatalf("expected %d IPs, got %d", len(tt.wantIPs), len(ips))
			}
			for i, wantIP := range tt.wantIPs {
				if !ips[i].IP.Equal(wantIP) {
					t.Errorf("IP[%d] = %v, want %v", i, ips[i].IP, wantIP)
				}
			}
		})
	}
}

// ============================================================================
// parseJSONResponse Unit Tests - Error Cases
// ============================================================================

func TestParseJSONResponse_Errors(t *testing.T) {
	r := &DoHResolver{}

	tests := []struct {
		name    string
		body    []byte
		wantErr bool
	}{
		{
			name:    "Invalid JSON",
			body:    []byte(`{invalid json}`),
			wantErr: true,
		},
		{
			name:    "Empty object",
			body:    []byte(`{}`),
			wantErr: true, // No IP addresses found
		},
		{
			name:    "DNS error status",
			body:    []byte(`{"Status": 2, "Answer": []}`),
			wantErr: true, // Non-zero status
		},
		{
			name:    "Empty answers",
			body:    []byte(`{"Status": 0, "Answer": []}`),
			wantErr: true, // No IP addresses found
		},
		{
			name:    "No A/AAAA records",
			body:    []byte(`{"Status": 0, "Answer": [{"name": "example.com", "type": 5, "data": "target.com"}]}`),
			wantErr: true, // No IP addresses found
		},
		{
			name:    "Invalid IP in answer",
			body:    []byte(`{"Status": 0, "Answer": [{"name": "example.com", "type": 1, "data": "invalid-ip"}]}`),
			wantErr: true, // No valid IPs after parsing
		},
		{
			name:    "Valid A record",
			body:    []byte(`{"Status": 0, "Answer": [{"name": "example.com", "type": 1, "data": "8.8.8.8"}]}`),
			wantErr: false,
		},
		{
			name:    "Valid AAAA record",
			body:    []byte(`{"Status": 0, "Answer": [{"name": "example.com", "type": 28, "data": "2001:4860:4860::8888"}]}`),
			wantErr: false,
		},
		{
			name:    "NXDOMAIN status (3) with empty answers",
			body:    []byte(`{"Status": 3, "Answer": []}`),
			wantErr: true, // No IP addresses
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := r.parseJSONResponse(tt.body, "example.com")
			if (err != nil) != tt.wantErr {
				t.Errorf("parseJSONResponse() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && len(ips) == 0 {
				t.Error("Expected at least one IP address")
			}
		})
	}
}

// ============================================================================
// Provider Priority Tests
// ============================================================================

func TestDoHResolver_ProviderPriority(t *testing.T) {
	// Create custom providers with different priorities
	providers := []*dohProvider{
		{
			Name:     "primary",
			Template: "https://1.1.1.1/dns-query?name={name}&type=A",
			Priority: 1,
		},
		{
			Name:     "secondary",
			Template: "https://dns.google/resolve?name={name}&type=A",
			Priority: 2,
		},
	}

	resolver := NewDoHResolver(providers, 5*time.Minute)
	defer func() { _ = resolver.Close() }()

	// Verify providers are set
	if len(resolver.providers) != 2 {
		t.Errorf("Expected 2 providers, got %d", len(resolver.providers))
	}

	// Verify order
	if resolver.providers[0].Priority > resolver.providers[1].Priority {
		t.Error("Providers should be ordered by priority")
	}
}

// ============================================================================
// Provider Failover
// ============================================================================

// TestDoHResolver_HTTPTimeout was removed: identical to
// TestDoHResolver_ContextTimeout (same 1ns-ctx + expired-context assertion).
// TestDoHResolver_InvalidProviderTemplate and
// TestDoHResolver_CacheExpirationRaceCondition were removed: neither asserted
// anything (results discarded or demoted to t.Logf).

// TestDoHResolver_MultipleProvidersFailover verifies a failing first provider
// falls through to the next-priority provider. Replaces the former log-only
// version: both providers are local/deterministic, so the result is asserted.
func TestDoHResolver_MultipleProvidersFailover(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"failover.test","type":1,"data":"5.6.7.8"}]}`))
	}))
	defer server.Close()

	providers := []*dohProvider{
		{
			Name:     "invalid-first",
			Template: "http://[::1]:namedpipe", // unparseable - always fails
			Priority: 1,
		},
		{
			Name:     "valid-fallback",
			Template: server.URL + "/dns-query?name={name}&type=A",
			Priority: 2,
		},
	}

	resolver := NewDoHResolver(providers, 5*time.Minute)
	defer func() { _ = resolver.Close() }()

	ips, err := resolver.LookupIPAddr(context.Background(), "failover.test")
	if err != nil {
		t.Fatalf("failover lookup failed: %v", err)
	}
	if len(ips) == 0 || ips[0].IP.String() != "5.6.7.8" {
		t.Errorf("failover lookup = %v, want 5.6.7.8 from second provider", ips)
	}
}

// ============================================================================
// EXPIRED CACHE ENTRY EVICTION TESTS
// ============================================================================

func TestDoHResolver_EvictExpiredEntries(t *testing.T) {
	r := NewDoHResolver(nil, 5*time.Minute)
	defer func() { _ = r.Close() }()

	// Manually populate cache with expired and fresh entries
	now := time.Now()

	// Expired entries
	expired := []string{"expired1.com", "expired2.com", "expired3.com"}
	for _, host := range expired {
		r.cache.Store(host, &cacheEntry{
			IPs:     []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}},
			Expires: now.Add(-time.Hour), // expired 1 hour ago
		})
		r.cacheSize.Add(1)
	}

	// Fresh entries
	fresh := []string{"fresh1.com", "fresh2.com"}
	for _, host := range fresh {
		r.cache.Store(host, &cacheEntry{
			IPs:     []net.IPAddr{{IP: net.ParseIP("5.6.7.8")}},
			Expires: now.Add(time.Hour), // expires in 1 hour
		})
		r.cacheSize.Add(1)
	}

	// Run eviction
	r.evictExpiredEntries()

	// Verify expired entries are removed
	for _, host := range expired {
		if _, ok := r.cache.Load(host); ok {
			t.Errorf("expired entry %q should have been evicted", host)
		}
	}

	// Verify fresh entries remain
	for _, host := range fresh {
		if _, ok := r.cache.Load(host); !ok {
			t.Errorf("fresh entry %q should still exist", host)
		}
	}

	// Verify counter reflects only fresh entries
	if size := r.cacheLen(); size != int64(len(fresh)) {
		t.Errorf("expected cache size %d, got %d", len(fresh), size)
	}
}

func TestDoHResolver_CacheFullTriggersEviction(t *testing.T) {
	r := NewDoHResolver(nil, 100*time.Millisecond)
	defer func() { _ = r.Close() }()

	// Fill cache to max with entries that will expire quickly
	for i := 0; i < maxDoHCacheSize; i++ {
		host := fmt.Sprintf("host%d.com", i)
		r.cache.Store(host, &cacheEntry{
			IPs:     []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}},
			Expires: time.Now().Add(50 * time.Millisecond),
		})
		r.cacheSize.Add(1)
	}

	// Wait for entries to expire
	time.Sleep(150 * time.Millisecond)

	// Now cache is full of expired entries. Calling evictExpiredEntries
	// should clear them all
	r.evictExpiredEntries()

	if size := r.cacheLen(); size != 0 {
		t.Errorf("expected cache size 0 after all expired, got %d", size)
	}
}

// TestDoHResolver_EvictOldestEntry verifies that when the cache is full of fresh
// (unexpired) entries, evictOldestEntry removes the one closest to expiry — the
// admission path that prevents freshly resolved hosts from being silently dropped.
func TestDoHResolver_EvictOldestEntry(t *testing.T) {
	r := NewDoHResolver(nil, 5*time.Minute)
	defer func() { _ = r.Close() }()

	now := time.Now()

	// Populate cache with fresh entries at varying TTLs.
	entries := []struct {
		host   string
		offset time.Duration // expiry offset from now
	}{
		{"long1.com", 1 * time.Hour},
		{"mid.com", 30 * time.Minute},
		{"short.com", 5 * time.Minute}, // nearest expiry — should be evicted
		{"long2.com", 2 * time.Hour},
	}
	for _, e := range entries {
		r.cache.Store(e.host, &cacheEntry{
			IPs:     []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}},
			Expires: now.Add(e.offset),
		})
		r.cacheSize.Add(1)
	}

	r.evictOldestEntry()

	// The entry nearest to expiry (short.com) should be gone.
	if _, ok := r.cache.Load("short.com"); ok {
		t.Error("short.com (nearest expiry) should have been evicted")
	}

	// All other entries should remain.
	for _, e := range entries {
		if e.host == "short.com" {
			continue
		}
		if _, ok := r.cache.Load(e.host); !ok {
			t.Errorf("%s should still be cached", e.host)
		}
	}

	if size := r.cacheLen(); size != int64(len(entries)-1) {
		t.Errorf("cache size = %d, want %d", size, len(entries)-1)
	}
}

// TestDoHResolver_EvictOldestEntry_EmptyCache verifies evictOldestEntry is a
// safe no-op when the cache holds no entries.
func TestDoHResolver_EvictOldestEntry_EmptyCache(t *testing.T) {
	r := NewDoHResolver(nil, 5*time.Minute)
	defer func() { _ = r.Close() }()

	r.evictOldestEntry() // must not panic

	if size := r.cacheLen(); size != 0 {
		t.Errorf("expected cache size 0, got %d", size)
	}
}

// TestDoHResolver_LookupGoroutinePanicRecovered (SEC-003) verifies that a panic
// inside the concurrent A/AAAA lookup goroutines is recovered and converted into
// a lookup error instead of crashing the process. recover() does not cross
// goroutine boundaries, so without the per-goroutine safety net the nil-client
// dereference triggered here would terminate the whole test binary.
func TestDoHResolver_LookupGoroutinePanicRecovered(t *testing.T) {
	// Construct a resolver with a nil HTTP client. lookupRecordType builds a
	// valid request URL from the template, then dereferences r.client on Do(),
	// panicking inside the lookup goroutine.
	r := &DoHResolver{}
	provider := &dohProvider{
		Name:     "test",
		Template: "https://dns.example.test/resolve?name={name}&type={type}",
	}

	ips, err := r.lookupWithProvider(context.Background(), provider, "example.com")

	if err == nil {
		t.Fatal("expected panic-recovered error from lookupWithProvider, got nil")
	}
	if !strings.Contains(err.Error(), "panic recovered") {
		t.Errorf("expected error to mention 'panic recovered', got: %v", err)
	}
	if len(ips) != 0 {
		t.Errorf("expected no IPs on panic, got %d", len(ips))
	}
}

// TestDoH_dohMediaType verifies Content-Type media-type extraction strips
// parameters, trims whitespace, and lowercases.
func TestDoH_dohMediaType(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"application/dns-json", "application/dns-json"},
		{"application/json; charset=utf-8", "application/json"},
		{"  Application/dns-message ", "application/dns-message"},
		{"", ""},
		{"text/plain; charset=ascii", "text/plain"},
	}
	for _, tt := range tests {
		if got := dohMediaType(tt.in); got != tt.want {
			t.Errorf("dohMediaType(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestDoH_parseResponse_DispatchByContentType verifies the parser is selected by
// the response Content-Type (not provider name) and that a missing/unknown
// Content-Type falls back to a JSON-then-wire sniff.
func TestDoH_parseResponse_DispatchByContentType(t *testing.T) {
	jsonBody := []byte(`{"Status":0,"Answer":[{"name":"example.com","type":1,"data":"1.2.3.4"}]}`)
	wireBody := buildDNSWireResponse(0x1234, "example.com", []struct {
		recordType uint16
		ttl        uint32
		rdata      []byte
	}{{recordType: 1, ttl: 60, rdata: []byte{1, 2, 3, 4}}})

	r := &DoHResolver{}

	tests := []struct {
		name        string
		contentType string
		body        []byte
		wantIP      string
	}{
		{"json via application/dns-json", "application/dns-json", jsonBody, "1.2.3.4"},
		{"json via application/json", "application/json", jsonBody, "1.2.3.4"},
		{"json with charset param", "application/json; charset=utf-8", jsonBody, "1.2.3.4"},
		{"wire via application/dns-message", "application/dns-message", wireBody, "1.2.3.4"},
		{"wire via application/dns-wire", "application/dns-wire", wireBody, "1.2.3.4"},
		{"missing content-type sniffs json", "", jsonBody, "1.2.3.4"},
		{"unknown content-type sniffs json", "text/plain", jsonBody, "1.2.3.4"},
		{"missing content-type falls back to wire", "", wireBody, "1.2.3.4"},
		{"unknown content-type falls back to wire", "text/plain", wireBody, "1.2.3.4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := r.parseResponseBody(tt.body, tt.contentType, "example.com")
			if err != nil {
				t.Fatalf("parseResponseBody error: %v", err)
			}
			if len(ips) != 1 || ips[0].IP.String() != tt.wantIP {
				t.Errorf("got %v, want single IP %s", ips, tt.wantIP)
			}
		})
	}
}

// TestDoH_parseResponse_Boundaries covers the hardening branches of the
// body read: the response-size ceiling and mid-read transport errors
// (readDoHBody), plus the combined parser-failure error for an unknown
// Content-Type (parseResponseBody).
func TestDoH_parseResponse_Boundaries(t *testing.T) {
	r := &DoHResolver{}

	t.Run("body exceeding size limit is rejected", func(t *testing.T) {
		oversize := bytes.Repeat([]byte{0}, maxDoHResponseSize+1)
		resp := &http.Response{
			Header: http.Header{},
			Body:   io.NopCloser(bytes.NewReader(oversize)),
		}
		_, err := readDoHBody(resp)
		if err == nil {
			t.Fatal("expected size-limit error, got nil")
		}
		if !strings.Contains(err.Error(), "maximum size") {
			t.Errorf("error should mention the size limit, got: %v", err)
		}
	})

	t.Run("body read error is surfaced", func(t *testing.T) {
		resp := &http.Response{
			Header: http.Header{},
			Body:   io.NopCloser(errReader{errors.New("connection reset")}),
		}
		resp.Header.Set("Content-Type", "application/dns-json")
		_, err := readDoHBody(resp)
		if err == nil {
			t.Fatal("expected read error, got nil")
		}
		if !strings.Contains(err.Error(), "read response body") {
			t.Errorf("error should mention body read failure, got: %v", err)
		}
	})

	t.Run("unknown content-type with both parsers failing reports both", func(t *testing.T) {
		// Valid neither as JSON nor as DNS wire format.
		_, err := r.parseResponseBody([]byte("not-a-dns-response"), "application/octet-stream", "example.com")
		if err == nil {
			t.Fatal("expected combined parser error, got nil")
		}
		if !strings.Contains(err.Error(), "unknown DoH response format") ||
			!strings.Contains(err.Error(), "json:") || !strings.Contains(err.Error(), "wire:") {
			t.Errorf("error should report both parser failures, got: %v", err)
		}
	})
}

// errReader fails every Read with err, for exercising body-read error paths.
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// TestDoH_parseResponse_CloudflareJSONNotForcedToWire is a regression guard: a
// provider literally named "cloudflare" returning JSON (Content-Type
// application/dns-json) must be parsed as JSON. The old name-based switch forced
// cloudflare to wire format regardless of Content-Type, which would mis-parse a
// JSON response and break DoH.
func TestDoH_parseResponse_CloudflareJSONNotForcedToWire(t *testing.T) {
	jsonBody := []byte(`{"Status":0,"Answer":[{"name":"example.com","type":1,"data":"5.6.7.8"}]}`)
	r := &DoHResolver{}
	ips, err := r.parseResponseBody(jsonBody, "application/dns-json", "example.com")
	if err != nil {
		t.Fatalf("parseResponseBody error: %v", err)
	}
	if len(ips) != 1 || ips[0].IP.String() != "5.6.7.8" {
		t.Errorf("cloudflare-named JSON response mis-dispatched: got %v, want 5.6.7.8", ips)
	}
}

// ============================================================================
// Response Binding & RCODE Tests
// ============================================================================

// TestParseWireFormatResponse_RCODE verifies non-zero RCODEs surface as
// errors instead of masquerading as empty answers; NXDOMAIN (3) is tolerated
// to match the JSON parser semantics.
func TestParseWireFormatResponse_RCODE(t *testing.T) {
	r := &DoHResolver{}

	servfail := buildDNSWireResponse(0x0001, "example.com", []struct {
		recordType uint16
		ttl        uint32
		rdata      []byte
	}{
		{recordType: 1, ttl: 300, rdata: []byte{1, 2, 3, 4}},
	})
	servfail[3] |= 0x02 // SERVFAIL
	_, err := r.parseWireFormatResponse(servfail, "example.com")
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("expected SERVFAIL error, got %v", err)
	}

	nxdomain := buildDNSWireResponse(0x0001, "example.com", nil)
	nxdomain[3] |= 0x03 // NXDOMAIN — tolerated, surfaces as "no IP addresses"
	_, err = r.parseWireFormatResponse(nxdomain, "example.com")
	if err == nil || !strings.Contains(err.Error(), "no IP addresses") {
		t.Errorf("NXDOMAIN should fall through to no-IP error, got %v", err)
	}
}

// TestParseJSONResponse_NameBinding verifies a JSON response answering a
// different name than the one queried is rejected (cache-poisoning guard).
func TestParseJSONResponse_NameBinding(t *testing.T) {
	r := &DoHResolver{}

	foreign := []byte(`{"Status":0,"Answer":[{"name":"evil.example.net","type":1,"data":"8.8.8.8"}]}`)
	if _, err := r.parseJSONResponse(foreign, "example.com"); err == nil {
		t.Error("expected error when JSON response answers a different host")
	}

	matching := []byte(`{"Status":0,"Answer":[{"name":"Example.COM.","type":1,"data":"8.8.8.8"}]}`)
	if _, err := r.parseJSONResponse(matching, "example.com"); err != nil {
		t.Errorf("case-insensitive/trailing-dot host match should pass: %v", err)
	}
}

// TestLookupDedup_WaiterHonorsContext verifies a waiter whose context is
// canceled while a lookup is in flight returns promptly instead of blocking
// behind the leader's provider queries.
func TestLookupDedup_WaiterHonorsContext(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release // block the leader's provider query
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"test.local","type":1,"data":"1.2.3.4"}]}`))
	}))
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	provider := &dohProvider{
		Name:     "slow",
		Template: server.URL + "/dns-query?name={name}&type=A",
		Priority: 1,
	}
	resolver := NewDoHResolver([]*dohProvider{provider}, 5*time.Minute)
	defer func() { _ = resolver.Close() }()

	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		_, _ = resolver.LookupIPAddr(context.Background(), "test.local")
	}()

	// Give the leader time to register the in-flight call.
	time.Sleep(50 * time.Millisecond)

	waiterCtx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err := resolver.LookupIPAddr(waiterCtx, "test.local")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("waiter blocked %v behind leader; cancellation should be prompt", elapsed)
	}

	// Unblock the leader's provider query before joining it — otherwise the
	// leader stalls until its HTTP timeout (~10s offline) and slows the suite.
	close(release)
	<-leaderDone
}

// TestDefaultDoHProviders verifies the built-in provider list is well-formed.
// (Moved from doh_test.go when that integration-tagged file was retired.)
func TestDefaultDoHProviders(t *testing.T) {
	providers := defaultDoHProviders()

	if len(providers) == 0 {
		t.Fatal("defaultDoHProviders() returned empty list")
	}

	for _, p := range providers {
		if p.Name == "" {
			t.Error("Provider has empty Name")
		}
		if p.Template == "" {
			t.Error("Provider has empty Template")
		}
	}
}

// TestRcodeName pins the RCODE-to-mnemonic table used in resolution error
// messages (RFC 1035 / RFC 8914 names; everything else reads UNKNOWN).
func TestRcodeName(t *testing.T) {
	tests := []struct {
		rcode byte
		want  string
	}{
		{0, "UNKNOWN"}, // NOERROR is never rendered as an error
		{1, "FORMERR"},
		{2, "SERVFAIL"},
		{3, "UNKNOWN"}, // NXDOMAIN handled elsewhere
		{4, "NOTIMP"},
		{5, "REFUSED"},
		{9, "UNKNOWN"},
	}
	for _, tt := range tests {
		if got := rcodeName(tt.rcode); got != tt.want {
			t.Errorf("rcodeName(%d) = %q, want %q", tt.rcode, got, tt.want)
		}
	}
}

// TestLookupIPAddr_IPLiteralFastPath pins the IP-literal fast path: an IP
// address host must resolve locally without touching any DoH provider. The
// cancelled context proves zero network involvement — the provider path would
// fail immediately on ctx.Err(), and without the fast path it would be the
// only outcome. Matches net.DefaultResolver semantics for IP literals.
func TestLookupIPAddr_IPLiteralFastPath(t *testing.T) {
	resolver := NewDoHResolver(nil, time.Minute)
	t.Cleanup(func() { _ = resolver.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // any provider round-trip must fail; only the fast path can succeed

	tests := []struct {
		host string
		want string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"192.0.2.1", "192.0.2.1"},
		{"::1", "::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"::ffff:192.0.2.1", "192.0.2.1"}, // IPv4-mapped collapses via String()
	}
	for _, tt := range tests {
		ips, err := resolver.LookupIPAddr(ctx, tt.host)
		if err != nil {
			t.Errorf("LookupIPAddr(%q) error: %v", tt.host, err)
			continue
		}
		if len(ips) != 1 {
			t.Errorf("LookupIPAddr(%q) returned %d IPs, want 1", tt.host, len(ips))
			continue
		}
		if got := ips[0].IP.String(); got != tt.want {
			t.Errorf("LookupIPAddr(%q) = %s, want %s", tt.host, got, tt.want)
		}
	}

	// A non-IP host on the cancelled context must NOT take the fast path.
	if _, err := resolver.LookupIPAddr(ctx, "example.com"); err == nil {
		t.Error("LookupIPAddr(example.com) with cancelled ctx unexpectedly succeeded")
	}
}

// TestFallbackLookup directly exercises fallbackLookup (doh.go), the
// system-resolver fallback behind the DoH providers. It was previously covered
// only indirectly via lookupViaProviders. The subtests pin: the success path
// through the system resolver, the nil-context guard, the deadline-less
// context branch (the 10s fallbackLookupTimeout cap is applied there — the
// branch is driven, but actually waiting out the 10s cap is impractical in a
// unit test, so the timeout firing itself is untested), and both error paths
// joining the DoH lastErr via errors.Join.
func TestFallbackLookup(t *testing.T) {
	dohErr := errors.New("all DoH providers failed")

	t.Run("system resolver success (no deadline branch)", func(t *testing.T) {
		resolver := NewDoHResolver(nil, time.Minute)
		t.Cleanup(func() { _ = resolver.Close() })

		// Deadline-less context exercises the timeout-cap wrapping branch;
		// the loopback lookup itself returns immediately.
		ips, err := resolver.fallbackLookup(context.Background(), "localhost", nil)
		if err != nil {
			t.Fatalf("fallbackLookup(localhost): %v", err)
		}
		if len(ips) == 0 {
			t.Fatal("fallbackLookup(localhost) returned no IPs")
		}
		sawLoopback := false
		for _, ip := range ips {
			if ip.IP.IsLoopback() {
				sawLoopback = true
			}
		}
		if !sawLoopback {
			t.Errorf("localhost resolved to %v, want at least one loopback IP", ips)
		}
	})

	t.Run("nil context does not panic", func(t *testing.T) {
		resolver := NewDoHResolver(nil, time.Minute)
		t.Cleanup(func() { _ = resolver.Close() })

		// A nil ctx must fall back to context.Background(); use a host that
		// resolves locally so the outcome is deterministic offline.
		ips, err := resolver.fallbackLookup(nil, "localhost", nil) //nolint:staticcheck // nil ctx is the branch under test
		if err != nil {
			t.Fatalf("fallbackLookup(nil, localhost): %v", err)
		}
		if len(ips) == 0 {
			t.Error("fallbackLookup(nil, localhost) returned no IPs")
		}
	})

	t.Run("failure joins DoH and system errors", func(t *testing.T) {
		resolver := NewDoHResolver(nil, time.Minute)
		t.Cleanup(func() { _ = resolver.Close() })

		// The .invalid TLD is reserved for guaranteed resolver failure
		// (RFC 6761); a short deadline keeps the test snappy either way.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Skip when the environment's resolver answers reserved names — a
		// fake-ip DNS (VPN/TUN stacks assign synthetic IPs to NXDOMAIN
		// names) makes the "system lookup also failed" premise untestable.
		if ips, err := net.DefaultResolver.LookupIPAddr(ctx, "this-host-does-not-exist-xyz123.invalid"); err == nil && len(ips) > 0 {
			t.Skipf("environment resolver answers reserved names (%v); fake-ip DNS active", ips)
		}

		_, err := resolver.fallbackLookup(ctx, "this-host-does-not-exist-xyz123.invalid", dohErr)
		if err == nil {
			t.Fatal("expected error for unresolvable host, got nil")
		}
		if !strings.Contains(err.Error(), "DoH and system lookup both failed") {
			t.Errorf("error %q should mention the combined failure", err.Error())
		}
		if !errors.Is(err, dohErr) {
			t.Errorf("error %q should wrap the DoH lastErr via errors.Join", err.Error())
		}
	})

	t.Run("existing deadline honored without re-wrap", func(t *testing.T) {
		resolver := NewDoHResolver(nil, time.Minute)
		t.Cleanup(func() { _ = resolver.Close() })

		// Pre-cancelled context WITH a deadline: skips the timeout re-wrap
		// branch and fails fast inside the system resolver.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		cancel()

		_, err := resolver.fallbackLookup(ctx, "example.com", dohErr)
		if err == nil {
			t.Fatal("expected error with cancelled context, got nil")
		}
		if !errors.Is(err, dohErr) {
			t.Errorf("error %q should wrap the DoH lastErr", err.Error())
		}
	})
}

// TestLookupDedup_WaiterRetriesAfterLeaderCancel pins the singleflight
// cancellation-isolation fix: a leader cancelled mid-flight used to publish
// context.Canceled to every waiter, failing lookups whose own contexts were
// healthy (the connection pool does not retry DoH failures, so one cancelled
// request cascaded into unrelated concurrent lookups of the same host).
// Healthy waiters now re-enter once as a fresh leader.
func TestLookupDedup_WaiterRetriesAfterLeaderCancel(t *testing.T) {
	release := make(chan struct{})
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Leader round (A + AAAA = 2 requests): block until released. The
		// leader's context is cancelled while these are in flight, so they
		// fail with context.Canceled client-side regardless of the response.
		if atomic.AddInt32(&hits, 1) <= 2 {
			<-release
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"retry.test","type":1,"data":"9.9.9.9"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, time.Minute) // long TTL: nothing is cached from the failed leader round
	defer func() { _ = resolver.Close() }()

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, err := resolver.LookupIPAddr(leaderCtx, "retry.test")
		leaderDone <- err
	}()

	// Wait until the leader is mid-flight (its provider requests entered the
	// handler), then attach waiters while the call is still inflight.
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&hits) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	const waiters = 3
	waiterDone := make(chan error, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			_, err := resolver.LookupIPAddr(context.Background(), "retry.test")
			waiterDone <- err
		}()
	}
	time.Sleep(50 * time.Millisecond) // let the waiters attach to the inflight call
	close(release)                    // unblock the server (too late for the cancelled leader)
	cancelLeader()

	if err := <-leaderDone; err == nil {
		t.Fatal("leader lookup unexpectedly succeeded after cancellation")
	}
	for i := 0; i < waiters; i++ {
		if err := <-waiterDone; err != nil {
			t.Errorf("healthy waiter failed after leader cancellation: %v", err)
		}
	}
}

// TestLookupDedup_WaiterRetriesAfterLeaderDeadline is the DeadlineExceeded
// sibling of TestLookupDedup_WaiterRetriesAfterLeaderCancel: a leader whose
// CALLER's deadline expired published context.DeadlineExceeded to every
// waiter, and only context.Canceled retriggered the healthy-waiter retry —
// so one short-budgeted request cascaded into unrelated concurrent lookups
// of the same host while the pool (which never retries DoH failures)
// failed them outright.
func TestLookupDedup_WaiterRetriesAfterLeaderDeadline(t *testing.T) {
	release := make(chan struct{})
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Leader round (A + AAAA = 2 requests): block until released; the
		// leader's own deadline fires client-side while these are in flight.
		if atomic.AddInt32(&hits, 1) <= 2 {
			<-release
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"retry.test","type":1,"data":"9.9.9.9"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, time.Minute)
	defer func() { _ = resolver.Close() }()

	leaderCtx, cancelLeader := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelLeader()
	leaderDone := make(chan error, 1)
	go func() {
		_, err := resolver.LookupIPAddr(leaderCtx, "retry.test")
		leaderDone <- err
	}()

	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&hits) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	const waiters = 3
	waiterDone := make(chan error, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			_, err := resolver.LookupIPAddr(context.Background(), "retry.test")
			waiterDone <- err
		}()
	}
	time.Sleep(50 * time.Millisecond) // let the waiters attach to the inflight call
	defer close(release)              // unblock the server for any later round

	if err := <-leaderDone; err == nil {
		t.Fatal("leader lookup unexpectedly succeeded after its deadline")
	}
	for i := 0; i < waiters; i++ {
		if err := <-waiterDone; err != nil {
			t.Errorf("healthy waiter failed after leader deadline: %v", err)
		}
	}
}

// TestLookupViaProviders_ReservesFallbackBudget pins the provider-stage budget
// reservation: with a caller deadline and a hung DoH provider, the provider
// stage used to consume the ENTIRE budget (each sequential provider bounded
// only by its own 5s HTTP timeout), handing the system-resolver fallback an
// already-expired context — the fallback failed instantly in exactly the
// degraded-network case it exists for. The reserved slice must let the
// fallback run with live time and succeed.
func TestLookupViaProviders_ReservesFallbackBudget(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release // hang every provider request until the test ends
	}))
	// Defer order matters: release must close BEFORE server.Close() — the
	// latter blocks until outstanding handlers return, and they are parked
	// on release (this exact inversion, cleanup-vs-defer, hung the suite for
	// the whole 10m budget).
	defer server.Close()
	defer close(release)

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "hang", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, time.Minute)
	defer func() { _ = resolver.Close() }()

	// 4.5s deadline with a 3s reserve: the provider stage gets ~1.5s, the
	// fallback the rest. "localhost" needs no network for the system resolver.
	ctx, cancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
	defer cancel()

	start := time.Now()
	ips, err := resolver.lookupViaProviders(ctx, "localhost")
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("fallback should have resolved localhost within the reserved budget, got: %v", err)
	}
	if len(ips) == 0 {
		t.Fatal("fallback resolved no addresses for localhost")
	}
	if elapsed >= 4*time.Second {
		t.Errorf("lookup took %v; the provider stage appears to have consumed the fallback's budget", elapsed)
	}
}

// ============================================================================
// CACHE INVARIANT & RESOURCE PINS
// (from the former clearcache_invariant_test.go and resource_leak_test.go)
// ============================================================================

// TestDoHResolver_ClearCacheCounterInvariant pins the counter-pairing
// invariant after the recount removal: every cacheSize mutation is paired
// with exactly one successful map mutation, so after all mutators quiesce the
// counter must equal the true map size. The removed "reconcile" Store could
// overwrite the accurate value with a count taken while concurrent
// evictions were still decrementing — permanently over-counting the cache
// (at maxDoHCacheSize every admission then took the evict path, churning
// fresh entries).
func TestDoHResolver_ClearCacheCounterInvariant(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"x.test","type":1,"data":"9.9.9.9"}]}`))
	}))
	defer server.Close()

	// Tiny TTL keeps the read-path expiry deletions firing throughout, so
	// ClearCache's scan genuinely interleaves with decrements.
	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, 2*time.Millisecond)
	defer func() { _ = resolver.Close() }()
	ctx := context.Background()

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				_, _ = resolver.LookupIPAddr(ctx, fmt.Sprintf("host%d.test", (w+i)%8))
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			resolver.ClearCache()
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()

	// Quiesced: counter must equal the true map size.
	count := int64(0)
	resolver.cache.Range(func(_, _ any) bool { count++; return true })
	if got := resolver.cacheSize.Load(); got != count {
		t.Errorf("cacheSize = %d, want %d (true map size) after quiesce", got, count)
	}
}

// TestDoHBodyDrain verifies that the DoH resolver drains the response body even
// on error/invalid responses, allowing the HTTP transport to reuse connections.
// This exercises the fix for the body-drain connection-leak issue across two
// failure modes: HTTP error status and malformed JSON body.
func TestDoHBodyDrain(t *testing.T) {
	tests := []struct {
		name             string
		firstStatus      int
		firstBody        string
		firstContentType string
	}{
		{
			name:             "HTTP 500 drains body for connection reuse",
			firstStatus:      http.StatusInternalServerError,
			firstBody:        "internal server error",
			firstContentType: "",
		},
		{
			name:             "invalid JSON drains body for connection reuse",
			firstStatus:      http.StatusOK,
			firstBody:        "not valid json at all",
			firstContentType: "application/dns-json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requestCount atomic.Int32
			firstRequest := atomic.Bool{}
			firstRequest.Store(true)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestCount.Add(1)

				if firstRequest.Load() {
					firstRequest.Store(false)
					if tt.firstContentType != "" {
						w.Header().Set("Content-Type", tt.firstContentType)
					}
					w.WriteHeader(tt.firstStatus)
					_, _ = w.Write([]byte(tt.firstBody)) // best-effort test response
					return
				}

				// Valid JSON response on second request
				w.Header().Set("Content-Type", "application/dns-json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"test.local","type":1,"data":"1.2.3.4"}]}`)) // best-effort test response
			}))
			defer server.Close()

			provider := &dohProvider{
				Name:     "test",
				Template: server.URL + "/dns-query?name={name}&type=A",
				Priority: 1,
			}

			resolver := NewDoHResolver([]*dohProvider{provider}, 5*time.Minute)
			defer func() { _ = resolver.Close() }()

			// First request fails (error status or invalid JSON) → body must be drained.
			_, _ = resolver.LookupIPAddr(context.Background(), "test.local")

			// Second request should reach the server again and get a valid response.
			ips, err := resolver.LookupIPAddr(context.Background(), "test.local")
			if err != nil {
				t.Fatalf("Second request should succeed: %v", err)
			}
			if len(ips) == 0 {
				t.Fatal("Expected at least one IP address")
			}

			if requestCount.Load() < 2 {
				t.Errorf("Expected at least 2 server requests, got %d", requestCount.Load())
			}
		})
	}
}

// ============================================================================
// RESPONSE-BINDING RULES (merged from the former doh_binding_test.go)
// ============================================================================
//
// The BINDING rule under test: every answer record must resolve the queried
// name, its punycode rendering, or a CNAME chain target reached from those.
// Records answering anything else are rejected instead of cached under this
// host. These tests complement the full-suite wire fixtures (whose owner
// names all point at the question name via compression pointers).

// encodeBindingName renders name in DNS wire form: length-prefixed labels
// plus the root terminator.
func encodeBindingName(name string) []byte {
	var out []byte
	for label := range strings.SplitSeq(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0x00)
}

// bindingWireAnswer is one answer record for buildBindingWireResponse.
type bindingWireAnswer struct {
	name string // owner name
	typ  uint16
	// rdata is the record-specific data: 4/16 raw IP bytes for A/AAAA,
	// an encoded DNS name for CNAME.
	rdata []byte
	// rawName overrides name with pre-encoded owner-name bytes (used to
	// craft shapes encodeBindingName cannot express, e.g. reserved label
	// lengths).
	rawName []byte
}

func buildBindingWireResponse(qname string, answers []bindingWireAnswer) []byte {
	var buf []byte
	// Header: ID 0, standard response flags, QD=1, AN=len(answers).
	buf = append(buf, 0x00, 0x00, 0x81, 0x80, 0x00, 0x01,
		byte(len(answers)>>8), byte(len(answers)), 0x00, 0x00, 0x00, 0x00)
	// Question: qname, QTYPE=A, QCLASS=IN.
	buf = append(buf, encodeBindingName(qname)...)
	buf = append(buf, 0x00, 0x01, 0x00, 0x01)
	for _, a := range answers {
		if a.rawName != nil {
			buf = append(buf, a.rawName...)
		} else {
			buf = append(buf, encodeBindingName(a.name)...)
		}
		buf = append(buf, byte(a.typ>>8), byte(a.typ), 0x00, 0x01, // TYPE, CLASS=IN
			0x00, 0x00, 0x0e, 0x10) // TTL=3600
		buf = append(buf, byte(len(a.rdata)>>8), byte(len(a.rdata)))
		buf = append(buf, a.rdata...)
	}
	return buf
}

func TestParseJSONResponse_BindingRules(t *testing.T) {
	r := NewDoHResolver(nil, time.Minute)
	defer func() { _ = r.Close() }()

	tests := []struct {
		name    string
		body    string
		host    string
		wantIP  string
		wantErr string // substring of the expected error; "" = success
	}{
		{"single A", `{"Status":0,"Answer":[{"name":"host.test","type":1,"data":"1.2.3.4"}]}`,
			"host.test", "1.2.3.4", ""},
		{"injected foreign A rejected",
			`{"Status":0,"Answer":[{"name":"host.test","type":1,"data":"1.2.3.4"},{"name":"evil.test","type":1,"data":"9.9.9.9"}]}`,
			"host.test", "", "evil.test"},
		{"CNAME chain followed",
			`{"Status":0,"Answer":[{"name":"host.test","type":5,"data":"alias.test"},{"name":"alias.test","type":1,"data":"5.5.5.5"}]}`,
			"host.test", "5.5.5.5", ""},
		{"injected record after CNAME rejected",
			`{"Status":0,"Answer":[{"name":"host.test","type":5,"data":"alias.test"},{"name":"evil.test","type":1,"data":"9.9.9.9"}]}`,
			"host.test", "", "evil.test"},
		{"case-insensitive binding",
			`{"Status":0,"Answer":[{"name":"HOST.TEST","type":1,"data":"1.2.3.4"}]}`,
			"host.test", "1.2.3.4", ""},
		{"trailing dot tolerated",
			`{"Status":0,"Answer":[{"name":"host.test.","type":1,"data":"1.2.3.4"}]}`,
			"host.test", "1.2.3.4", ""},
		// A provider may render the answer's name as the queried UTF-8 form
		// or as its punycode (DNS names are ASCII on the wire); both bind.
		{"IDN punycode answer accepted",
			`{"Status":0,"Answer":[{"name":"xn--bcher-kva.example","type":1,"data":"6.6.6.6"}]}`,
			"bücher.example", "6.6.6.6", ""},
		{"IDN UTF-8 answer accepted",
			`{"Status":0,"Answer":[{"name":"bücher.example","type":1,"data":"6.6.6.6"}]}`,
			"bücher.example", "6.6.6.6", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := r.parseJSONResponse([]byte(tt.body), tt.host)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseJSONResponse(%q, %q) error = %v, want contains %q", tt.body, tt.host, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseJSONResponse(%q, %q) unexpected error: %v", tt.body, tt.host, err)
			}
			if len(ips) == 0 || ips[0].IP.String() != tt.wantIP {
				t.Fatalf("parseJSONResponse(%q, %q) = %v, want %s", tt.body, tt.host, ips, tt.wantIP)
			}
		})
	}
}

func TestParseWireFormatResponse_BindingRules(t *testing.T) {
	r := &DoHResolver{}

	tests := []struct {
		name    string
		qname   string
		answers []bindingWireAnswer
		wantIP  string
		wantErr string
	}{
		{"single A", "host.test",
			[]bindingWireAnswer{{name: "host.test", typ: 1, rdata: []byte{1, 2, 3, 4}}},
			"1.2.3.4", ""},
		{"foreign answer rejected", "host.test",
			[]bindingWireAnswer{
				{name: "host.test", typ: 1, rdata: []byte{1, 2, 3, 4}},
				{name: "evil.test", typ: 1, rdata: []byte{9, 9, 9, 9}},
			},
			"", "evil.test"},
		{"CNAME chain followed", "host.test",
			[]bindingWireAnswer{
				{name: "host.test", typ: 5, rdata: encodeBindingName("alias.test")},
				{name: "alias.test", typ: 1, rdata: []byte{5, 5, 5, 5}},
			},
			"5.5.5.5", ""},
		{"injected record after CNAME rejected", "host.test",
			[]bindingWireAnswer{
				{name: "host.test", typ: 5, rdata: encodeBindingName("alias.test")},
				{name: "evil.test", typ: 1, rdata: []byte{9, 9, 9, 9}},
			},
			"", "evil.test"},
		{"reserved label length in owner name rejected", "host.test",
			[]bindingWireAnswer{
				// Owner name: first label declares 100 bytes (0x40-0xBF reserved).
				{rawName: append(append([]byte{100}, make([]byte, 100)...), 0x00),
					typ: 1, rdata: []byte{1, 2, 3, 4}},
			},
			"", "malformed answer name"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := buildBindingWireResponse(tt.qname, tt.answers)
			ips, err := r.parseWireFormatResponse(body, tt.qname)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseWireFormatResponse error = %v, want contains %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseWireFormatResponse unexpected error: %v", err)
			}
			if len(ips) == 0 || ips[0].IP.String() != tt.wantIP {
				t.Fatalf("parseWireFormatResponse = %v, want %s", ips, tt.wantIP)
			}
		})
	}
}

// TestParseDomain_ReservedLabelLength pins the RFC 1035 §4.1.4 boundary:
// label lengths 64..191 are reserved and must fail the parse, while the
// largest legal label (63 bytes) still parses.
func TestParseDomain_ReservedLabelLength(t *testing.T) {
	bad := append([]byte{100}, make([]byte, 100)...)
	bad = append(bad, 0x00)
	if _, _, err := parseDomain(bad, 0, 0); err == nil || !strings.Contains(err.Error(), "reserved label length") {
		t.Fatalf("parseDomain(100-byte label) error = %v, want reserved label length", err)
	}

	ok := append([]byte{63}, []byte(strings.Repeat("a", 63))...)
	ok = append(ok, 0x00)
	name, _, err := parseDomain(ok, 0, 0)
	if err != nil || name != strings.Repeat("a", 63) {
		t.Fatalf("parseDomain(63-byte label) = %q, %v; want the label back, nil", name, err)
	}
}

// TestLookupRecordType_BadTemplate pins m-15: a provider template without
// exactly one {name} placeholder fails as a clear provider error instead of
// silently building a wrong request URL. The provider must come through
// NewDoHResolver — that constructor's pre-split pass is what flags it.
func TestLookupRecordType_BadTemplate(t *testing.T) {
	for _, tmpl := range []string{
		"https://dns.invalid/resolve",                    // missing {name}
		"https://d.invalid/resolve?name={name}&n={name}", // second {name}
	} {
		r := NewDoHResolver([]*dohProvider{{Name: "broken", Template: tmpl}}, time.Minute)
		_, err := r.lookupRecordType(context.Background(), r.providers[0], "host.test", "host.test", "A")
		if err == nil || !strings.Contains(err.Error(), "{name}") {
			t.Fatalf("lookupRecordType(%q) error = %v, want a {name} placeholder error", tmpl, err)
		}
		_ = r.Close()
	}
}

// TestDoHResolver_BadTemplateProviderFailsOver pins that a bad-template
// provider fails over to the next provider and the good provider receives
// the host in its name= parameter.
func TestDoHResolver_BadTemplateProviderFailsOver(t *testing.T) {
	// gotName is written by the server's handler goroutine and read by this
	// one — serialize through a mutex so the race detector stays quiet.
	var (
		nameMu  sync.Mutex
		gotName string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nameMu.Lock()
		gotName = r.URL.Query().Get("name")
		nameMu.Unlock()
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"template.test","type":1,"data":"6.6.7.8"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "broken", Template: "https://dns.example/resolve", Priority: 1}, // no {name}
		{Name: "good", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 2},
	}, time.Minute)
	defer func() { _ = resolver.Close() }()

	ips, err := resolver.LookupIPAddr(context.Background(), "template.test")
	if err != nil {
		t.Fatalf("LookupIPAddr failed: %v", err)
	}
	if len(ips) == 0 || ips[0].IP.String() != "6.6.7.8" {
		t.Fatalf("LookupIPAddr = %v, want 6.6.7.8 from the second provider", ips)
	}
	nameMu.Lock()
	recorded := gotName
	nameMu.Unlock()
	if recorded != "template.test" {
		t.Fatalf("provider received name=%q, want template.test", recorded)
	}
}

// TestLookupRecordType_IDNBindingUsesRawHost pins the C-1 fix end to end:
// the binding check compares the answer name against the RAW host (and its
// punycode form), never the QueryEscape'd URL-construction form — which for
// an IDN host is percent-encoded and could never match.
func TestLookupRecordType_IDNBindingUsesRawHost(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"xn--bcher-kva.example","type":1,"data":"9.9.9.8"}]}`))
	}))
	defer server.Close()

	resolver := NewDoHResolver([]*dohProvider{
		{Name: "local", Template: server.URL + "/dns-query?name={name}&type=A", Priority: 1},
	}, time.Minute)
	defer func() { _ = resolver.Close() }()

	host := "bücher.example"
	ips, err := resolver.lookupRecordType(context.Background(),
		resolver.providers[0], url.QueryEscape(host), host, "A")
	if err != nil {
		t.Fatalf("lookupRecordType(IDN host) unexpected error: %v", err)
	}
	if len(ips) == 0 || ips[0].IP.String() != "9.9.9.8" {
		t.Fatalf("lookupRecordType(IDN host) = %v, want 9.9.9.8", ips)
	}
}

// ============================================================================
// FAIL-CLOSED & FALLBACK WARNING (ConnectionConfig.DoHFailClosed)
// ============================================================================

// failingProviders returns providers that fail without any network access:
// their templates have non-numeric ports, so URL building fails fast per
// provider and the loop falls through with every provider erroring.
func failingProviders() []*dohProvider {
	return []*dohProvider{
		{Name: "bad-1", Template: "http://[::1]:namedpipe", Priority: 1},
		{Name: "bad-2", Template: "http://[::1]:namedpipe-2", Priority: 2},
	}
}

// TestDoHResolver_FailClosedReturnsProviderErrors pins the DoHFailClosed
// semantics: with every provider failing and fail-closed armed, the lookup
// returns the providers' joined errors and never consults the system resolver.
func TestDoHResolver_FailClosedReturnsProviderErrors(t *testing.T) {
	resolver := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = resolver.Close() }()
	resolver.SetFailClosed(true)
	if !resolver.FailClosed() {
		t.Fatal("FailClosed() = false after SetFailClosed(true)")
	}

	_, err := resolver.LookupIPAddr(context.Background(), "failclosed.test")
	if err == nil {
		t.Fatal("expected an error when every provider fails under fail-closed")
	}
	if !strings.Contains(err.Error(), "fail-closed") {
		t.Errorf("error should identify the fail-closed decision, got: %v", err)
	}
	if strings.Contains(err.Error(), "DoH and system lookup both failed") {
		t.Errorf("fail-closed must not consult the system resolver, got: %v", err)
	}
}

// TestDoHResolver_FailClosedKeepsCacheAndIPLiteral pins that fail-closed only
// governs the provider-exhausted branch: IP literals (fast path) and seeded
// cache hits resolve as usual.
func TestDoHResolver_FailClosedKeepsCacheAndIPLiteral(t *testing.T) {
	resolver := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = resolver.Close() }()
	resolver.SetFailClosed(true)

	ips, err := resolver.LookupIPAddr(context.Background(), "127.0.0.1")
	if err != nil || len(ips) != 1 || ips[0].IP.String() != "127.0.0.1" {
		t.Errorf("IP literal under fail-closed = %v, %v; want the fast-path literal", ips, err)
	}

	resolver.cache.Store("cached.test", &cacheEntry{
		IPs:     []net.IPAddr{{IP: net.ParseIP("9.9.9.9")}},
		Expires: time.Now().Add(time.Hour),
	})
	resolver.cacheSize.Add(1)

	ips, err = resolver.LookupIPAddr(context.Background(), "cached.test")
	if err != nil || len(ips) != 1 || ips[0].IP.String() != "9.9.9.9" {
		t.Errorf("cached host under fail-closed = %v, %v; want the seeded entry", ips, err)
	}
}

// TestDoHResolver_FailClosedNilErrsSentinel covers the provider loop exiting
// without issuing any query (pre-cancelled context): errs is nil, so the
// fail-closed wrap must insert its own sentinel instead of %w-ing a nil error.
func TestDoHResolver_FailClosedNilErrsSentinel(t *testing.T) {
	resolver := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = resolver.Close() }()
	resolver.SetFailClosed(true)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := resolver.LookupIPAddr(ctx, "example.com")
	if err == nil {
		t.Fatal("expected an error on a cancelled context under fail-closed")
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Errorf("nil provider errors must not reach the format verb, got: %v", err)
	}
	if !strings.Contains(err.Error(), "no provider was queried") {
		t.Errorf("no-query exit should carry the inserted sentinel, got: %v", err)
	}
}

// TestDoHResolver_FallbackWarnsExactlyOnce pins the degradation notice: the
// default (non-fail-closed) path warns exactly once per resolver, across
// multiple failing hosts.
func TestDoHResolver_FallbackWarnsExactlyOnce(t *testing.T) {
	resolver := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = resolver.Close() }()

	var buf bytes.Buffer
	resolver.SetFallbackWarnWriter(&buf)

	for _, host := range []string{"warn1.test", "warn2.test"} {
		// Both hosts fail end-to-end; the warning is the observable.
		_, _ = resolver.LookupIPAddr(context.Background(), host)
	}
	if got := strings.Count(buf.String(), "falling back to the system resolver"); got != 1 {
		t.Errorf("warning count = %d, want exactly 1; buffer: %q", got, buf.String())
	}
	if !strings.Contains(buf.String(), "DoHFailClosed") {
		t.Errorf("warning should point at the fail-closed knob, got %q", buf.String())
	}
}

// TestDoHResolver_WarnWriterInjection pins per-resolver writer isolation and
// the nil-restore default.
func TestDoHResolver_WarnWriterInjection(t *testing.T) {
	buf1 := &bytes.Buffer{}
	buf2 := &bytes.Buffer{}
	r1 := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = r1.Close() }()
	r2 := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = r2.Close() }()
	r1.SetFallbackWarnWriter(buf1)
	r2.SetFallbackWarnWriter(buf2)

	_, _ = r1.LookupIPAddr(context.Background(), "isolated1.test")
	_, _ = r2.LookupIPAddr(context.Background(), "isolated2.test")

	if n := strings.Count(buf1.String(), "falling back"); n != 1 {
		t.Errorf("resolver 1 warning count = %d, want 1", n)
	}
	if n := strings.Count(buf2.String(), "falling back"); n != 1 {
		t.Errorf("resolver 2 warning count = %d, want 1 (writers are per-resolver)", n)
	}

	// nil restores os.Stderr without panicking; the Once stays consumed.
	r1.SetFallbackWarnWriter(nil)
	_, _ = r1.LookupIPAddr(context.Background(), "isolated1-again.test")
	if n := strings.Count(buf1.String(), "falling back"); n != 1 {
		t.Errorf("warning must stay once-per-resolver after restore, got %d", n)
	}
}

// TestDoHResolver_FailClosedRace hammers SetFailClosed against lookups under
// -race: the flag is read atomically, so flips never race the fallback branch.
func TestDoHResolver_FailClosedRace(t *testing.T) {
	resolver := NewDoHResolver(failingProviders(), time.Minute)
	defer func() { _ = resolver.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < 50; i++ {
			resolver.SetFailClosed(i%2 == 0)
		}
	})
	wg.Go(func() {
		for i := 0; i < 20; i++ {
			_, _ = resolver.LookupIPAddr(context.Background(), "race.test")
		}
	})
	wg.Wait()
}
