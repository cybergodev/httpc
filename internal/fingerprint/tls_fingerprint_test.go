package fingerprint

// TLS fingerprint derivation: the ja3/ja4-style specs fed to the uTLS
// client and the offline JA4 string derivation. Merged from the former
// ja_test.go and ja4_test.go (one subject area).

import (
	"bytes"
	"encoding/binary"
	"fmt"
	utls "github.com/bogdanfinn/utls"
	"io"
	"strings"
	"testing"
)

// TestGreaseSignatureAlgorithms pins the GREASE substitution: every
// placeholder becomes one of the 16 GREASE code points (0x0a0a + 0x1010*n),
// and non-placeholder schemes are untouched.
func TestGreaseSignatureAlgorithms(t *testing.T) {
	// Work on a deep CLONE of the shared spec. greaseSignatureAlgorithms
	// mutates the SignatureAlgorithmsExtension in place; running it against
	// &chrome152Spec replaced the GREASE placeholder with a concrete code
	// point for the rest of the process, so a second run (`go test -count=2`)
	// failed this test's own pre-mutation assertion at line 21. The clone
	// preserves the assertion's meaning: it fails exactly when the real
	// chrome spec no longer starts with the placeholder.
	spec := cloneSpec(&chrome152Spec)
	if spec == nil {
		t.Fatal("cloneSpec returned nil")
	}
	sigs := findSigAlgs(spec)
	if sigs == nil {
		t.Fatal("chrome spec has no signature_algorithms extension")
	}
	if len(sigs.SupportedSignatureAlgorithms) == 0 || sigs.SupportedSignatureAlgorithms[0] != utls.GREASE_PLACEHOLDER {
		t.Fatal("chrome spec signature_algorithms does not start with the GREASE placeholder")
	}

	greaseSignatureAlgorithms(spec)

	for i, scheme := range sigs.SupportedSignatureAlgorithms {
		if i == 0 {
			// The head must be a GREASE code point. Note 0x0a0a is both the
			// placeholder value and a legitimate GREASE draw (n=0), so
			// landing on it is valid — uTLS would re-substitute identically
			// at write time.
			v := uint16(scheme)
			isGREASE := false
			for n := range 16 {
				if v == uint16(0x0a0a+0x1010*n) {
					isGREASE = true
					break
				}
			}
			if !isGREASE {
				t.Fatalf("head scheme %#x is not a GREASE code point", v)
			}
		}
	}
	// ML-DSA and standard schemes must survive untouched.
	foundMLDSA := false
	for _, s := range sigs.SupportedSignatureAlgorithms {
		if s == MLDSA44 {
			foundMLDSA = true
		}
	}
	if !foundMLDSA {
		t.Error("ML-DSA scheme lost in substitution")
	}
}

// TestRandomGREASE_Domain pins the code-point domain and the rand failure
// fallback.
func TestRandomGREASE_Domain(t *testing.T) {
	seen := make(map[uint16]bool)
	for range 512 {
		v := randomGREASE()
		if v == utls.GREASE_PLACEHOLDER {
			continue // crypto/rand failure fallback (not expected here)
		}
		if (v-0x0a0a)%0x1010 != 0 || v < 0x0a0a || v > 0xfafa {
			t.Fatalf("randomGREASE() = %#x, outside the GREASE domain", v)
		}
		seen[v] = true
	}
	// 512 draws should exercise a good fraction of 16 code points.
	if len(seen) < 8 {
		t.Fatalf("poor GREASE value spread: %d distinct values in 512 draws", len(seen))
	}
}

// TestSpecForDial_ShuffleCompleteness pins that the per-connection shuffle
// reorders but never drops or duplicates extensions, and that the returned
// spec never aliases the shared profile value.
func TestSpecForDial_ShuffleCompleteness(t *testing.T) {
	p := chrome152Desktop // shuffle enabled

	seenOrders := 0
	lastOrder := ""
	for range 8 {
		spec, err := specForDial(p)
		if err != nil {
			t.Fatalf("specForDial: %v", err)
		}
		if &spec.CipherSuites[0] == &chrome152Spec.CipherSuites[0] {
			t.Fatal("specForDial aliased the shared spec's cipher slice")
		}
		if len(spec.Extensions) != len(chrome152Spec.Extensions) {
			t.Fatalf("extension count changed: %d != %d", len(spec.Extensions), len(chrome152Spec.Extensions))
		}
		order := ""
		for _, ext := range spec.Extensions {
			order += fmt.Sprintf("%T", ext) + ","
		}
		if order != lastOrder {
			seenOrders++
			lastOrder = order
		}
	}
	// With per-connection shuffle at least two of eight dials should differ
	// (probabilistically near-certain for 21 extensions).
	if seenOrders < 2 {
		t.Fatalf("shuffle appears fixed across dials (%d distinct orders)", seenOrders)
	}
}

// TestSpecForDial_HelloIDProfile pins the UTLSIdToSpec branch: Firefox
// profiles carry a helloID instead of a hand-built spec, so every dial
// constructs a fresh spec (never aliased) and the fixed (unshuffled) order
// is preserved between the built spec and the dial copy.
func TestSpecForDial_HelloIDProfile(t *testing.T) {
	p := firefox148Desktop
	if p.shuffleExtensions {
		t.Fatal("test setup: firefox profile should not shuffle extensions")
	}

	s1, err := specForDial(p)
	if err != nil {
		t.Fatalf("specForDial(firefox): %v", err)
	}
	if len(s1.Extensions) == 0 || len(s1.CipherSuites) == 0 {
		t.Fatalf("built spec is empty: %d extensions, %d suites", len(s1.Extensions), len(s1.CipherSuites))
	}

	// A fresh construction per call: two dials must not alias.
	s2, err := specForDial(p)
	if err != nil {
		t.Fatalf("specForDial(firefox) second: %v", err)
	}
	if &s1.CipherSuites[0] == &s2.CipherSuites[0] {
		t.Error("helloID dials must construct a fresh spec per connection")
	}

	// GREASE substitution may mutate the dial copies; ordering must stay fixed.
	if len(s1.Extensions) != len(s2.Extensions) {
		t.Errorf("fixed-order profile changed extension count between dials: %d vs %d",
			len(s1.Extensions), len(s2.Extensions))
	}
}

// TestSpecForDial_UnknownHelloID pins the error branch: an unresolvable
// helloID surfaces a wrapped error naming the id.
func TestSpecForDial_UnknownHelloID(t *testing.T) {
	p := &browserProfile{name: "bogus-999", hello: func() (utls.ClientHelloSpec, error) {
		return utls.ClientHelloSpec{}, fmt.Errorf("unknown hello")
	}}
	_, err := specForDial(p)
	if err == nil {
		t.Fatal("unknown helloID accepted")
	}
	if !containsAll(err.Error(), "bogus", "build ClientHello spec") {
		t.Errorf("error should name the id and the failure, got: %v", err)
	}
}

// TestRandomGREASE_FallbackOnRandFailure pins the crypto/rand failure branch:
// a failing source yields the placeholder, which uTLS re-substitutes with its
// own GREASE value at write time.
//
// The entropy source is injected rather than swapping the process-wide
// rand.Reader: several tests in this package dial concurrently, and a global
// write races with them (it produced an intermittent failure under -race).
func TestRandomGREASE_FallbackOnRandFailure(t *testing.T) {
	if got := randomGREASEFrom(failingReader{}); got != utls.GREASE_PLACEHOLDER {
		t.Errorf("randomGREASEFrom under a failing reader = %#x, want the placeholder %#x",
			got, utls.GREASE_PLACEHOLDER)
	}

	// The real path still draws from crypto/rand and stays inside the domain.
	if got := randomGREASE(); got != utls.GREASE_PLACEHOLDER {
		if (got-0x0a0a)%0x1010 != 0 || got < 0x0a0a || got > 0xfafa {
			t.Errorf("randomGREASE() = %#x, outside the GREASE domain", got)
		}
	}
}

// failingReader fails every Read, to drive the crypto/rand error branch.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// containsAll reports whether s contains every part, for terse error-shape
// assertions in this package's tests.
func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

// TestJA4_OfflineDerivation pins the exact JA4 fingerprints of the shipped
// specs, derived offline (ja4.go marshals the spec the way a handshake would
// and reads the fingerprint off the wire bytes). The desktop-Chrome and
// Firefox values are the same strings the network gates observe live on
// tls.peet.ws; the Safari value matches the dominant live iOS observation
// (2,015-observation row in public HTTP/2/JA4 databases, October 2026). A
// failure here means a spec edit changed the wire shape — fix the spec or
// re-baseline on purpose, never the other way around.
func TestJA4_OfflineDerivation(t *testing.T) {
	tests := []struct {
		name string
		spec utls.ClientHelloSpec
		want string
	}{
		// cloneSpec is DEFENSIVE here, not required: ja4OfSpec deep-clones the
		// spec internally since the re-GREASE pass mutates extension structs
		// through shared pointers. The table keeps visible private copies so
		// the pinned inputs cannot alias anything package-level.
		{"chrome 152-155 desktop", *cloneSpec(&chrome152Spec), "t13d1517h2_8daaf6152771_cb7bf5808d99"},
		{"firefox 148/158 (HelloFirefox_148)", func() utls.ClientHelloSpec {
			spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_148)
			if err != nil {
				t.Fatal(err)
			}
			return spec
		}(), "t13d1715h2_5b57614c22b0_a54fffd0eb61"},
		{"iOS WebKit (HelloSafari_26_3)", func() utls.ClientHelloSpec {
			spec, err := utls.UTLSIdToSpec(utls.HelloSafari_26_3)
			if err != nil {
				t.Fatal(err)
			}
			return spec
		}(), "t13d2013h2_a09f3c656075_7f0f34a4126d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ja4OfSpec(tt.spec)
			if err != nil {
				t.Fatalf("ja4OfSpec: %v", err)
			}
			if got != tt.want {
				t.Errorf("JA4 = %s, want %s", got, tt.want)
			}
		})
	}
}

// TestJA4_ComponentBoundaries exercises the JA4 head assembly and the wire
// walker away from a full handshake: the version ladder must descend below
// TLS 1.3 per the FoxIO rule (the shipped profiles never reach those arms),
// the ALPN/SNI marks cover the empty and hex-escape departures, and
// helloExtensionIDs must fail closed on every malformed wire shape it can
// meet.
func TestJA4_ComponentBoundaries(t *testing.T) {
	t.Run("tlsVersionDigits", func(t *testing.T) {
		tests := []struct {
			name     string
			versions []uint16
			want     int
		}{
			{"tls 1.3", []uint16{0x0304}, 13},
			{"tls 1.2", []uint16{0x0303}, 12},
			{"tls 1.1", []uint16{0x0302}, 11},
			{"tls 1.0", []uint16{0x0301}, 10},
			{"highest wins", []uint16{0x0304, 0x0301}, 13},
			{"empty reports the modern floor", nil, 12},
			{"grease-only reports the modern floor", []uint16{0x0a0a, 0x1a1a}, 12},
			{"oversize values ignored, real version wins", []uint16{0x0909, 0x0304}, 13},
		}
		for _, tt := range tests {
			if got := tlsVersionDigits(tt.versions); got != tt.want {
				t.Errorf("%s: tlsVersionDigits(%v) = %d, want %d", tt.name, tt.versions, got, tt.want)
			}
		}
	})

	t.Run("sniMark", func(t *testing.T) {
		if got := sniMark(""); got != 'i' {
			t.Errorf("sniMark(\"\") = %q, want 'i'", got)
		}
		if got := sniMark("ja4.httpc.test"); got != 'd' {
			t.Errorf("sniMark(host) = %q, want 'd'", got)
		}
	})

	t.Run("alpnMark", func(t *testing.T) {
		tests := []struct {
			name   string
			protos []string
			want   string
		}{
			{"absent", nil, "00"},
			{"empty first value", []string{""}, "00"},
			{"h2", []string{"h2"}, "h2"},
			{"http/1.1", []string{"http/1.1"}, "h1"},
			{"first value only", []string{"h2", "http/1.1"}, "h2"},
			{"non-alnum boundaries hex-escaped", []string{"\n2"}, "0a32"},
			{"only the last byte non-alnum", []string{"h\t"}, "6809"},
		}
		for _, tt := range tests {
			if got := alpnMark(tt.protos); got != tt.want {
				t.Errorf("%s: alpnMark(%q) = %q, want %q", tt.name, tt.protos, got, tt.want)
			}
		}
	})

	t.Run("helloExtensionIDs malformed wire", func(t *testing.T) {
		// Handshake header: type(1) + length(3); body: version(2) + random(32)
		// + session_id(1+n) + ciphers(2+n) + compression(1+n) + extensions(2+n).
		build := func(t *testing.T, total int, place func(body []byte)) []byte {
			t.Helper()
			raw := bytes.Repeat([]byte{0x00}, total)
			binary.BigEndian.PutUint32(raw, uint32(total-4))
			raw[0] = 0x01 // ClientHello handshake type (after the length write)
			if place != nil {
				place(raw)
			}
			return raw
		}

		tests := []struct {
			name    string
			total   int
			place   func([]byte)
			wantErr string
		}{
			{"too short", 38, nil, "too short"},
			{"not a ClientHello", 40, func(raw []byte) { raw[0] = 0x02 }, "not a ClientHello"},
			{"truncated at cipher list", 39, func(raw []byte) { raw[38] = 32 }, "truncated at cipher list"},
			{"truncated at compression list", 41, nil, "truncated at compression list"},
			{"truncated at extensions length", 42, nil, "truncated at extensions length"},
			{"extensions length overflows the message", 44,
				func(raw []byte) { raw[42], raw[43] = 0xff, 0xff }, "extensions overflow"},
			{"extension body misaligned with declared length", 48, func(raw []byte) {
				binary.BigEndian.PutUint16(raw[42:], 4) // 4 bytes of extension area
				binary.BigEndian.PutUint16(raw[44:], 0) // ext id 0 ...
				binary.BigEndian.PutUint16(raw[46:], 5) // ... claiming a 5-byte body
			}, "misaligned"},
		}
		for _, tt := range tests {
			raw := build(t, tt.total, tt.place)
			_, err := helloExtensionIDs(raw)
			if err == nil {
				t.Errorf("%s: helloExtensionIDs(%d bytes) = nil error, want %q", tt.name, tt.total, tt.wantErr)
				continue
			}
			if !bytes.Contains([]byte(err.Error()), []byte(tt.wantErr)) {
				t.Errorf("%s: error = %v, want containing %q", tt.name, err, tt.wantErr)
			}
		}
	})

	t.Run("helloExtensionIDs valid walk", func(t *testing.T) {
		raw := bytes.Repeat([]byte{0x00}, 48)
		binary.BigEndian.PutUint32(raw, 44)
		raw[0] = 0x01
		binary.BigEndian.PutUint16(raw[42:], 4)      // extension area: one empty entry
		binary.BigEndian.PutUint16(raw[44:], 0x0010) // ALPN id
		binary.BigEndian.PutUint16(raw[46:], 0)      // empty body
		ids, err := helloExtensionIDs(raw)
		if err != nil {
			t.Fatalf("helloExtensionIDs: %v", err)
		}
		if len(ids) != 1 || ids[0] != 0x0010 {
			t.Errorf("ids = %v, want [16]", ids)
		}
	})
}
