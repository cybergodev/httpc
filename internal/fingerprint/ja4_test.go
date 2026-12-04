package fingerprint

import (
	"bytes"
	"encoding/binary"
	"testing"

	utls "github.com/bogdanfinn/utls"
)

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
