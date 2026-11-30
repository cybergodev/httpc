//go:build darwin

package proxy

import "testing"

// TestMatchBypassCIDR_BareIPCanonicalization pins the parsed-form comparison
// for bare-IP bypass entries: the list carries whatever the user typed, and
// the previous string equality against ip.String() missed every
// non-canonical spelling of the same address (the same reason the NO_PROXY
// path uses net.IP.Equal).
func TestMatchBypassCIDR_BareIPCanonicalization(t *testing.T) {
	cases := []struct {
		entry string
		want  bool
	}{
		{"::1", true},               // canonical spelling
		{"::0:0:0:0:1", true},       // expanded middle zeros
		{"0:0::1", true},            // alternative collapse
		{"::ffff:127.0.0.1", false}, // v4-mapped is a DIFFERENT address from ::1
		{"127.0.0.1", false},        // different address
		{"::2", false},              // near miss
		{"not-an-ip", false},        // not an IP entry at all
		{"", false},                 // empty entry
		{"192.168.0.0/16", false},   // CIDR form: no match for this host
	}
	for _, c := range cases {
		if got := matchBypassCIDR("::1", c.entry); got != c.want {
			t.Errorf("matchBypassCIDR(%q, %q) = %v, want %v", "::1", c.entry, got, c.want)
		}
	}

	// CIDR entries still route to the CIDR branch (v4 and v6).
	if !matchBypassCIDR("192.168.1.5", "192.168.0.0/16") {
		t.Error("CIDR bypass entry must still match")
	}
	if !matchBypassCIDR("::2", "::/64") {
		t.Error("IPv6 CIDR bypass entry must still match")
	}
}
