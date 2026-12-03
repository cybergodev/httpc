package httpc

import "testing"

// targetsBaseHost is unexported; these unit pins live in the internal test
// package because the observable e2e signal (session headers withheld) needs
// a same-authority different-scheme target, which no real server pair can
// serve (an http URL at a TLS port dies at the handshake before any header
// reaches either side).

// TestTargetsBaseHost_SchemeDowngradeRejected pins the downgrade guard: an
// https base must not replay session state over a cleartext http URL on the
// same host — Authorization headers have no Secure-cookie-style scheme
// check. The http→https upgrade direction stays matched (it only strengthens
// transport security).
func TestTargetsBaseHost_SchemeDowngradeRejected(t *testing.T) {
	httpsBaseIface, err := NewDomain("https://api.example.com", DefaultConfig())
	if err != nil {
		t.Fatalf("NewDomain(https base): %v", err)
	}
	httpsBase := httpsBaseIface.(*DomainClient)
	defer func() { _ = httpsBase.Close() }()

	cases := []struct {
		url  string
		want bool
		note string
	}{
		{"https://api.example.com/x", true, "exact base origin"},
		{"HTTPS://API.EXAMPLE.COM/x", true, "authority is case-insensitive"},
		{"http://api.example.com/x", false, "https→http downgrade leaks session headers in cleartext"},
		{"https://api.example.com:8443/x", false, "different port is a different origin"},
		{"https://other.example.com/x", false, "different host"},
	}
	for _, tc := range cases {
		if got := httpsBase.targetsBaseHost(tc.url); got != tc.want {
			t.Errorf("targetsBaseHost(%q) = %v, want %v (%s)", tc.url, got, tc.want, tc.note)
		}
	}

	httpBaseIface, err := NewDomain("http://api.example.com", DefaultConfig())
	if err != nil {
		t.Fatalf("NewDomain(http base): %v", err)
	}
	httpBase := httpBaseIface.(*DomainClient)
	defer func() { _ = httpBase.Close() }()

	// The upgrade direction is deliberately still matched.
	if !httpBase.targetsBaseHost("https://api.example.com/x") {
		t.Error("http→https upgrade must stay matched (strengthens transport only)")
	}
	if !httpBase.targetsBaseHost("http://api.example.com/x") {
		t.Error("exact base origin (http) must match")
	}
}
