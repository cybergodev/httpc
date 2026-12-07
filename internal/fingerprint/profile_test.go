package fingerprint

// Profile and preset registries: the built-in browser profiles, the preset
// name registry, and their invariants. Merged from the former preset_test.go
// and profile_test.go (one subject area).

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestResolvePresetName(t *testing.T) {
	tests := []struct {
		input    string
		wantName string
		wantOK   bool
	}{
		// Short aliases and canonical desktop names.
		{"chrome", "chrome", true},
		{"firefox", "firefox", true},
		{"chrome-latest", "chrome-latest", true},
		{"firefox-latest", "firefox-latest", true},
		// Version-accurate names (they name exactly what the backend ships).
		{"chrome-155", "chrome-155", true},
		{"chrome-152", "chrome-152", true},
		{"firefox-158", "firefox-158", true},
		{"firefox-148", "firefox-148", true},
		// OS-suffixed desktop variants, case/whitespace tolerant.
		{"chrome-windows", "chrome-windows", true},
		{"chrome-macos", "chrome-macos", true},
		{"chrome-linux", "chrome-linux", true},
		{"firefox-windows", "firefox-windows", true},
		{"  Chrome-Windows ", "chrome-windows", true},
		// Mobile variants and legacy compound aliases.
		{"chrome-android", "chrome-android", true},
		{"chrome-ios", "chrome-ios", true},
		{"firefox-android", "firefox-android", true},
		{"firefox-ios", "firefox-ios", true},
		{"android-chrome-latest", "android-chrome-latest", true},
		{"ios-chrome-latest", "ios-chrome-latest", true},
		// The third family: iOS Safari on the verified WebKit data.
		{"safari-ios", "safari-ios", true},
		{"ios-safari-latest", "ios-safari-latest", true},
		// Unknown names are rejected: there is no desktop-Safari profile (the
		// Safari data is iOS WebKit, served under safari-ios), and version
		// pins other than the shipped ones (chrome-155/chrome-152/
		// firefox-158/firefox-148) would silently misreport the version
		// actually impersonated.
		{"", "", false},
		{"opera", "", false},
		{"edge", "", false},
		{"safari", "", false},
		{"safari-latest", "", false},
		{"ios", "", false},
		{"safari-18", "", false},
		{"chrome-153", "", false},
		{"firefox-160", "", false},
		{"chrome-999", "", false},
		{"netscape", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			name, ok := ResolvePresetName(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("ResolvePresetName(%q) ok = %v, want %v", tc.input, ok, tc.wantOK)
			}
			if ok && name != tc.wantName {
				t.Errorf("ResolvePresetName(%q) = %q, want %q", tc.input, name, tc.wantName)
			}
		})
	}
}

// TestPresetNames pins the registry size and the PresetNames/ResolvePresetName
// round-trip. The count is deliberate over-pinning: the preset vocabulary is
// small and every entry is a conscious decision, so a size change must update
// this pin — and the failure message points at the baseline table in
// dev_test/tls_fingerprint_verify_all.go, which must gain/lose the same rows.
func TestPresetNames(t *testing.T) {
	names := PresetNames()
	if !slices.IsSorted(names) {
		t.Errorf("PresetNames not sorted: %v", names)
	}
	if len(names) != 22 {
		t.Errorf("registry has %d presets, want 22 — if a preset was added/removed, update this pin and dev_test/tls_fingerprint_verify_all.go presetCases in the same change: %v",
			len(names), names)
	}
	for _, n := range names {
		if resolved, ok := ResolvePresetName(n); !ok || resolved != n {
			t.Errorf("ResolvePresetName(%q) = (%q, %v), want (%q, true)", n, resolved, ok, n)
		}
	}
}

// TestProfileFor_PresetResolution pins the preset-registry → profile/OS
// resolution table, including the desktop default for bare presets and the
// mobile variant selection for android/ios.
func TestProfileFor_PresetResolution(t *testing.T) {
	tests := []struct {
		preset  string
		profile string
		os      osKey
	}{
		{"chrome", "chrome-155", osWindows},
		{"chrome-latest", "chrome-155", osWindows},
		{"chrome-155", "chrome-155", osWindows},
		{"chrome-152", "chrome-152", osWindows},
		{"chrome-windows", "chrome-155", osWindows},
		{"chrome-macos", "chrome-155", osMacOS},
		{"chrome-android", "chrome-155-android", osAndroid},
		{"chrome-ios", "chrome-155-ios", osIOS},
		{"firefox", "firefox-158", osWindows},
		{"firefox-latest", "firefox-158", osWindows},
		{"firefox-158", "firefox-158", osWindows},
		{"firefox-148", "firefox-148", osWindows},
		{"firefox-linux", "firefox-158", osLinux},
		{"firefox-android", "firefox-158-android", osAndroid},
		{"firefox-ios", "firefox-158-ios", osIOS},
		{"safari-ios", "safari-ios", osIOS},
		{"ios-safari-latest", "safari-ios", osIOS},
	}

	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			spec, ok := presets[tt.preset]
			if !ok {
				t.Fatalf("preset %q missing from registry", tt.preset)
			}
			p, os := profileFor(spec)
			if p.name != tt.profile {
				t.Errorf("profile = %q, want %q", p.name, tt.profile)
			}
			if os != tt.os {
				t.Errorf("os = %v, want %v", os, tt.os)
			}
		})
	}
}

// TestProfile_OrderCoversHeaderSet pins the invariant the wire order depends
// on: every header the profile actually EMITS (non-empty value under the
// method's merge) appears in that method's order table, so it lands at its
// browser position. Empty placeholders (origin on GET, content-length on
// GET) may legitimately be absent — they are never sent, and a caller-set
// value for such a name rides among the unlisted headers, matching upstream
// behavior.
func TestProfile_OrderCoversHeaderSet(t *testing.T) {
	all := []*browserProfile{
		chrome152Desktop, chrome152Mobile,
		chrome155Desktop, chrome155Android, chrome155IOS,
		firefox148Desktop, firefox148Mobile,
		firefox158Desktop, firefox158Android, firefox158IOS,
		safariIOS,
	}
	for _, p := range all {
		for _, os := range []osKey{osWindows, osMacOS, osLinux, osAndroid, osIOS} {
			for _, method := range []string{"GET", "POST", "PUT"} {
				merged := p.mergedHeaders(os, method)

				order := p.order(method)
				inOrder := make(map[string]bool, len(order))
				for _, name := range order {
					inOrder[name] = true
				}

				for _, f := range merged {
					name := strings.ToLower(f.Name)
					if strings.HasPrefix(name, ":") || f.Value == "" {
						continue
					}
					if !inOrder[name] {
						t.Errorf("%s/%v/%s: emitted header %q missing from order table", p.name, os, method, name)
					}
				}
			}
		}
	}
}

// TestProfile_H2SettingsSequence pins the exact SETTINGS emission order —
// frame order is wire-visible and part of the HTTP/2 fingerprint, so the
// sequences are asserted as literal snapshots.
func TestProfile_H2SettingsSequence(t *testing.T) {
	chromeWant := []h2Setting{
		{settingHeaderTableSize, 65536},
		{settingEnablePush, 0},
		{settingInitialWindowSize, 6291456},
		{settingMaxHeaderListSize, 262144},
	}
	if len(chrome152Desktop.h2.settings) != len(chromeWant) {
		t.Fatalf("chrome settings length = %d, want %d", len(chrome152Desktop.h2.settings), len(chromeWant))
	}
	for i, s := range chrome152Desktop.h2.settings {
		if s != chromeWant[i] {
			t.Errorf("chrome setting[%d] = %+v, want %+v", i, s, chromeWant[i])
		}
	}
	if chrome152Desktop.h2.connectionFlow != 15663105 || chrome152Desktop.h2.streamID != 0 ||
		!chrome152Desktop.h2.hasPriority || !chrome152Desktop.h2.priority.exclusive || chrome152Desktop.h2.priority.weight != 255 {
		t.Errorf("chrome h2 knobs: %+v", chrome152Desktop.h2)
	}

	firefoxWant := []h2Setting{
		{settingHeaderTableSize, 65536},
		{settingEnablePush, 0},
		{settingInitialWindowSize, 131072},
		{settingMaxFrameSize, 16384},
	}
	if len(firefox148Desktop.h2.settings) != len(firefoxWant) {
		t.Fatalf("firefox settings length = %d, want %d", len(firefox148Desktop.h2.settings), len(firefoxWant))
	}
	for i, s := range firefox148Desktop.h2.settings {
		if s != firefoxWant[i] {
			t.Errorf("firefox setting[%d] = %+v, want %+v", i, s, firefoxWant[i])
		}
	}
	if firefox148Desktop.h2.streamID != 3 || firefox148Desktop.h2.connectionFlow != 12517377 ||
		firefox148Desktop.h2.priority.exclusive || firefox148Desktop.h2.priority.weight != 41 {
		t.Errorf("firefox h2 knobs: %+v", firefox148Desktop.h2)
	}
}

// TestProfile_UACoverage pins that every profile resolves a UA for every
// supported OS, and the shape of the OS-specific entries (CriOS/FxiOS for
// iOS, Mobile for Android).
func TestProfile_UACoverage(t *testing.T) {
	allOS := []osKey{osWindows, osMacOS, osLinux, osAndroid, osIOS}
	for _, p := range []*browserProfile{
		chrome152Desktop, chrome155Desktop, firefox148Desktop, firefox158Desktop,
	} {
		for _, os := range allOS {
			if p.ua[os] == "" {
				t.Errorf("%s: no UA for OS %v", p.name, os)
			}
		}
	}
	if !strings.Contains(chrome155Desktop.ua[osIOS], "CriOS/") {
		t.Error("chrome 155 iOS UA missing CriOS/")
	}
	if !strings.Contains(firefox158Desktop.ua[osIOS], "FxiOS/") {
		t.Error("firefox 158 iOS UA missing FxiOS/")
	}
	if !strings.Contains(chrome155Desktop.ua[osAndroid], " Mobile Safari/") {
		t.Error("chrome Android UA missing Mobile marker")
	}
	// Firefox 147 (Jan 2026) moved the second language's q-value to 0.9;
	// both shipped majors postdate it.
	if !strings.Contains(firefox158Desktop.ua[osWindows], "Firefox/158.0") {
		t.Error("firefox 158 desktop UA not version 158")
	}
	for _, p := range []*browserProfile{firefox148Desktop, firefox158Desktop} {
		acceptLang := ""
		for _, f := range p.baseHeaders(p, osWindows) {
			if f.Name == "Accept-Language" {
				acceptLang = f.Value
			}
		}
		if acceptLang != "en-US,en;q=0.9" {
			t.Errorf("%s: Accept-Language = %q, want en-US,en;q=0.9", p.name, acceptLang)
		}
	}
	// Firefox emits no Client Hints.
	for _, p := range []*browserProfile{firefox148Desktop, firefox158Desktop, firefox158IOS} {
		if p.platform != nil || p.secCHUA != "" {
			t.Errorf("%s must not carry Client Hints data", p.name)
		}
	}
}

// TestProfile_IOSUsesWebKit pins the iOS invariant: every iOS browser is
// WebKit underneath, so the iOS profiles must share Safari's hello and the
// iOS H2 chain — not their desktop siblings'.
func TestProfile_IOSUsesWebKit(t *testing.T) {
	if chrome155IOS.hello == nil || firefox158IOS.hello == nil {
		t.Fatal("iOS profiles must define a hello factory")
	}
	if chrome155IOS.h2.connectionFlow != safariIOSH2.connectionFlow ||
		len(firefox158IOS.h2.settings) != len(safariIOSH2.settings) {
		t.Error("iOS profiles must use the WebKit H2 chain")
	}
	if chrome155IOS.h2.pseudoOrder[1] != ":scheme" {
		t.Errorf("iOS pseudo order = %v, want :scheme second", chrome155IOS.h2.pseudoOrder)
	}
	if chrome155IOS.shuffleExtensions {
		t.Error("iOS WebKit must not shuffle extensions")
	}
}

// TestProfile_SecCHUABrandLists pins the exact sec-ch-ua brand lists: the
// GREASE brand, its version and its position all rotate with the Chrome
// major, so a copied-forward value would silently contradict the spoofed
// version.
func TestProfile_SecCHUABrandLists(t *testing.T) {
	if got := chrome152Desktop.secCHUA; got != `"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"` {
		t.Errorf("chrome-152 sec-ch-ua = %q", got)
	}
	if got := chrome155Desktop.secCHUA; got != `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"` {
		t.Errorf("chrome-155 sec-ch-ua = %q", got)
	}
}

// TestProfile_UAMajorCoherence pins the shipped-major consts against the UA
// tables: the consts drive the drift gates, so a mismatch here would make
// the gates lie about what the profiles actually claim.
func TestProfile_UAMajorCoherence(t *testing.T) {
	for os, ua := range chrome155UA {
		want := "Chrome/" + strconv.Itoa(ChromeMajor) + ".0.0.0"
		if os == osIOS {
			want = "CriOS/" + strconv.Itoa(ChromeMajor) + "."
		}
		if !strings.Contains(ua, want) {
			t.Errorf("chrome %v UA %q does not carry the shipped major %d", os, ua, ChromeMajor)
		}
	}
	for os, ua := range firefox158UA {
		want := "Firefox/" + strconv.Itoa(FirefoxMajor) + ".0"
		if os == osIOS {
			want = "FxiOS/" + strconv.Itoa(FirefoxMajor) + "."
		}
		if !strings.Contains(ua, want) {
			t.Errorf("firefox %v UA %q does not carry the shipped major %d", os, ua, FirefoxMajor)
		}
	}
	if !strings.Contains(safariIOS.ua[osIOS], "Version/26.0") {
		t.Errorf("safari iOS UA = %q, want the Version/26.0 token", safariIOS.ua[osIOS])
	}
}

// ============================================================================
// HOST HEADER ORDERING PIN (from the former host_order_test.go)
// ============================================================================

// TestProfile_HostLeadsTheHeaderBlock pins the Host slot: real browsers send
// Host first on HTTP/1.1, and the transport only places it at that position if
// the profile's order table names it. The placeholder carries no value — the
// transport writes Host itself — so it exists purely to reserve the slot.
func TestProfile_HostLeadsTheHeaderBlock(t *testing.T) {
	for _, p := range []*browserProfile{
		chrome152Desktop, chrome152Mobile,
		chrome155Desktop, chrome155Android, chrome155IOS,
		firefox148Desktop, firefox148Mobile,
		firefox158Desktop, firefox158Android, firefox158IOS,
	} {
		for _, method := range []string{"GET", "POST"} {
			order := p.order(method)
			if len(order) == 0 {
				t.Fatalf("%s/%s: empty order table", p.name, method)
			}

			// The first non-pseudo-header in the list must be "host".
			firstReal := ""
			for _, name := range order {
				if len(name) > 0 && name[0] != ':' {
					firstReal = name
					break
				}
			}
			if firstReal != "host" {
				t.Errorf("%s/%s: first real header = %q, want host first", p.name, method, firstReal)
			}
		}
	}
}

// TestProfile_HeaderCasingMatchesTheBrowser pins the per-profile wire casing:
// the Chromium client-hint family is lower case, everything else Title-Case,
// and Firefox emits no client hints at all.
func TestProfile_HeaderCasingMatchesTheBrowser(t *testing.T) {
	lowerCase := map[string]bool{
		"sec-ch-ua":          true,
		"sec-ch-ua-mobile":   true,
		"sec-ch-ua-platform": true,
	}

	profiles := []*browserProfile{
		chrome152Desktop, chrome152Mobile,
		chrome155Desktop, chrome155Android, chrome155IOS,
		firefox148Desktop, firefox148Mobile,
		firefox158Desktop, firefox158Android, firefox158IOS,
	}
	for _, p := range profiles {
		for _, method := range []string{"GET", "POST"} {
			for _, f := range p.mergedHeaders(osWindows, method) {
				if len(f.Name) == 0 || f.Name[0] == ':' {
					continue
				}
				if lowerCase[f.Name] {
					continue // the only names allowed in lower case
				}
				if f.Name != canonicalTestName(f.Name) {
					t.Errorf("%s/%s: %q is not Title-Case", p.name, method, f.Name)
				}
			}
		}
	}
}

// canonicalTestName upper-cases the first letter of each dash-separated token,
// the shape every browser uses for headers outside the client-hint family.
func canonicalTestName(name string) string {
	out := make([]byte, len(name))
	upper := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '-' {
			upper = true
			out[i] = c
			continue
		}
		if upper && c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		upper = false
		out[i] = c
	}
	return string(out)
}
