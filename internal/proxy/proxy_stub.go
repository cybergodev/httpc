//go:build !windows && !darwin

package proxy

import (
	"net/http"
	"net/url"
)

// detectPlatform handles proxy detection for platforms without a system
// proxy store the detector reads (linux included: GNOME/KDE settings live in
// gsettings/dconf or kioslaverc but are conventionally exported to
// environment variables, which detect() has already probed before falling
// through here). Report no platform-specific proxy.
func (d *Detector) detectPlatform() func(*http.Request) (*url.URL, error) {
	return nil
}
