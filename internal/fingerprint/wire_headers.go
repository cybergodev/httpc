// Reconstruction of the request header map the fingerprint transport actually
// writes to the wire, for the engine's Result.Request.Headers report.
//
// The adapter builds the wire request in a fork (*ehttp.Request) whose header
// map carries the browser profile's values under the browser's exact casing,
// plus the transport's two magic order keys (Header-Order: / PHeader-Order:).
// Those keys are transport metadata, not request fields: they order how the
// writer emits headers but are never sent themselves. Reconstructing the wire
// map means copying the real header fields verbatim and dropping the two magic
// keys, so the engine reports what a server would observe, not the engine's
// own request object (which still carries httpc/1.0 — the default UA the
// profile replaced on the wire).
//
// Wire ordering is deliberately not reproduced: http.Header is a map with no
// stable iteration order, so only the field set and values can be reported.

package fingerprint

import (
	"net/http"

	ehttp "github.com/bogdanfinn/fhttp"
)

// wireHeaders returns the header map the fingerprint transport writes for one
// request: every non-magic header from the fork request map, with the two
// magic order keys (Header-Order: / PHeader-Order:) dropped. The copy is
// defensive: the engine's Result retains the reported map independently of the
// per-trip fork map (prepareWireRequest clones the engine request — and
// therefore the fork map — fresh for every round trip, retries included).
func wireHeaders(h ehttp.Header) http.Header {
	if h == nil {
		return nil
	}

	// Count pass over the non-magic entries only: the order keys' value lists
	// (~25 header names + 4 pseudo-headers per profile) are dropped here
	// rather than cloned-then-deleted, so the shared backing array is sized
	// for the reported headers alone.
	entries := 0
	totalValues := 0
	for k, v := range h {
		if k == ehttp.HeaderOrderKey || k == ehttp.PHeaderOrderKey {
			continue
		}
		entries++
		totalValues += len(v)
	}

	dst := make(http.Header, entries)

	// make with zero length allocates nothing (runtime zerobase), so an
	// all-empty map falls through to the fill loop, which must still record
	// its keys with nil values (pinned by TestWireHeaders).
	allValues := make([]string, totalValues)
	valueIdx := 0
	for k, v := range h {
		if k == ehttp.HeaderOrderKey || k == ehttp.PHeaderOrderKey {
			continue
		}
		switch len(v) {
		case 0:
			dst[k] = nil
		case 1:
			allValues[valueIdx] = v[0]
			// Cap-1 window (3-index slice): a 2-index window's cap would reach
			// into the neighboring header's values, so appending to this entry
			// could clobber another header.
			dst[k] = allValues[valueIdx : valueIdx+1 : valueIdx+1]
			valueIdx++
		default:
			endIdx := valueIdx + len(v)
			// 3-index window for the same reason as the single-value case.
			window := allValues[valueIdx:endIdx:endIdx]
			copy(window, v)
			dst[k] = window
			valueIdx = endIdx
		}
	}
	return dst
}
