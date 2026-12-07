package httpc

import (
	"github.com/cybergodev/httpc/internal/security"
)

// CertificatePinner verifies that a server's certificate or public key matches a pinned value,
// defending against man-in-the-middle attacks even when a trusted Certificate Authority is compromised.
//
// Type alias for the internal security.CertificatePinner interface.
// Construct a pinner with NewSPKIHashPinner, NewPublicKeyPinner, or NewCertificatePinnerChain,
// then assign it to Config.Security.CertificatePinner:
//
//	pinner, err := httpc.NewSPKIHashPinner(
//	    "YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2fuihg=", // current key
//	    "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=", // backup key (rotation)
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	cfg := httpc.DefaultConfig()
//	cfg.Security.CertificatePinner = pinner
//	client, err := httpc.New(cfg)
//
// Advanced users may implement the interface directly,
// e.g. to pin full certificates instead of public keys.
type CertificatePinner = security.CertificatePinner

// NewSPKIHashPinner creates a certificate pinner from one or more SPKI SHA-256 hashes,
// given as base64-encoded digests of DER-encoded SubjectPublicKeyInfo.
// This is the most common pinning format (used by HPKP).
//
// Supply multiple hashes to support key rotation:
// the handshake succeeds if the peer's key matches ANY pinned hash.
//
// TRUST MODEL: pins are matched only against certificates bound to the connection,
// i.e. the leaf and the verified chain. When normal certificate verification runs,
// a pin may match any certificate in the VERIFIED chain (so CA/intermediate pinning works).
// When InsecureSkipVerify is enabled (pinning as the sole gate), only the leaf key is checked;
// a certificate merely appended to the presented chain can never satisfy a pin ("pin stuffing" defense).
//
// Generate a hash from a certificate with:
//
//	openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der \
//	  | openssl dgst -sha256 -binary | openssl enc -base64
//
// Returns an error if no valid hash is provided, if a hash is not valid base64,
// or if it does not decode to exactly 32 bytes (SHA-256).
func NewSPKIHashPinner(hashes ...string) (CertificatePinner, error) {
	return security.NewSPKIHashPinner(hashes...)
}

// NewPublicKeyPinner creates a certificate pinner from one or more DER-encoded PKIX public keys.
// Each key is hashed with SHA-256 internally.
// Convenience over NewSPKIHashPinner for callers already holding raw public key bytes.
//
// PIN BASIS CAVEAT: verification hashes the certificate's raw SubjectPublicKeyInfo bytes.
// Re-serializing a parsed key via x509.MarshalPKIXPublicKey can produce different DER than the wire,
// falsely rejecting every handshake —
// prefer pins taken from the certificate's RawSubjectPublicKeyInfo field directly.
//
// Returns an error if no valid public key is provided.
func NewPublicKeyPinner(publicKeys ...[]byte) (CertificatePinner, error) {
	return security.NewPublicKeyPinner(publicKeys...)
}

// NewCertificatePinnerChain combines multiple pinners into one;
// a certificate is accepted if ANY of the wrapped pinners accepts it.
// Use it to support multiple pinning strategies simultaneously,
// or to combine rotation keys built with different constructors.
//
// Returns a no-op pinner (accepts nothing) when called with no pinners.
func NewCertificatePinnerChain(pinners ...CertificatePinner) CertificatePinner {
	return security.NewCertificatePinnerChain(pinners...)
}
