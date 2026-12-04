//go:build examples

package main

import (
	"fmt"
	"log"

	"github.com/cybergodev/httpc"
)

// This example demonstrates RFC 7616 Digest authentication with httpc's
// stateless helpers. The library does not track nonce counts — your code
// drives the two-step challenge/response flow:
//
//  1. Request the protected resource and draw the 401 challenge.
//  2. ParseWWWAuthenticate decodes the WWW-Authenticate header.
//  3. BuildDigestAuthorization computes the Authorization value.
//  4. Repeat the request with that header (WithHeader or WithAuthFunc).

const (
	digestURL = "https://httpbin.org/digest-auth/auth/alice/wonderland"
	// The URI given to BuildDigestAuthorization is the request's path — the
	// server hashes the same request-target, so it must match exactly.
	digestURI  = "/digest-auth/auth/alice/wonderland"
	digestUser = "alice"
	digestPass = "wonderland"
)

func main() {
	fmt.Println("=== Digest Authentication (RFC 7616) Example ===")

	client, err := httpc.NewDefault()
	if err != nil {
		log.Fatalf("Failed to create client: %v\n", err)
	}
	defer func() { _ = client.Close() }()

	// Step 1: draw the challenge — httpbin replies 401 with WWW-Authenticate.
	resp, err := client.Get(digestURL)
	if err != nil {
		log.Printf("Challenge request failed: %v\n", err)
		return
	}
	if resp.StatusCode() != 401 {
		fmt.Printf("Unexpected status %d (expected the 401 challenge)\n", resp.StatusCode())
		return
	}
	fmt.Println("Step 1: challenge drawn (401)")
	fmt.Printf("  WWW-Authenticate: %.72s...\n", resp.Response.Headers.Get("WWW-Authenticate"))

	// Step 2: parse the challenge. Handles quoted-string escaping and
	// comma-separated multi-challenge headers (e.g. "Basic ..., Digest ...").
	challenge, err := httpc.ParseWWWAuthenticate(resp.Response.Headers.Get("WWW-Authenticate"))
	if err != nil {
		log.Printf("Parse challenge failed: %v\n", err)
		return
	}
	fmt.Printf("  realm=%q algorithm=%s qop=%q nonce=%.16s...\n",
		challenge.Realm, challenge.Algorithm, challenge.QOP, challenge.Nonce)

	// Step 3: build the Authorization value. nc is the nonce counter — this
	// is the first use of this nonce, so 1. The cnonce should be
	// unpredictable; NewDigestCNonce draws one from crypto/rand.
	cnonce, err := httpc.NewDigestCNonce()
	if err != nil {
		log.Printf("cnonce generation failed: %v\n", err)
		return
	}
	authorization, err := httpc.BuildDigestAuthorization(
		challenge, digestUser, digestPass, "GET", digestURI, cnonce, 1)
	if err != nil {
		// Unknown algorithm, auth-int-only qop, missing realm/nonce, ...
		log.Printf("Build Authorization failed: %v\n", err)
		return
	}

	// Step 4: repeat the request with the computed header.
	resp, err = client.Get(digestURL, httpc.WithHeader("Authorization", authorization))
	if err != nil {
		log.Printf("Authenticated request failed: %v\n", err)
		return
	}
	switch {
	case resp.IsSuccess():
		fmt.Printf("Step 4: [OK] authenticated — Status %d\n", resp.StatusCode())
	case resp.StatusCode() == 401:
		fmt.Println("Step 4: [X] still 401 — check the credentials and the URI match")
	default:
		fmt.Printf("Step 4: Status %d\n", resp.StatusCode())
	}

	fmt.Println("\nDigest helper notes:")
	fmt.Println("  - Supported algorithms: MD5 (default), MD5-sess, SHA-256, SHA-256-sess")
	fmt.Println("  - qop=auth and the legacy no-qop form; auth-int (body hashing) is rejected")
	fmt.Println("  - Statelessness is deliberate: track nc per nonce in YOUR session state")
	fmt.Println("  - On a stale=true challenge, redraw it and rebuild from the fresh nonce")
	fmt.Println("\n=== All Examples Completed ===")
}
