package httpc

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

// WithBasicAuth sets HTTP Basic Authentication using the provided username and password.
// Not captured into DomainClient session state (only header/cookie options are);
// re-apply per request, or use WithHeader if capture is wanted.
// Returns ErrInvalidCredentials if username is empty,
// or if username or password exceeds the maximum length or contains invalid characters.
func WithBasicAuth(username, password string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if username == "" {
			return fmt.Errorf("%w: username cannot be empty", ErrInvalidCredentials)
		}
		if err := validation.ValidateCredential(username, validation.MaxCredLen, true, "username"); err != nil {
			return fmt.Errorf("%w: invalid username: %w", ErrInvalidCredentials, err)
		}
		if err := validation.ValidateCredential(password, validation.MaxCredLen, false, "password"); err != nil {
			return fmt.Errorf("%w: invalid password: %w", ErrInvalidCredentials, err)
		}

		creds := username + ":" + password
		r.SetHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
		return nil
	})
}

// WithBearerToken sets the Authorization header to "Bearer <token>".
// Not captured into DomainClient session state (only header/cookie options are);
// re-apply per request, or use WithHeader if capture is wanted.
// Returns ErrInvalidCredentials if token is empty or fails token format validation.
func WithBearerToken(token string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if token == "" {
			return fmt.Errorf("%w: token cannot be empty", ErrInvalidCredentials)
		}
		if err := validation.ValidateToken(token); err != nil {
			return fmt.Errorf("%w: invalid token: %w", ErrInvalidCredentials, err)
		}

		r.SetHeader("Authorization", "Bearer "+token)
		return nil
	})
}

// WithAuthFunc installs a per-attempt dynamic Authorization hook:
// f runs before the request is built (so headers it writes are validated and serialized like any other),
// and again on every retry attempt, so time-based (HMAC signatures) or nonce-based schemes refresh naturally.
// f runs BEFORE WithOnRequest callbacks;
// an onRequest that also writes Authorization wins (SetHeader last-write semantics).
//
// The hook is the escape hatch for auth schemes beyond the built-in WithBasicAuth/WithBearerToken —
// typically paired with the stateless Digest helpers:
//
//	var challenge httpc.DigestChallenge
//	_, _ = client.Get(url, httpc.WithOnResponse(func(resp httpc.ResponseMutator) error {
//		challenge, _ = httpc.ParseWWWAuthenticate(resp.Headers().Get("WWW-Authenticate"))
//		return nil
//	}))
//	// Second request answers the challenge:
//	answerChallenge := func() error {
//		cnonce, err := httpc.NewDigestCNonce()
//		if err != nil {
//			return err
//		}
//		auth, err := httpc.BuildDigestAuthorization(challenge, "user", "pass", "GET", path, cnonce, 1)
//		if err != nil {
//			return err
//		}
//		_, err = client.Get(url, httpc.WithAuthFunc(func(ctx context.Context, req httpc.RequestMutator) error {
//			req.SetHeader("Authorization", auth)
//			return nil
//		}))
//		return err
//	}
//	_ = answerChallenge // invoke when issuing the follow-up request
//
// Semantics: the closure is NOT captured into Session/DomainClient state (only the named header options are);
// the engine holds a single auth slot, so a second WithAuthFunc on the same request
// silently REPLACES the first (last one wins) — compose multiple signers into one closure;
// cross-origin redirects strip the Authorization header exactly as for static auth options;
// a same-origin 307/308 keeps the ORIGINAL header —
// a digest's uri/nonce are bound to the first request,
// so expect the replay to draw a fresh 401.
//
// Returns an error if f is nil.
func WithAuthFunc(f func(ctx context.Context, req RequestMutator) error) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if f == nil {
			return ErrNilAuthFunc
		}
		setter, ok := r.(types.AuthFuncSetter)
		if !ok {
			return nil
		}
		setter.SetAuthFuncMutator(func(req RequestMutator) error {
			// The engine request exposes its (deadline-carrying) context;
			// the hook sees the same budget the attempt itself runs under.
			return f(req.Context(), req)
		})
		return nil
	})
}
