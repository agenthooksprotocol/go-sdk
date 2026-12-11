package auth

import (
	"context"
	"net/http"

	"golang.org/x/oauth2"
)

type tokenSourceProvider struct {
	source oauth2.TokenSource
}

// NewTokenSource adapts a standard golang.org/x/oauth2.TokenSource into an
// auth.Provider (also implementing PreemptiveProvider). It works with any
// oauth2.TokenSource, including oauth2.StaticTokenSource, oauth2.Config.TokenSource,
// and clientcredentials.Config.TokenSource.
func NewTokenSource(ts oauth2.TokenSource) Provider {
	return tokenSourceProvider{source: ts}
}

func (p tokenSourceProvider) Credential(ctx context.Context, _ Request) (Credential, error) {
	if err := ctx.Err(); err != nil {
		return Credential{}, redactError(ErrCredential, err)
	}
	if p.source == nil {
		return Credential{}, &Error{Code: CodeCredentialUnavailable}
	}
	tok, err := p.source.Token()
	if err != nil || tok == nil || !validBearer(tok.AccessToken) {
		return Credential{}, &Error{Code: CodeCredentialUnavailable}
	}
	return Credential{Type: "bearer", Token: tok.AccessToken}, nil
}

func (p tokenSourceProvider) PreemptiveCredential(ctx context.Context, r Request) (*Credential, error) {
	if p.source == nil {
		return nil, nil
	}
	cred, err := p.Credential(ctx, r)
	if err != nil {
		return nil, err
	}
	return &cred, nil
}

func (tokenSourceProvider) Challenge(context.Context, Request, Challenge) (*Credential, error) {
	return nil, nil
}

// NewTokenSourceRoundTripper returns an http.RoundTripper that authenticates
// outbound HTTP requests using the given oauth2.TokenSource.
func NewTokenSourceRoundTripper(ts oauth2.TokenSource, base http.RoundTripper) http.RoundTripper {
	return &oauth2.Transport{
		Source: ts,
		Base:   base,
	}
}
