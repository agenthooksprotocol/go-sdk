package oauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const defaultAssertionLifetime = 60 * time.Second

// PrivateKeyJWT implements RFC 7523 private_key_jwt client authentication
// using Go standard library cryptography (RS256, RS384, RS512, ES256, ES384).
type PrivateKeyJWT struct {
	// ClientID is the OAuth 2.0 client_id, used for both "iss" and "sub" claims.
	ClientID string
	// PrivateKeyPEM is a PEM-encoded PKCS#8, PKCS#1 RSA, or SEC 1 EC private key.
	// Either PrivateKeyPEM or Signer must be provided.
	PrivateKeyPEM []byte
	// Signer is an optional crypto.Signer (e.g. *rsa.PrivateKey, *ecdsa.PrivateKey,
	// or a KMS/HSM-backed signer). Takes precedence over PrivateKeyPEM if set.
	Signer crypto.Signer
	// Algorithm is the JWS signing algorithm: RS256, RS384, RS512, ES256, or ES384.
	// If empty, it is inferred from the key type (RS256 for RSA, ES256 for P-256,
	// ES384 for P-384).
	Algorithm string
	// KeyID is an optional JWS "kid" header parameter.
	KeyID string
	// Audience overrides the JWT "aud" claim. Defaults to the token endpoint URL.
	Audience string
	// Lifetime is the assertion validity duration. Defaults to 60 seconds.
	Lifetime time.Duration
	// Now optionally overrides time.Now for deterministic testing.
	Now func() time.Time
}

// Assertion builds and signs a compact JWS client assertion per RFC 7523 §3.
// If Audience is empty, tokenEndpoint is used as the "aud" claim.
func (p *PrivateKeyJWT) Assertion(tokenEndpoint string) (string, error) {
	if p == nil {
		return "", fmt.Errorf("oauth: nil PrivateKeyJWT")
	}
	if p.ClientID == "" {
		return "", fmt.Errorf("oauth: PrivateKeyJWT requires ClientID")
	}
	aud := p.Audience
	if aud == "" {
		aud = tokenEndpoint
	}
	if aud == "" {
		return "", fmt.Errorf("oauth: PrivateKeyJWT requires Audience or tokenEndpoint")
	}

	signer, err := p.resolveSigner()
	if err != nil {
		return "", err
	}
	alg, hashFunc, ecCoordSize, err := resolveSigningAlgorithm(signer, p.Algorithm)
	if err != nil {
		return "", err
	}

	nowFn := p.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	lifetime := p.Lifetime
	if lifetime <= 0 {
		lifetime = defaultAssertionLifetime
	}

	jti, err := randomJTI()
	if err != nil {
		return "", err
	}

	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid,omitempty"`
	}{
		Alg: alg,
		Typ: "JWT",
		Kid: p.KeyID,
	}
	claims := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Jti string `json:"jti"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{
		Iss: p.ClientID,
		Sub: p.ClientID,
		Aud: aud,
		Jti: jti,
		Iat: now.Unix(),
		Exp: now.Add(lifetime).Unix(),
	}

	headerBytes, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("oauth: marshal JWT header: %w", err)
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth: marshal JWT claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)

	digest, err := hashSigningInput([]byte(signingInput), hashFunc)
	if err != nil {
		return "", err
	}

	rawSig, err := signer.Sign(rand.Reader, digest, hashFunc)
	if err != nil {
		return "", fmt.Errorf("oauth: sign JWT assertion: %w", err)
	}

	sig := rawSig
	if ecCoordSize > 0 {
		sig, err = derToP1363(rawSig, ecCoordSize)
		if err != nil {
			return "", fmt.Errorf("oauth: encode ECDSA JWT signature: %w", err)
		}
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// AuthenticateClient implements ClientAuthenticator by signing a fresh RFC 7523
// client_assertion JWT and setting client_id, client_assertion_type, and
// client_assertion on the token request form.
func (p *PrivateKeyJWT) AuthenticateClient(_ context.Context, tokenEndpoint string, form url.Values, headers http.Header) error {
	assertion, err := p.Assertion(tokenEndpoint)
	if err != nil {
		return err
	}
	headers.Del("Authorization")
	form.Del("client_secret")
	form.Set("client_id", p.ClientID)
	form.Set("client_assertion_type", ClientAssertionTypeJWTBearer)
	form.Set("client_assertion", assertion)
	return nil
}

func (p *PrivateKeyJWT) resolveSigner() (crypto.Signer, error) {
	if p.Signer != nil {
		return p.Signer, nil
	}
	if len(p.PrivateKeyPEM) == 0 {
		return nil, fmt.Errorf("oauth: PrivateKeyJWT requires PrivateKeyPEM or Signer")
	}
	return parsePrivateKeyPEM(p.PrivateKeyPEM)
}

func parsePrivateKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("oauth: invalid private key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("oauth: PKCS#8 private key does not implement crypto.Signer")
		}
		return signer, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("oauth: unsupported private key format (expected PKCS#8, PKCS#1 RSA, or SEC 1 EC PEM)")
}

func resolveSigningAlgorithm(signer crypto.Signer, alg string) (string, crypto.Hash, int, error) {
	pub := signer.Public()
	if alg == "" {
		switch k := pub.(type) {
		case *rsa.PublicKey:
			alg = "RS256"
		case *ecdsa.PublicKey:
			switch k.Curve {
			case elliptic.P256():
				alg = "ES256"
			case elliptic.P384():
				alg = "ES384"
			default:
				return "", 0, 0, fmt.Errorf("oauth: unsupported ECDSA curve %s (supported: P-256, P-384)", k.Curve.Params().Name)
			}
		default:
			return "", 0, 0, fmt.Errorf("oauth: unsupported signer public key type %T", pub)
		}
	}

	switch alg {
	case "RS256":
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return "", 0, 0, fmt.Errorf("oauth: algorithm RS256 requires an RSA key, got %T", pub)
		}
		return "RS256", crypto.SHA256, 0, nil
	case "RS384":
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return "", 0, 0, fmt.Errorf("oauth: algorithm RS384 requires an RSA key, got %T", pub)
		}
		return "RS384", crypto.SHA384, 0, nil
	case "RS512":
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return "", 0, 0, fmt.Errorf("oauth: algorithm RS512 requires an RSA key, got %T", pub)
		}
		return "RS512", crypto.SHA512, 0, nil
	case "ES256":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P256() {
			return "", 0, 0, fmt.Errorf("oauth: algorithm ES256 requires a P-256 ECDSA key")
		}
		return "ES256", crypto.SHA256, 32, nil
	case "ES384":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P384() {
			return "", 0, 0, fmt.Errorf("oauth: algorithm ES384 requires a P-384 ECDSA key")
		}
		return "ES384", crypto.SHA384, 48, nil
	default:
		return "", 0, 0, fmt.Errorf("oauth: unsupported signing algorithm %q (supported: RS256, RS384, RS512, ES256, ES384)", alg)
	}
}

func hashSigningInput(input []byte, h crypto.Hash) ([]byte, error) {
	switch h {
	case crypto.SHA256:
		sum := sha256.Sum256(input)
		return sum[:], nil
	case crypto.SHA384:
		sum := sha512.Sum384(input)
		return sum[:], nil
	case crypto.SHA512:
		sum := sha512.Sum512(input)
		return sum[:], nil
	default:
		return nil, fmt.Errorf("oauth: unsupported hash %v", h)
	}
}

func derToP1363(derSig []byte, coordSize int) ([]byte, error) {
	var parsed struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(derSig, &parsed)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 || parsed.R == nil || parsed.S == nil || parsed.R.Sign() < 0 || parsed.S.Sign() < 0 {
		return nil, fmt.Errorf("invalid ASN.1 ECDSA signature")
	}
	if len(parsed.R.Bytes()) > coordSize || len(parsed.S.Bytes()) > coordSize {
		return nil, fmt.Errorf("ECDSA signature coordinate exceeds %d bytes", coordSize)
	}
	out := make([]byte, 2*coordSize)
	parsed.R.FillBytes(out[:coordSize])
	parsed.S.FillBytes(out[coordSize:])
	return out, nil
}

func randomJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("oauth: generate jti: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// PrivateKeyJWTConfig configures PrivateKeyJWTTokenSource for RFC 7523
// private_key_jwt client_credentials token acquisition.
type PrivateKeyJWTConfig struct {
	// ClientID is the OAuth 2.0 client_id.
	ClientID string
	// PrivateKeyPEM is a PEM-encoded PKCS#8, PKCS#1 RSA, or SEC 1 EC private key.
	PrivateKeyPEM []byte
	// Signer is an optional crypto.Signer (takes precedence over PrivateKeyPEM).
	Signer crypto.Signer
	// Algorithm is RS256, RS384, RS512, ES256, or ES384 (inferred from key if empty).
	Algorithm string
	// KeyID is an optional JWS "kid" header.
	KeyID string
	// Audience overrides the JWT "aud" claim (defaults to the token endpoint URL).
	Audience string
	// Lifetime overrides the assertion lifetime (defaults to 60s).
	Lifetime time.Duration
	// Now optionally overrides time.Now for testing.
	Now func() time.Time

	// TokenURL is the OAuth 2.0 token endpoint URL. If empty, discovered via Issuer or Resource.
	TokenURL string
	// Issuer is an optional authorization server issuer URL for RFC 8414 / OIDC discovery.
	Issuer string
	// Resource is an optional RFC 8707 resource indicator (also used for PRM discovery
	// when TokenURL and Issuer are empty).
	Resource string
	// Scopes are the OAuth 2.0 scopes to request.
	Scopes []string
	// EndpointParams are optional extra form parameters.
	EndpointParams url.Values
	// HTTPClient is used for discovery and token requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
	// Context is an optional base context for token requests. Defaults to context.Background().
	Context context.Context
	// AllowPrivateAddresses opts out of the default SSRF private/local address guard.
	AllowPrivateAddresses bool
}

// PrivateKeyJWTTokenSource returns a caching oauth2.TokenSource (wrapped with
// oauth2.ReuseTokenSource) that acquires access tokens using client_credentials
// authenticated with an RFC 7523 private_key_jwt client assertion.
func PrivateKeyJWTTokenSource(cfg PrivateKeyJWTConfig) oauth2.TokenSource {
	ts := &privateKeyJWTTokenSource{
		auth: &PrivateKeyJWT{
			ClientID:      cfg.ClientID,
			PrivateKeyPEM: append([]byte(nil), cfg.PrivateKeyPEM...),
			Signer:        cfg.Signer,
			Algorithm:     cfg.Algorithm,
			KeyID:         cfg.KeyID,
			Audience:      cfg.Audience,
			Lifetime:      cfg.Lifetime,
			Now:           cfg.Now,
		},
		resolver: newTokenEndpointResolver(cfg.TokenURL, cfg.Issuer, cfg.Resource, cfg.HTTPClient, cfg.AllowPrivateAddresses),
		resource: cfg.Resource,
		scopes:   append([]string(nil), cfg.Scopes...),
		params:   cloneValues(cfg.EndpointParams),
		client:   cfg.HTTPClient,
		ctx:      cfg.Context,
		allowPrv: cfg.AllowPrivateAddresses,
	}
	return oauth2.ReuseTokenSource(nil, ts)
}

type privateKeyJWTTokenSource struct {
	auth     *PrivateKeyJWT
	resolver *tokenEndpointResolver
	resource string
	scopes   []string
	params   url.Values
	client   *http.Client
	ctx      context.Context
	allowPrv bool
}

func (s *privateKeyJWTTokenSource) Token() (*oauth2.Token, error) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	tokenURL, err := s.resolver.resolve(ctx)
	if err != nil {
		return nil, err
	}
	form := cloneValues(s.params)
	form.Set("grant_type", GrantTypeClientCredentials)
	if len(s.scopes) > 0 {
		form.Set("scope", strings.Join(s.scopes, " "))
	}
	if s.resource != "" {
		form.Set("resource", s.resource)
	}
	return postTokenRequest(ctx, s.client, tokenURL, form, s.auth, s.allowPrv)
}

// JWTBearerConfig configures JWTBearerTokenSource for RFC 7523 §2.1
// jwt-bearer grant token acquisition (clientless workload identity / ID-JAG).
type JWTBearerConfig struct {
	// Assertion supplies the JWT authorization grant assertion on each token fetch
	// (e.g. a Kubernetes ServiceAccount JWT, cloud OIDC token, or ID-JAG).
	Assertion func(ctx context.Context) (string, error)
	// TokenURL is the OAuth 2.0 token endpoint URL. If empty, discovered via Issuer or Resource.
	TokenURL string
	// Issuer is an optional authorization server issuer URL for RFC 8414 / OIDC discovery.
	Issuer string
	// Resource is an optional RFC 8707 resource indicator (also used for PRM discovery
	// when TokenURL and Issuer are empty).
	Resource string
	// Scopes are the OAuth 2.0 scopes to request.
	Scopes []string
	// ClientAuth optionally authenticates the client on the token request.
	// Leave nil for clientless workload identity flows.
	ClientAuth ClientAuthenticator
	// EndpointParams are optional extra form parameters.
	EndpointParams url.Values
	// HTTPClient is used for discovery and token requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
	// Context is an optional base context for token requests. Defaults to context.Background().
	Context context.Context
	// AllowPrivateAddresses opts out of the default SSRF private/local address guard.
	AllowPrivateAddresses bool
}

// JWTBearerTokenSource returns a caching oauth2.TokenSource (wrapped with
// oauth2.ReuseTokenSource) that acquires access tokens using RFC 7523
// grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer.
func JWTBearerTokenSource(cfg JWTBearerConfig) oauth2.TokenSource {
	ts := &jwtBearerTokenSource{
		assertion:  cfg.Assertion,
		resolver:   newTokenEndpointResolver(cfg.TokenURL, cfg.Issuer, cfg.Resource, cfg.HTTPClient, cfg.AllowPrivateAddresses),
		resource:   cfg.Resource,
		scopes:     append([]string(nil), cfg.Scopes...),
		clientAuth: cfg.ClientAuth,
		params:     cloneValues(cfg.EndpointParams),
		client:     cfg.HTTPClient,
		ctx:        cfg.Context,
		allowPrv:   cfg.AllowPrivateAddresses,
	}
	return oauth2.ReuseTokenSource(nil, ts)
}

type jwtBearerTokenSource struct {
	assertion  func(ctx context.Context) (string, error)
	resolver   *tokenEndpointResolver
	resource   string
	scopes     []string
	clientAuth ClientAuthenticator
	params     url.Values
	client     *http.Client
	ctx        context.Context
	allowPrv   bool
}

func (s *jwtBearerTokenSource) Token() (*oauth2.Token, error) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if s.assertion == nil {
		return nil, fmt.Errorf("oauth: JWTBearerTokenSource requires Assertion callback")
	}
	tokenURL, err := s.resolver.resolve(ctx)
	if err != nil {
		return nil, err
	}
	assertion, err := s.assertion(ctx)
	if err != nil {
		return nil, fmt.Errorf("oauth: obtain jwt-bearer assertion: %w", err)
	}
	if assertion == "" {
		return nil, fmt.Errorf("oauth: jwt-bearer assertion is empty")
	}

	form := cloneValues(s.params)
	form.Set("grant_type", GrantTypeJWTBearer)
	form.Set("assertion", assertion)
	if len(s.scopes) > 0 {
		form.Set("scope", strings.Join(s.scopes, " "))
	}
	if s.resource != "" {
		form.Set("resource", s.resource)
	}
	return postTokenRequest(ctx, s.client, tokenURL, form, s.clientAuth, s.allowPrv)
}

// TokenExchangeConfig configures TokenExchangeTokenSource for RFC 8693
// OAuth 2.0 Token Exchange (including Enterprise-Managed Authorization / ID-JAG).
type TokenExchangeConfig struct {
	// SubjectToken supplies the security token representing the identity of the
	// party on behalf of whom the request is being made (required).
	SubjectToken func(ctx context.Context) (string, error)
	// SubjectTokenType is the URN identifying the type of SubjectToken (required,
	// e.g. TokenTypeIDToken, TokenTypeAccessToken, TokenTypeJWT).
	SubjectTokenType string
	// ActorToken optionally supplies a security token representing the acting party.
	ActorToken func(ctx context.Context) (string, error)
	// ActorTokenType is the URN identifying the type of ActorToken (required if
	// ActorToken returns a non-empty token).
	ActorTokenType string
	// RequestedTokenType is an optional URN for the requested token type
	// (e.g. TokenTypeIDJAG, TokenTypeAccessToken).
	RequestedTokenType string
	// Resource is an optional RFC 8707 resource indicator (also used for PRM discovery
	// when TokenURL and Issuer are empty).
	Resource string
	// Audience is an optional logical target service / authorization server identifier
	// per RFC 8693 §2.1 (used in ID-JAG / Enterprise-Managed Authorization).
	Audience string
	// Scopes are the OAuth 2.0 scopes to request.
	Scopes []string
	// TokenURL is the OAuth 2.0 token endpoint URL. If empty, discovered via Issuer or Resource.
	TokenURL string
	// Issuer is an optional authorization server issuer URL for RFC 8414 / OIDC discovery.
	Issuer string
	// ClientAuth optionally authenticates the client on the token exchange request.
	ClientAuth ClientAuthenticator
	// EndpointParams are optional extra form parameters.
	EndpointParams url.Values
	// HTTPClient is used for discovery and token requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
	// Context is an optional base context for token requests. Defaults to context.Background().
	Context context.Context
	// AllowPrivateAddresses opts out of the default SSRF private/local address guard.
	AllowPrivateAddresses bool
}

// TokenExchangeTokenSource returns a caching oauth2.TokenSource (wrapped with
// oauth2.ReuseTokenSource) that exchanges tokens using RFC 8693
// grant_type=urn:ietf:params:oauth:grant-type:token-exchange.
//
// Additional response fields such as "issued_token_type" are attached to the
// returned *oauth2.Token and can be read via tok.Extra("issued_token_type").
func TokenExchangeTokenSource(cfg TokenExchangeConfig) oauth2.TokenSource {
	ts := &tokenExchangeTokenSource{
		subjectToken:       cfg.SubjectToken,
		subjectTokenType:   cfg.SubjectTokenType,
		actorToken:         cfg.ActorToken,
		actorTokenType:     cfg.ActorTokenType,
		requestedTokenType: cfg.RequestedTokenType,
		resource:           cfg.Resource,
		audience:           cfg.Audience,
		scopes:             append([]string(nil), cfg.Scopes...),
		resolver:           newTokenEndpointResolver(cfg.TokenURL, cfg.Issuer, cfg.Resource, cfg.HTTPClient, cfg.AllowPrivateAddresses),
		clientAuth:         cfg.ClientAuth,
		params:             cloneValues(cfg.EndpointParams),
		client:             cfg.HTTPClient,
		ctx:                cfg.Context,
		allowPrv:           cfg.AllowPrivateAddresses,
	}
	return oauth2.ReuseTokenSource(nil, ts)
}

type tokenExchangeTokenSource struct {
	subjectToken       func(ctx context.Context) (string, error)
	subjectTokenType   string
	actorToken         func(ctx context.Context) (string, error)
	actorTokenType     string
	requestedTokenType string
	resource           string
	audience           string
	scopes             []string
	resolver           *tokenEndpointResolver
	clientAuth         ClientAuthenticator
	params             url.Values
	client             *http.Client
	ctx                context.Context
	allowPrv           bool
}

func (s *tokenExchangeTokenSource) Token() (*oauth2.Token, error) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if s.subjectToken == nil {
		return nil, fmt.Errorf("oauth: TokenExchangeTokenSource requires SubjectToken callback")
	}
	if s.subjectTokenType == "" {
		return nil, fmt.Errorf("oauth: TokenExchangeTokenSource requires SubjectTokenType")
	}
	tokenURL, err := s.resolver.resolve(ctx)
	if err != nil {
		return nil, err
	}
	subj, err := s.subjectToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("oauth: obtain subject_token: %w", err)
	}
	if subj == "" {
		return nil, fmt.Errorf("oauth: subject_token is empty")
	}

	form := cloneValues(s.params)
	form.Set("grant_type", GrantTypeTokenExchange)
	form.Set("subject_token", subj)
	form.Set("subject_token_type", s.subjectTokenType)

	if s.actorToken != nil {
		actor, err := s.actorToken(ctx)
		if err != nil {
			return nil, fmt.Errorf("oauth: obtain actor_token: %w", err)
		}
		if actor != "" {
			if s.actorTokenType == "" {
				return nil, fmt.Errorf("oauth: ActorTokenType is required when ActorToken is provided")
			}
			form.Set("actor_token", actor)
			form.Set("actor_token_type", s.actorTokenType)
		}
	}
	if s.requestedTokenType != "" {
		form.Set("requested_token_type", s.requestedTokenType)
	}
	if s.resource != "" {
		form.Set("resource", s.resource)
	}
	if s.audience != "" {
		form.Set("audience", s.audience)
	}
	if len(s.scopes) > 0 {
		form.Set("scope", strings.Join(s.scopes, " "))
	}

	return postTokenRequest(ctx, s.client, tokenURL, form, s.clientAuth, s.allowPrv)
}

type tokenEndpointResolver struct {
	mu           sync.Mutex
	tokenURL     string
	issuer       string
	resource     string
	client       *http.Client
	allowPrivate bool
}

func newTokenEndpointResolver(tokenURL, issuer, resource string, client *http.Client, allowPrivate bool) *tokenEndpointResolver {
	return &tokenEndpointResolver{
		tokenURL:     tokenURL,
		issuer:       issuer,
		resource:     resource,
		client:       client,
		allowPrivate: allowPrivate,
	}
}

func (r *tokenEndpointResolver) resolve(ctx context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.tokenURL != "" {
		if err := ValidateEndpointURL(r.tokenURL, r.allowPrivate); err != nil {
			return "", err
		}
		return r.tokenURL, nil
	}

	issuer := r.issuer
	if issuer == "" && r.resource != "" {
		prm, err := DiscoverProtectedResourceMetadata(ctx, r.client, r.resource, "", r.allowPrivate)
		if err != nil {
			return "", err
		}
		issuer = prm.AuthorizationServers[0]
	}
	if issuer == "" {
		return "", fmt.Errorf("oauth: TokenURL, Issuer, or Resource is required")
	}

	asMeta, err := DiscoverAuthorizationServerMetadata(ctx, r.client, issuer, r.allowPrivate)
	if err != nil {
		return "", err
	}
	r.tokenURL = asMeta.TokenEndpoint
	return r.tokenURL, nil
}

func postTokenRequest(ctx context.Context, client *http.Client, tokenURL string, form url.Values, clientAuth ClientAuthenticator, allowPrivate bool) (*oauth2.Token, error) {
	if err := ValidateEndpointURL(tokenURL, allowPrivate); err != nil {
		return nil, err
	}
	headers := make(http.Header)
	headers.Set("Content-Type", "application/x-www-form-urlencoded")
	headers.Set("Accept", "application/json")

	if clientAuth != nil {
		if err := clientAuth.AuthenticateClient(ctx, tokenURL, form, headers); err != nil {
			return nil, err
		}
	}

	encoded := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	req.ContentLength = int64(len(encoded))

	httpClient := guardedHTTPClient(client, allowPrivate)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var errResp struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
			if errResp.Description != "" {
				return nil, fmt.Errorf("oauth: token endpoint returned %d (%s: %s)", resp.StatusCode, errResp.Error, errResp.Description)
			}
			return nil, fmt.Errorf("oauth: token endpoint returned %d (%s)", resp.StatusCode, errResp.Error)
		}
		return nil, fmt.Errorf("oauth: token endpoint returned status %d", resp.StatusCode)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("oauth: decode token response: %w", err)
	}

	var parsed struct {
		AccessToken  string  `json:"access_token"`
		TokenType    string  `json:"token_type"`
		RefreshToken string  `json:"refresh_token"`
		ExpiresIn    float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("oauth: decode token response: %w", err)
	}
	if parsed.AccessToken == "" {
		return nil, fmt.Errorf("oauth: token endpoint response missing access_token")
	}
	tokenType := parsed.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	tok := &oauth2.Token{
		AccessToken:  parsed.AccessToken,
		TokenType:    tokenType,
		RefreshToken: parsed.RefreshToken,
	}
	if parsed.ExpiresIn > 0 {
		tok.Expiry = time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second)
	}
	return tok.WithExtra(raw), nil
}

func cloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}
