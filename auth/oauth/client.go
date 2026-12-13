package oauth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/agenthooksprotocol/go-sdk/auth"
	"github.com/agenthooksprotocol/go-sdk/internal/authutil"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// AuthorizeFunc performs the interactive portion of an OAuth 2.1 authorization
// code flow. It receives the full authorization URL (with PKCE S256 challenge,
// state, and RFC 8707 resource indicator) and returns the authorization code
// and state returned to the redirect URI.
type AuthorizeFunc func(ctx context.Context, authURL string) (code, state string, err error)

type authorizationIssuer struct {
	issuer   string
	required bool
}

// AuthorizationResponseIssuer returns the selected issuer and whether the
// server advertises RFC 9207 in an AuthorizeFunc context. Reject callbacks
// missing a required iss or carrying a different issuer. Outside AuthorizeFunc
// the issuer is empty.
func AuthorizationResponseIssuer(ctx context.Context) (issuer string, required bool) {
	selected, _ := ctx.Value(authorizationIssuer{}).(authorizationIssuer)
	return selected.issuer, selected.required
}

// Options configures an MCP-aligned OAuth 2.1 RoundTripper.
type Options struct {
	// Base is the underlying transport for resource requests. Defaults to http.DefaultTransport.
	Base http.RoundTripper
	// HTTPClient is used for discovery, dynamic client registration, and token
	// requests. Defaults to an http.Client using Base.
	HTTPClient *http.Client
	// Store persists tokens and registered client info. Defaults to NewInMemoryTokenStore().
	Store TokenStore

	// Pre-registered client credentials (highest priority).
	ClientID     string
	ClientSecret string

	// ClientAuth optionally overrides token endpoint client authentication
	// (e.g. *PrivateKeyJWT for RFC 7523 private_key_jwt, ClientSecretBasic,
	// ClientSecretPost, or a custom ClientAuthenticatorFunc).
	ClientAuth ClientAuthenticator

	// ClientMetadataURL is an HTTPS Client ID Metadata Document (CIMD) URL, used
	// when no pre-registered ClientID is configured and the authorization server
	// advertises client_id_metadata_document_supported: true.
	ClientMetadataURL string

	// ClientMetadata is used for RFC 7591 Dynamic Client Registration when neither
	// pre-registered credentials nor CIMD are available.
	ClientMetadata *ClientMetadata

	// RedirectURL is the OAuth redirect URI for authorization_code flows.
	// Per MCP 2025-11-25, HTTPS URLs and loopback HTTP URLs (127.0.0.1, [::1],
	// localhost) are permitted.
	RedirectURL string

	// Scopes are the default OAuth scopes to request.
	Scopes []string
	// Resource overrides the RFC 8707 resource indicator. Defaults to the
	// canonical resource URL from Protected Resource Metadata or the request URL.
	Resource string
	// GrantType selects GrantTypeAuthorizationCode (default) or GrantTypeClientCredentials.
	GrantType string
	// Authorize handles the interactive browser/callback step for authorization_code grants.
	Authorize AuthorizeFunc

	// AllowPrivateAddresses permits non-HTTPS and private/local/link-local
	// endpoints during discovery, registration, and token exchange (SSRF guard
	// opt-in for local development and tests). Defaults to false.
	AllowPrivateAddresses bool

	// AllowLocalHTTP permits HTTP for loopback/localhost endpoints during discovery
	// and token exchange.
	//
	// Deprecated: Use AllowPrivateAddresses.
	AllowLocalHTTP bool
}

// RoundTripper is an http.RoundTripper that transparently handles MCP 2025-11-25
// OAuth 2.1 discovery, registration, PKCE S256 / client_credentials token
// acquisition, token refresh, and 403 insufficient_scope step-up.
type RoundTripper struct {
	opts       Options
	base       http.RoundTripper
	httpClient *http.Client
	store      TokenStore

	mu           sync.Mutex
	prm          *auth.ProtectedResourceMetadata
	asMeta       *AuthorizationServerMetadata
	resource     string
	activeScopes []string
}

// NewRoundTripper creates a new OAuth 2.1 RoundTripper.
func NewRoundTripper(opts Options) *RoundTripper {
	base := opts.Base
	if base == nil {
		base = http.DefaultTransport
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Transport: base}
	}
	store := opts.Store
	if store == nil {
		store = NewInMemoryTokenStore()
	}
	if opts.GrantType == "" {
		opts.GrantType = GrantTypeAuthorizationCode
	}
	opts.Scopes = append([]string(nil), opts.Scopes...)
	return &RoundTripper{
		opts:         opts,
		base:         base,
		httpClient:   httpClient,
		store:        store,
		activeScopes: append([]string(nil), opts.Scopes...),
	}
}

// NewClient returns an *http.Client backed by NewRoundTripper(opts).
func NewClient(opts Options) *http.Client {
	return &http.Client{Transport: NewRoundTripper(opts)}
}

// RoundTrip attaches OAuth bearer tokens to outbound requests and handles 401
// Unauthorized and 403 insufficient_scope challenges with at most one replay.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("oauth: nil request or URL")
	}
	// Respect an explicit Authorization header set by the caller.
	if req.Header.Get("Authorization") != "" {
		return rt.base.RoundTrip(req)
	}

	ctx := req.Context()
	bodyBytes, hasBody, err := bufferRequestBody(req)
	if err != nil {
		return nil, err
	}

	// Attempt to attach a cached or refreshed token before the first request.
	usedToken, err := rt.cachedOrRefreshedToken(ctx)
	if err != nil {
		return nil, err
	}

	attemptReq := cloneRequestWithBody(req, bodyBytes, hasBody)
	if usedToken != "" {
		attemptReq.Header.Set("Authorization", "Bearer "+usedToken)
	}

	resp, err := rt.base.RoundTrip(attemptReq)
	if err != nil {
		return nil, err
	}

	challenge, ok := parseAuthChallenge(resp)
	if !ok {
		return resp, nil
	}

	// Handle 401 Unauthorized or 403 insufficient_scope challenge and replay once.
	newToken, err := rt.handleChallenge(ctx, req.URL.String(), usedToken, challenge)
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	if newToken == "" {
		return resp, nil
	}
	resp.Body.Close()

	retryReq := cloneRequestWithBody(req, bodyBytes, hasBody)
	retryReq.Header.Set("Authorization", "Bearer "+newToken)
	return rt.base.RoundTrip(retryReq)
}

type authChallenge struct {
	statusCode          int
	resourceMetadataURL string
	errorCode           string
	scopes              []string
}

func parseAuthChallenge(resp *http.Response) (authChallenge, bool) {
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		return authChallenge{}, false
	}
	raw := strings.Join(resp.Header.Values("WWW-Authenticate"), ",")
	ch := authChallenge{statusCode: resp.StatusCode}
	if raw != "" {
		if parsed, ok := authutil.ParseWWWAuthenticate(raw); ok {
			for _, c := range parsed {
				if !strings.EqualFold(c.Scheme, "Bearer") {
					continue
				}
				if v := c.Params["resource_metadata"]; v != "" {
					ch.resourceMetadataURL = v
				}
				if v := c.Params["error"]; v != "" {
					ch.errorCode = v
				}
				if v := c.Params["scope"]; v != "" {
					ch.scopes = strings.Fields(v)
				}
				break
			}
		}
	}
	if resp.StatusCode == http.StatusForbidden && ch.errorCode != "insufficient_scope" {
		return authChallenge{}, false
	}
	return ch, true
}

func (rt *RoundTripper) cachedOrRefreshedToken(ctx context.Context) (string, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	tok, err := rt.store.GetTokens(ctx)
	if err != nil || tok == nil {
		return "", err
	}
	if tok.Valid() {
		return tok.AccessToken, nil
	}
	if tok.RefreshToken != "" && rt.asMeta != nil {
		refreshed, err := rt.refreshTokenLocked(ctx, tok)
		if err != nil {
			return "", err
		}
		if refreshed.Valid() {
			return refreshed.AccessToken, nil
		}
	}
	return "", nil
}

func (rt *RoundTripper) handleChallenge(ctx context.Context, requestURL, failedToken string, ch authChallenge) (string, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	// If another goroutine already refreshed/acquired a newer valid token for a 401, reuse it.
	if ch.statusCode == http.StatusUnauthorized {
		if current, err := rt.store.GetTokens(ctx); err == nil && current != nil && current.Valid() && current.AccessToken != failedToken {
			return current.AccessToken, nil
		}
	}

	if err := rt.ensureDiscoveryLocked(ctx, requestURL, ch.resourceMetadataURL); err != nil {
		return "", err
	}

	// On 401 (not 403 insufficient_scope), try refreshing first if we have a refresh token.
	if ch.statusCode == http.StatusUnauthorized {
		if current, err := rt.store.GetTokens(ctx); err == nil && current != nil && current.RefreshToken != "" {
			refreshed, err := rt.refreshTokenLocked(ctx, current)
			if err != nil {
				return "", err
			}
			return refreshed.AccessToken, nil
		}
	}

	scopes := rt.selectScopesLocked(ch)
	tok, err := rt.acquireTokenLocked(ctx, scopes)
	if err != nil {
		return "", err
	}
	if err := rt.store.SaveTokens(ctx, tok); err != nil {
		return "", err
	}
	rt.activeScopes = scopes
	return tok.AccessToken, nil
}

func (rt *RoundTripper) allowPrivate() bool {
	return rt.opts.AllowPrivateAddresses || rt.opts.AllowLocalHTTP
}

func (rt *RoundTripper) ensureDiscoveryLocked(ctx context.Context, requestURL, resourceMetadataURL string) error {
	if rt.asMeta != nil && resourceMetadataURL == "" {
		return nil
	}
	allowPrivate := rt.allowPrivate()
	prm, err := DiscoverProtectedResourceMetadata(ctx, rt.httpClient, requestURL, resourceMetadataURL, allowPrivate)
	if err != nil {
		return err
	}
	asMeta, err := DiscoverAuthorizationServerMetadata(ctx, rt.httpClient, prm.AuthorizationServers[0], allowPrivate)
	if err != nil {
		return err
	}
	resource, err := resourceIndicator(cmp.Or(rt.opts.Resource, prm.Resource, requestURL))
	if err != nil {
		return err
	}
	rt.prm = prm
	rt.asMeta = asMeta
	rt.resource = resource
	return nil
}

func (rt *RoundTripper) selectScopesLocked(ch authChallenge) []string {
	if ch.statusCode == http.StatusForbidden && len(ch.scopes) > 0 {
		// Step-up: union previously active/configured scopes with newly required scopes.
		merged := append([]string(nil), rt.activeScopes...)
		for _, s := range ch.scopes {
			if !slices.Contains(merged, s) {
				merged = append(merged, s)
			}
		}
		return merged
	}
	if len(ch.scopes) > 0 {
		return append([]string(nil), ch.scopes...)
	}
	if len(rt.opts.Scopes) > 0 {
		return append([]string(nil), rt.opts.Scopes...)
	}
	if rt.prm != nil && len(rt.prm.ScopesSupported) > 0 {
		return append([]string(nil), rt.prm.ScopesSupported...)
	}
	return nil
}

func (rt *RoundTripper) resolveClientInfoLocked(ctx context.Context) (*ClientInfo, error) {
	// 1. Pre-registered client credentials (or ClientID from PrivateKeyJWT).
	if rt.opts.ClientID != "" {
		return &ClientInfo{
			ClientID:     rt.opts.ClientID,
			ClientSecret: rt.opts.ClientSecret,
		}, nil
	}
	if pkj, ok := rt.opts.ClientAuth.(*PrivateKeyJWT); ok && pkj != nil && pkj.ClientID != "" {
		return &ClientInfo{ClientID: pkj.ClientID}, nil
	}
	// Previously stored client info (e.g., from an earlier DCR).
	if info, err := rt.store.GetClientInfo(ctx); err != nil {
		return nil, err
	} else if info != nil && info.ClientID != "" {
		return info, nil
	}
	allowPrivate := rt.allowPrivate()
	// 2. Client ID Metadata Document (CIMD) per MCP 2025-11-25.
	if rt.opts.ClientMetadataURL != "" && rt.asMeta.ClientIDMetadataDocumentSupported {
		if err := ValidateEndpointURL(rt.opts.ClientMetadataURL, allowPrivate); err != nil {
			return nil, fmt.Errorf("oauth: invalid client metadata URL: %w", err)
		}
		return &ClientInfo{ClientID: rt.opts.ClientMetadataURL}, nil
	}
	// 3. Dynamic Client Registration (RFC 7591).
	if rt.asMeta.RegistrationEndpoint != "" && rt.opts.ClientMetadata != nil {
		meta := *rt.opts.ClientMetadata
		if len(meta.RedirectURIs) == 0 && rt.opts.RedirectURL != "" {
			meta.RedirectURIs = []string{rt.opts.RedirectURL}
		}
		info, err := RegisterClient(ctx, rt.httpClient, rt.asMeta.RegistrationEndpoint, &meta, allowPrivate)
		if err != nil {
			return nil, err
		}
		if err := rt.store.SaveClientInfo(ctx, info); err != nil {
			return nil, err
		}
		return info, nil
	}
	if rt.opts.ClientAuth != nil {
		return &ClientInfo{}, nil
	}
	return nil, fmt.Errorf("oauth: no client credentials, CIMD, or dynamic client registration available")
}

func (rt *RoundTripper) acquireTokenLocked(ctx context.Context, scopes []string) (*oauth2.Token, error) {
	allowPrivate := rt.allowPrivate()
	if err := ValidateEndpointURL(rt.asMeta.TokenEndpoint, allowPrivate); err != nil {
		return nil, fmt.Errorf("oauth: invalid token endpoint: %w", err)
	}
	clientInfo, err := rt.resolveClientInfoLocked(ctx)
	if err != nil {
		return nil, err
	}
	oauthCtx := rt.oauth2Context(ctx, rt.resource)

	switch rt.opts.GrantType {
	case GrantTypeClientCredentials:
		if rt.opts.ClientAuth != nil {
			form := url.Values{"grant_type": {GrantTypeClientCredentials}}
			if len(scopes) > 0 {
				form.Set("scope", strings.Join(scopes, " "))
			}
			if rt.resource != "" {
				form.Set("resource", rt.resource)
			}
			return postTokenRequest(ctx, rt.httpClient, rt.asMeta.TokenEndpoint, form, rt.opts.ClientAuth, allowPrivate)
		}
		cfg := clientcredentials.Config{
			AuthStyle:    tokenAuthStyle(clientInfo, rt.asMeta),
			ClientID:     clientInfo.ClientID,
			ClientSecret: clientInfo.ClientSecret,
			TokenURL:     rt.asMeta.TokenEndpoint,
			Scopes:       scopes,
		}
		if rt.resource != "" {
			cfg.EndpointParams = url.Values{"resource": {rt.resource}}
		}
		token, err := cfg.Token(oauthCtx)
		return token, tokenError(err, false)

	case GrantTypeAuthorizationCode:
		if rt.opts.Authorize == nil {
			return nil, fmt.Errorf("oauth: Authorize callback is required for authorization_code flow")
		}
		if err := ValidateEndpointURL(rt.asMeta.AuthorizationEndpoint, allowPrivate); err != nil {
			return nil, fmt.Errorf("oauth: authorization server metadata missing valid authorization_endpoint: %w", err)
		}
		if methods := rt.asMeta.CodeChallengeMethodsSupported; methods != nil && !slices.Contains(methods, "S256") {
			return nil, fmt.Errorf("oauth: authorization server does not advertise PKCE S256 support")
		}
		if rt.opts.RedirectURL != "" {
			if err := ValidateRedirectURL(rt.opts.RedirectURL); err != nil {
				return nil, err
			}
		}
		cfg := oauth2.Config{
			ClientID:     clientInfo.ClientID,
			ClientSecret: clientInfo.ClientSecret,
			RedirectURL:  rt.opts.RedirectURL,
			Scopes:       scopes,
			Endpoint: oauth2.Endpoint{
				AuthStyle: tokenAuthStyle(clientInfo, rt.asMeta),
				AuthURL:   rt.asMeta.AuthorizationEndpoint,
				TokenURL:  rt.asMeta.TokenEndpoint,
			},
		}
		verifier := oauth2.GenerateVerifier()
		state, err := randomState()
		if err != nil {
			return nil, err
		}
		authOpts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
		exchangeOpts := []oauth2.AuthCodeOption{oauth2.VerifierOption(verifier)}
		if rt.resource != "" {
			authOpts = append(authOpts, oauth2.SetAuthURLParam("resource", rt.resource))
			exchangeOpts = append(exchangeOpts, oauth2.SetAuthURLParam("resource", rt.resource))
		}
		authURL := cfg.AuthCodeURL(state, authOpts...)
		supported := rt.asMeta.AuthorizationResponseISSParameterSupported
		selected := authorizationIssuer{issuer: rt.asMeta.Issuer, required: supported != nil && *supported}
		code, returnedState, err := rt.opts.Authorize(context.WithValue(ctx, authorizationIssuer{}, selected), authURL)
		if err != nil {
			return nil, err
		}
		if returnedState != state {
			return nil, fmt.Errorf("oauth: authorization state mismatch")
		}
		if code == "" {
			return nil, fmt.Errorf("oauth: empty authorization code")
		}
		token, err := cfg.Exchange(oauthCtx, code, exchangeOpts...)
		return token, tokenError(err, false)

	default:
		return nil, fmt.Errorf("oauth: unsupported grant type %q", rt.opts.GrantType)
	}
}

func (rt *RoundTripper) refreshTokenLocked(ctx context.Context, current *oauth2.Token) (*oauth2.Token, error) {
	clientInfo, err := rt.resolveClientInfoLocked(ctx)
	if err != nil {
		return nil, err
	}
	refreshed, err := rt.exchangeRefresh(ctx, rt.asMeta, rt.resource, clientInfo, current.RefreshToken)
	if err != nil {
		return nil, err
	}
	if err := rt.store.SaveTokens(ctx, refreshed); err != nil {
		return nil, err
	}
	return refreshed, nil
}

// Pin one style: x/oauth2 auto-detection retries failed requests, including
// throttled requests and one-use authorization codes or rotating grants.
func tokenAuthStyle(client *ClientInfo, meta *AuthorizationServerMetadata) oauth2.AuthStyle {
	methods := meta.TokenEndpointAuthMethodsSupported
	if client.ClientSecret == "" || (slices.Contains(methods, "client_secret_post") && !slices.Contains(methods, "client_secret_basic")) {
		return oauth2.AuthStyleInParams
	}
	return oauth2.AuthStyleInHeader
}

func (rt *RoundTripper) exchangeRefresh(ctx context.Context, meta *AuthorizationServerMetadata, resource string, client *ClientInfo, refreshToken string) (*oauth2.Token, error) {
	cfg := oauth2.Config{
		ClientID:     client.ClientID,
		ClientSecret: client.ClientSecret,
		Endpoint:     oauth2.Endpoint{TokenURL: meta.TokenEndpoint, AuthStyle: tokenAuthStyle(client, meta)},
	}
	current := &oauth2.Token{RefreshToken: refreshToken}
	refreshed, err := cfg.TokenSource(rt.oauth2Context(ctx, resource), current).Token()
	return refreshed, tokenError(err, true)
}

// oauth2Context attaches rt.httpClient to ctx for golang.org/x/oauth2,
// enforcing SSRF endpoint validation, injecting the RFC 8707 resource parameter
// into token requests, and applying any configured ClientAuthenticator.
func (rt *RoundTripper) oauth2Context(ctx context.Context, resource string) context.Context {
	allowPrivate := rt.allowPrivate()
	client := guardedHTTPClient(rt.httpClient, allowPrivate)
	if resource != "" || rt.opts.ClientAuth != nil || !allowPrivate {
		base := client.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		copied := *client
		copied.Transport = &tokenRequestTransport{
			base:         base,
			resource:     resource,
			clientAuth:   rt.opts.ClientAuth,
			allowPrivate: allowPrivate,
		}
		client = &copied
	}
	return context.WithValue(ctx, oauth2.HTTPClient, client)
}

type tokenRequestTransport struct {
	base         http.RoundTripper
	resource     string
	clientAuth   ClientAuthenticator
	allowPrivate bool
}

func (t *tokenRequestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := ValidateEndpointURL(req.URL.String(), t.allowPrivate); err != nil {
		return nil, err
	}
	if req.Method == http.MethodPost && req.Body != nil && strings.HasPrefix(req.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		raw, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		vals, err := url.ParseQuery(string(raw))
		if err == nil {
			modified := false
			if t.resource != "" && vals.Get("resource") == "" {
				vals.Set("resource", t.resource)
				modified = true
			}
			cloned := req.Clone(req.Context())
			if t.clientAuth != nil {
				if err := t.clientAuth.AuthenticateClient(req.Context(), req.URL.String(), vals, cloned.Header); err != nil {
					return nil, err
				}
				modified = true
			}
			if modified {
				encoded := vals.Encode()
				cloned.Body = io.NopCloser(strings.NewReader(encoded))
				cloned.ContentLength = int64(len(encoded))
				return t.base.RoundTrip(cloned)
			}
		}
		cloned := req.Clone(req.Context())
		cloned.Body = io.NopCloser(bytes.NewReader(raw))
		cloned.ContentLength = int64(len(raw))
		return t.base.RoundTrip(cloned)
	}
	return t.base.RoundTrip(req)
}

// ValidateRedirectURL validates an OAuth redirect URI per MCP 2025-11-25:
// HTTPS URIs and loopback HTTP URIs (127.0.0.1, [::1], and localhost) are allowed.
func ValidateRedirectURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("oauth: invalid redirect URL %q", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("oauth: redirect URL %q must use https or loopback http (127.0.0.1, [::1], localhost)", raw)
}

// RFC 8707 audiences may be compared literally, including query and port.
func resourceIndicator(raw string) (string, error) {
	resource, _, _ := strings.Cut(raw, "#")
	if resource == "" || strings.IndexFunc(resource, func(r rune) bool { return r <= ' ' || r == 127 }) >= 0 {
		return "", fmt.Errorf("oauth: invalid resource URI")
	}
	return resource, nil
}

func randomState() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func bufferRequestBody(req *http.Request) ([]byte, bool, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, false, nil
	}
	data, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func cloneRequestWithBody(req *http.Request, body []byte, hasBody bool) *http.Request {
	cloned := req.Clone(req.Context())
	if hasBody {
		cloned.Body = io.NopCloser(bytes.NewReader(body))
		cloned.ContentLength = int64(len(body))
	}
	return cloned
}
