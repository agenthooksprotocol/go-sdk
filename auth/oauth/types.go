package oauth

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"sync"

	"golang.org/x/oauth2"
)

// Grant types supported by the oauth package.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	GrantTypeTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// RFC 7523 client assertion type URNs.
const (
	ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// RFC 8693 / Enterprise-Managed Authorization token type URNs.
const (
	TokenTypeAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIDToken      = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeJWT          = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeIDJAG        = "urn:ietf:params:oauth:token-type:id-jag"
)

// ClientAuthenticator authenticates an OAuth 2.0 client on a token endpoint
// request by mutating form parameters and/or HTTP headers (for example,
// setting Authorization Basic headers or RFC 7523 client_assertion parameters).
type ClientAuthenticator interface {
	AuthenticateClient(ctx context.Context, tokenEndpoint string, form url.Values, headers http.Header) error
}

// ClientAuthenticatorFunc adapts a function to the ClientAuthenticator interface.
type ClientAuthenticatorFunc func(ctx context.Context, tokenEndpoint string, form url.Values, headers http.Header) error

// AuthenticateClient calls f(ctx, tokenEndpoint, form, headers).
func (f ClientAuthenticatorFunc) AuthenticateClient(ctx context.Context, tokenEndpoint string, form url.Values, headers http.Header) error {
	return f(ctx, tokenEndpoint, form, headers)
}

// ClientSecretBasic returns a ClientAuthenticator that authenticates using
// HTTP Basic authentication (client_secret_basic) per RFC 6749 §2.3.1.
func ClientSecretBasic(clientID, clientSecret string) ClientAuthenticator {
	return ClientAuthenticatorFunc(func(_ context.Context, _ string, form url.Values, headers http.Header) error {
		if clientID == "" {
			return fmt.Errorf("oauth: client_id is required for client_secret_basic")
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + url.QueryEscape(clientSecret)))
		headers.Set("Authorization", "Basic "+encoded)
		form.Del("client_id")
		form.Del("client_secret")
		return nil
	})
}

// ClientSecretPost returns a ClientAuthenticator that authenticates using
// form body parameters (client_secret_post) per RFC 6749 §2.3.1.
func ClientSecretPost(clientID, clientSecret string) ClientAuthenticator {
	return ClientAuthenticatorFunc(func(_ context.Context, _ string, form url.Values, headers http.Header) error {
		if clientID == "" {
			return fmt.Errorf("oauth: client_id is required for client_secret_post")
		}
		headers.Del("Authorization")
		form.Set("client_id", clientID)
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
		return nil
	})
}

// ClientMetadata describes OAuth 2.0 client metadata for RFC 7591 Dynamic
// Client Registration or Client ID Metadata Documents (CIMD).
type ClientMetadata struct {
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	TOSURI                  string   `json:"tos_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	SoftwareID              string   `json:"software_id,omitempty"`
	SoftwareVersion         string   `json:"software_version,omitempty"`
}

// ClientInfo holds OAuth 2.0 client registration credentials.
type ClientInfo struct {
	ClientID              string   `json:"client_id"`
	ClientSecret          string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt      int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt int64    `json:"client_secret_expires_at,omitempty"`
	RedirectURIs          []string `json:"redirect_uris,omitempty"`
}

// AuthorizationServerMetadata describes an OAuth 2.0 / OIDC Authorization Server
// per RFC 8414, OpenID Connect Discovery, and MCP 2025-11-25.
type AuthorizationServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	JWKSURI                           string   `json:"jwks_uri,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported,omitempty"`

	// AuthorizationResponseISSParameterSupported distinguishes an omitted RFC 9207 declaration from false.
	AuthorizationResponseISSParameterSupported *bool `json:"authorization_response_iss_parameter_supported,omitempty"`
}

// TokenStore persists OAuth tokens and dynamically registered client credentials.
// Implementations must be safe for concurrent use.
type TokenStore interface {
	GetTokens(ctx context.Context) (*oauth2.Token, error)
	SaveTokens(ctx context.Context, token *oauth2.Token) error
	GetClientInfo(ctx context.Context) (*ClientInfo, error)
	SaveClientInfo(ctx context.Context, info *ClientInfo) error
}

// InMemoryTokenStore is a concurrency-safe in-memory TokenStore.
type InMemoryTokenStore struct {
	mu         sync.RWMutex
	token      *oauth2.Token
	clientInfo *ClientInfo
}

// NewInMemoryTokenStore returns an empty InMemoryTokenStore.
func NewInMemoryTokenStore() *InMemoryTokenStore {
	return &InMemoryTokenStore{}
}

func (s *InMemoryTokenStore) GetTokens(ctx context.Context) (*oauth2.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.token == nil {
		return nil, nil
	}
	cp := *s.token
	return &cp, nil
}

func (s *InMemoryTokenStore) SaveTokens(ctx context.Context, token *oauth2.Token) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == nil {
		s.token = nil
		return nil
	}
	cp := *token
	s.token = &cp
	return nil
}

func (s *InMemoryTokenStore) GetClientInfo(ctx context.Context) (*ClientInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.clientInfo == nil {
		return nil, nil
	}
	cp := *s.clientInfo
	cp.RedirectURIs = append([]string(nil), s.clientInfo.RedirectURIs...)
	return &cp, nil
}

func (s *InMemoryTokenStore) SaveClientInfo(ctx context.Context, info *ClientInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if info == nil {
		s.clientInfo = nil
		return nil
	}
	cp := *info
	cp.RedirectURIs = append([]string(nil), info.RedirectURIs...)
	s.clientInfo = &cp
	return nil
}
