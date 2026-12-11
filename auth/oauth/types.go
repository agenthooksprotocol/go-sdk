package oauth

import (
	"context"
	"sync"

	"golang.org/x/oauth2"
)

// Grant types supported by RoundTripper.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeClientCredentials = "client_credentials"
)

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
