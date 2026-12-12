package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/agenthooksprotocol/go-sdk/auth"
	"github.com/agenthooksprotocol/go-sdk/internal/authutil"
)

const maxMetadataBytes = 1 << 20

// DiscoverProtectedResourceMetadata fetches RFC 9728 Protected Resource Metadata.
// If resourceMetadataURL is non-empty (from a WWW-Authenticate header), it is
// tried first; otherwise well-known URLs derived from resourceURL are probed in
// RFC 9728 priority order (path-specific, then origin root).
//
// Unless allowPrivate is true, endpoint URLs are checked with ValidateEndpointURL
// to block non-HTTPS and private/local/link-local addresses.
func DiscoverProtectedResourceMetadata(ctx context.Context, client *http.Client, resourceURL, resourceMetadataURL string, allowPrivate bool) (*auth.ProtectedResourceMetadata, error) {
	client = guardedHTTPClient(client, allowPrivate)
	candidates, err := protectedResourceMetadataURLs(resourceURL, resourceMetadataURL, allowPrivate)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range candidates {
		var meta auth.ProtectedResourceMetadata
		if err := fetchJSON(ctx, client, candidate, &meta); err != nil {
			lastErr = err
			continue
		}
		if len(meta.AuthorizationServers) == 0 {
			lastErr = fmt.Errorf("oauth: protected resource metadata at %s missing authorization_servers", candidate)
			continue
		}
		if meta.Resource != "" && resourceURL != "" && !resourceMatches(meta.Resource, resourceURL) {
			lastErr = fmt.Errorf("oauth: protected resource metadata resource %q does not match %q", meta.Resource, resourceURL)
			continue
		}
		return &meta, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("oauth: no protected resource metadata URL available")
	}
	return nil, lastErr
}

// DiscoverAuthorizationServerMetadata fetches RFC 8414 / OIDC Authorization
// Server Metadata using the MCP 2025-11-25 discovery fallback order.
//
// Unless allowPrivate is true, issuerURL and the discovered token_endpoint are
// checked with ValidateEndpointURL to block non-HTTPS and private/local addresses.
func DiscoverAuthorizationServerMetadata(ctx context.Context, client *http.Client, issuerURL string, allowPrivate bool) (*AuthorizationServerMetadata, error) {
	client = guardedHTTPClient(client, allowPrivate)
	candidates, err := authorizationServerMetadataURLs(issuerURL, allowPrivate)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range candidates {
		var meta AuthorizationServerMetadata
		if err := fetchJSON(ctx, client, candidate, &meta); err != nil {
			lastErr = err
			continue
		}
		if meta.Issuer == "" || strings.TrimRight(meta.Issuer, "/") != strings.TrimRight(issuerURL, "/") {
			lastErr = fmt.Errorf("oauth: authorization server issuer %q does not match %q", meta.Issuer, issuerURL)
			continue
		}
		if err := ValidateEndpointURL(meta.TokenEndpoint, allowPrivate); err != nil {
			lastErr = fmt.Errorf("oauth: authorization server metadata missing valid token_endpoint: %w", err)
			continue
		}
		return &meta, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("oauth: no authorization server metadata URL available")
	}
	return nil, lastErr
}

// RegisterClient performs RFC 7591 Dynamic Client Registration.
// Unless allowPrivate is true, registrationEndpoint is checked with ValidateEndpointURL.
func RegisterClient(ctx context.Context, client *http.Client, registrationEndpoint string, metadata *ClientMetadata, allowPrivate bool) (*ClientInfo, error) {
	client = guardedHTTPClient(client, allowPrivate)
	if err := ValidateEndpointURL(registrationEndpoint, allowPrivate); err != nil {
		return nil, fmt.Errorf("oauth: invalid registration endpoint: %w", err)
	}
	if metadata == nil {
		return nil, fmt.Errorf("oauth: client metadata required for dynamic registration")
	}
	payload, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("oauth: marshal client metadata: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registrationEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth: dynamic client registration failed with status %d", resp.StatusCode)
	}
	var info ClientInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("oauth: decode client registration response: %w", err)
	}
	if info.ClientID == "" {
		return nil, fmt.Errorf("oauth: dynamic client registration returned empty client_id")
	}
	return &info, nil
}

func protectedResourceMetadataURLs(resourceURL, explicitURL string, allowPrivate bool) ([]string, error) {
	var urls []string
	if explicitURL != "" {
		if err := ValidateEndpointURL(explicitURL, allowPrivate); err != nil {
			return nil, fmt.Errorf("oauth: invalid resource_metadata URL: %w", err)
		}
		urls = append(urls, explicitURL)
	}
	if resourceURL != "" {
		if err := ValidateEndpointURL(resourceURL, allowPrivate); err != nil {
			return nil, fmt.Errorf("oauth: invalid resource URL: %w", err)
		}
		u, _ := url.Parse(resourceURL)
		origin := u.Scheme + "://" + u.Host
		path := strings.TrimRight(u.EscapedPath(), "/")
		if path != "" {
			urls = append(urls, origin+"/.well-known/oauth-protected-resource"+path)
		}
		urls = append(urls, origin+"/.well-known/oauth-protected-resource")
	}
	return urls, nil
}

func authorizationServerMetadataURLs(issuerURL string, allowPrivate bool) ([]string, error) {
	if err := ValidateEndpointURL(issuerURL, allowPrivate); err != nil {
		return nil, fmt.Errorf("oauth: invalid issuer URL: %w", err)
	}
	u, _ := url.Parse(issuerURL)
	origin := u.Scheme + "://" + u.Host
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path != "" {
		return []string{
			origin + "/.well-known/oauth-authorization-server" + path,
			origin + "/.well-known/openid-configuration" + path,
			origin + path + "/.well-known/openid-configuration",
		}, nil
	}
	return []string{
		origin + "/.well-known/oauth-authorization-server",
		origin + "/.well-known/openid-configuration",
	}, nil
}

func fetchJSON(ctx context.Context, client *http.Client, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oauth: GET %s returned status %d", targetURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("oauth: decode JSON from %s: %w", targetURL, err)
	}
	return nil
}

// resourceMatches checks RFC 9728 §3.3 / MCP resource prefix matching.
func resourceMatches(metadataResource, targetURL string) bool {
	m := strings.TrimRight(authutil.NormalizeEndpoint(metadataResource), "/")
	t := strings.TrimRight(authutil.NormalizeEndpoint(targetURL), "/")
	return t == m || strings.HasPrefix(t, m+"/")
}
