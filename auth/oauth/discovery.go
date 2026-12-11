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
func DiscoverProtectedResourceMetadata(ctx context.Context, client *http.Client, resourceURL, resourceMetadataURL string, allowLocalHTTP bool) (*auth.ProtectedResourceMetadata, error) {
	if client == nil {
		client = http.DefaultClient
	}
	candidates, err := protectedResourceMetadataURLs(resourceURL, resourceMetadataURL, allowLocalHTTP)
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
func DiscoverAuthorizationServerMetadata(ctx context.Context, client *http.Client, issuerURL string, allowLocalHTTP bool) (*AuthorizationServerMetadata, error) {
	if client == nil {
		client = http.DefaultClient
	}
	candidates, err := authorizationServerMetadataURLs(issuerURL, allowLocalHTTP)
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
		if !authutil.ValidURL(meta.TokenEndpoint, allowLocalHTTP) {
			lastErr = fmt.Errorf("oauth: authorization server metadata missing valid token_endpoint")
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
func RegisterClient(ctx context.Context, client *http.Client, registrationEndpoint string, metadata *ClientMetadata, allowLocalHTTP bool) (*ClientInfo, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if !authutil.ValidURL(registrationEndpoint, allowLocalHTTP) {
		return nil, fmt.Errorf("oauth: invalid registration endpoint %q", registrationEndpoint)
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

func protectedResourceMetadataURLs(resourceURL, explicitURL string, allowLocalHTTP bool) ([]string, error) {
	var urls []string
	if explicitURL != "" {
		if !authutil.ValidURL(explicitURL, allowLocalHTTP) {
			return nil, fmt.Errorf("oauth: invalid resource_metadata URL %q", explicitURL)
		}
		urls = append(urls, explicitURL)
	}
	if resourceURL != "" {
		if !authutil.ValidURL(resourceURL, allowLocalHTTP) {
			return nil, fmt.Errorf("oauth: invalid resource URL %q", resourceURL)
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

func authorizationServerMetadataURLs(issuerURL string, allowLocalHTTP bool) ([]string, error) {
	if !authutil.ValidURL(issuerURL, allowLocalHTTP) {
		return nil, fmt.Errorf("oauth: invalid issuer URL %q", issuerURL)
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
