// Package oauth implements MCP 2025-11-25 aligned OAuth 2.1 client support
// on top of golang.org/x/oauth2.
//
// It provides RFC 9728 Protected Resource Metadata discovery, RFC 8414 / OIDC
// Authorization Server Metadata discovery, pre-registered / Client ID Metadata
// Document (CIMD) / RFC 7591 Dynamic Client Registration selection, PKCE S256
// authorization code and client_credentials grants, RFC 7523 private_key_jwt
// client authentication and jwt-bearer workload identity grants, RFC 8693 Token
// Exchange (including Enterprise-Managed Authorization / ID-JAG), RFC 8707
// resource indicators, token refresh, 403 insufficient_scope step-up, and
// default SSRF private-address protection.
package oauth
