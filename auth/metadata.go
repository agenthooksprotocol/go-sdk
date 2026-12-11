package auth

import (
	"encoding/json"
	"net/http"
	"strings"
)

// ProtectedResourceMetadata describes an OAuth 2.0 Protected Resource per RFC 9728.
type ProtectedResourceMetadata struct {
	Resource                              string   `json:"resource"`
	AuthorizationServers                  []string `json:"authorization_servers,omitempty"`
	JWKSURI                               string   `json:"jwks_uri,omitempty"`
	ScopesSupported                       []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported                []string `json:"bearer_methods_supported,omitempty"`
	ResourceSigningAlgValuesSupported     []string `json:"resource_signing_alg_values_supported,omitempty"`
	ResourceName                          string   `json:"resource_name,omitempty"`
	ResourceDocumentation                 string   `json:"resource_documentation,omitempty"`
	ResourcePolicyURI                     string   `json:"resource_policy_uri,omitempty"`
	ResourceTOSURI                        string   `json:"resource_tos_uri,omitempty"`
	TLSClientCertificateBoundAccessTokens bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	AuthorizationDetailsTypesSupported    []string `json:"authorization_details_types_supported,omitempty"`
	DPoPSigningAlgValuesSupported         []string `json:"dpop_signing_alg_values_supported,omitempty"`
	DPoPBoundAccessTokensRequired         bool     `json:"dpop_bound_access_tokens_required,omitempty"`
}

// ProtectedResourceMetadataHandler returns an http.Handler that serves the
// RFC 9728 Protected Resource Metadata document as JSON with CORS headers.
// It handles GET and OPTIONS requests; other methods receive 405 Method Not Allowed.
func ProtectedResourceMetadataHandler(metadata *ProtectedResourceMetadata) http.Handler {
	var body []byte
	var marshalErr error
	if metadata != nil {
		body, marshalErr = json.Marshal(metadata)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if metadata == nil || marshalErr != nil {
			http.Error(w, "protected resource metadata unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// WWWAuthenticateParams configures a Bearer WWW-Authenticate challenge header
// per RFC 6750 and RFC 9728.
type WWWAuthenticateParams struct {
	Realm               string
	ResourceMetadataURL string
	Error               string
	ErrorDescription    string
	Scopes              []string
}

// FormatWWWAuthenticate formats a Bearer WWW-Authenticate header value.
func FormatWWWAuthenticate(params WWWAuthenticateParams) string {
	var parts []string
	if params.Realm != "" {
		parts = append(parts, `realm="`+escapeQuotedString(params.Realm)+`"`)
	}
	if params.ResourceMetadataURL != "" {
		parts = append(parts, `resource_metadata="`+escapeQuotedString(params.ResourceMetadataURL)+`"`)
	}
	if params.Error != "" {
		parts = append(parts, `error="`+escapeQuotedString(params.Error)+`"`)
	}
	if params.ErrorDescription != "" {
		parts = append(parts, `error_description="`+escapeQuotedString(params.ErrorDescription)+`"`)
	}
	if len(params.Scopes) > 0 {
		parts = append(parts, `scope="`+escapeQuotedString(strings.Join(params.Scopes, " "))+`"`)
	}
	if len(parts) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(parts, ", ")
}

func escapeQuotedString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
