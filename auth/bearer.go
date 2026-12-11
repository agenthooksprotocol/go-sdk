package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agenthooksprotocol/go-sdk/internal/authutil"
)

// TokenInfo describes a verified bearer token attached to an HTTP request context.
type TokenInfo struct {
	Scopes     []string
	Expiration time.Time
	UserID     string
	Resource   string
	Extra      map[string]any
}

// TokenVerifier verifies a bearer token from an incoming HTTP request.
// Return an error wrapping ErrInvalidToken when the token is invalid, expired,
// or unrecognized; other errors indicate an internal verification failure.
type TokenVerifier func(ctx context.Context, token string, req *http.Request) (*TokenInfo, error)

type tokenInfoContextKey struct{}

// TokenInfoFromContext returns the verified *TokenInfo attached to ctx by
// RequireBearerToken, or nil if none is present.
func TokenInfoFromContext(ctx context.Context) *TokenInfo {
	if ctx == nil {
		return nil
	}
	info, _ := ctx.Value(tokenInfoContextKey{}).(*TokenInfo)
	return info
}

// RequireBearerTokenOptions configures RequireBearerToken middleware.
type RequireBearerTokenOptions struct {
	ResourceMetadataURL string
	Scopes              []string
	ExpectedResource    string
}

// RequireBearerToken returns HTTP middleware that enforces OAuth 2.0 Bearer
// authentication per RFC 6750 and RFC 9728.
//
// Missing, malformed, invalid, expired, or wrong-resource tokens receive 401
// Unauthorized. Valid tokens lacking any required scope receive 403 Forbidden
// with error="insufficient_scope". Verified TokenInfo is stored on the request
// context and retrieved via TokenInfoFromContext.
func RequireBearerToken(verifier TokenVerifier, opts *RequireBearerTokenOptions) func(http.Handler) http.Handler {
	if verifier == nil {
		panic("auth: RequireBearerToken requires a non-nil TokenVerifier")
	}
	var cfg RequireBearerTokenOptions
	if opts != nil {
		cfg = *opts
		cfg.Scopes = append([]string(nil), opts.Scopes...)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := extractBearerToken(r.Header.Get("Authorization"))
			if !ok {
				writeUnauthorized(w, cfg.ResourceMetadataURL, "", "", cfg.Scopes)
				return
			}
			info, err := verifier(r.Context(), token, r)
			if err != nil {
				if errors.Is(err, ErrInvalidToken) {
					writeUnauthorized(w, cfg.ResourceMetadataURL, "invalid_token", "token verification failed", cfg.Scopes)
					return
				}
				http.Error(w, "token verification failed", http.StatusInternalServerError)
				return
			}
			if info == nil {
				writeUnauthorized(w, cfg.ResourceMetadataURL, "invalid_token", "invalid token", cfg.Scopes)
				return
			}
			if !info.Expiration.IsZero() && !info.Expiration.After(time.Now()) {
				writeUnauthorized(w, cfg.ResourceMetadataURL, "invalid_token", "token expired", cfg.Scopes)
				return
			}
			if cfg.ExpectedResource != "" && !matchesExpectedResource(info, cfg.ExpectedResource) {
				writeUnauthorized(w, cfg.ResourceMetadataURL, "invalid_token", "token audience mismatch", cfg.Scopes)
				return
			}
			if len(cfg.Scopes) > 0 && !hasAllScopes(info.Scopes, cfg.Scopes) {
				w.Header().Set("WWW-Authenticate", FormatWWWAuthenticate(WWWAuthenticateParams{
					ResourceMetadataURL: cfg.ResourceMetadataURL,
					Error:               "insufficient_scope",
					ErrorDescription:    "insufficient scope",
					Scopes:              cfg.Scopes,
				}))
				http.Error(w, "insufficient scope", http.StatusForbidden)
				return
			}
			ctx := context.WithValue(r.Context(), tokenInfoContextKey{}, info)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func extractBearerToken(header string) (string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !validBearer(fields[1]) {
		return "", false
	}
	return fields[1], true
}

func writeUnauthorized(w http.ResponseWriter, resourceMetadataURL, errCode, errDesc string, scopes []string) {
	w.Header().Set("WWW-Authenticate", FormatWWWAuthenticate(WWWAuthenticateParams{
		ResourceMetadataURL: resourceMetadataURL,
		Error:               errCode,
		ErrorDescription:    errDesc,
		Scopes:              scopes,
	}))
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func hasAllScopes(granted, required []string) bool {
	for _, req := range required {
		if !slices.Contains(granted, req) {
			return false
		}
	}
	return true
}

func matchesExpectedResource(info *TokenInfo, expected string) bool {
	want := authutil.NormalizeEndpoint(expected)
	if info.Resource != "" {
		return authutil.NormalizeEndpoint(info.Resource) == want
	}
	if info.Extra != nil {
		if res, ok := info.Extra["resource"].(string); ok && res != "" {
			return authutil.NormalizeEndpoint(res) == want
		}
		switch aud := info.Extra["aud"].(type) {
		case string:
			return authutil.NormalizeEndpoint(aud) == want
		case []string:
			for _, a := range aud {
				if authutil.NormalizeEndpoint(a) == want {
					return true
				}
			}
		case []any:
			for _, item := range aud {
				if s, ok := item.(string); ok && authutil.NormalizeEndpoint(s) == want {
					return true
				}
			}
		}
	}
	return false
}
