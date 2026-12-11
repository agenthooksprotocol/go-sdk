package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestProtectedResourceMetadataHandler(t *testing.T) {
	meta := &ProtectedResourceMetadata{
		Resource:               "https://hooks.example.com/events",
		AuthorizationServers:   []string{"https://auth.example.com"},
		ScopesSupported:        []string{"hooks:read", "hooks:write"},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "AHP Hooks",
	}
	handler := ProtectedResourceMetadataHandler(meta)

	t.Run("GET", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("CORS header = %q, want *", got)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}
		var decoded ProtectedResourceMetadata
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("decode JSON: %v", err)
		}
		if decoded.Resource != meta.Resource || len(decoded.AuthorizationServers) != 1 || decoded.AuthorizationServers[0] != "https://auth.example.com" {
			t.Fatalf("unexpected metadata: %+v", decoded)
		}
	})

	t.Run("OPTIONS", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "/.well-known/oauth-protected-resource", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("CORS header = %q, want *", got)
		}
	})

	t.Run("POST rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/.well-known/oauth-protected-resource", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
	})
}

func TestRequireBearerToken(t *testing.T) {
	const metadataURL = "https://hooks.example.com/.well-known/oauth-protected-resource"
	const resourceURL = "https://hooks.example.com/events"

	verifier := func(_ context.Context, token string, _ *http.Request) (*TokenInfo, error) {
		switch token {
		case "valid-token":
			return &TokenInfo{
				UserID:     "user-42",
				Scopes:     []string{"hooks:read", "hooks:write"},
				Expiration: time.Now().Add(time.Hour),
				Resource:   resourceURL,
				Extra:      map[string]any{"role": "admin"},
			}, nil
		case "expired-token":
			return &TokenInfo{
				UserID:     "user-42",
				Scopes:     []string{"hooks:read", "hooks:write"},
				Expiration: time.Now().Add(-time.Minute),
				Resource:   resourceURL,
			}, nil
		case "wrong-resource":
			return &TokenInfo{
				UserID:     "user-42",
				Scopes:     []string{"hooks:read", "hooks:write"},
				Expiration: time.Now().Add(time.Hour),
				Resource:   "https://other.example.com/events",
			}, nil
		case "read-only":
			return &TokenInfo{
				UserID:     "user-42",
				Scopes:     []string{"hooks:read"},
				Expiration: time.Now().Add(time.Hour),
				Resource:   resourceURL,
			}, nil
		case "backend-error":
			return nil, errors.New("db unavailable")
		default:
			return nil, ErrInvalidToken
		}
	}

	var seenInfo *TokenInfo
	protected := RequireBearerToken(verifier, &RequireBearerTokenOptions{
		ResourceMetadataURL: metadataURL,
		Scopes:              []string{"hooks:read", "hooks:write"},
		ExpectedResource:    resourceURL,
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenInfo = TokenInfoFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("valid token", func(t *testing.T) {
		seenInfo = nil
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		req.Header.Set("Authorization", "Bearer valid-token")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if seenInfo == nil || seenInfo.UserID != "user-42" || seenInfo.Extra["role"] != "admin" {
			t.Fatalf("TokenInfoFromContext = %+v, want user-42", seenInfo)
		}
	})

	t.Run("missing token returns 401 with resource_metadata", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		www := rec.Header().Get("WWW-Authenticate")
		if !strings.Contains(www, `resource_metadata="`+metadataURL+`"`) {
			t.Fatalf("WWW-Authenticate = %q, missing resource_metadata", www)
		}
	})

	t.Run("invalid token returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		req.Header.Set("Authorization", "Bearer unknown")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		if www := rec.Header().Get("WWW-Authenticate"); !strings.Contains(www, `error="invalid_token"`) {
			t.Fatalf("WWW-Authenticate = %q, want invalid_token", www)
		}
	})

	t.Run("expired token returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		req.Header.Set("Authorization", "Bearer expired-token")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("wrong resource returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		req.Header.Set("Authorization", "Bearer wrong-resource")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("missing scope returns 403 insufficient_scope", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		req.Header.Set("Authorization", "Bearer read-only")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		www := rec.Header().Get("WWW-Authenticate")
		if !strings.Contains(www, `error="insufficient_scope"`) || !strings.Contains(www, `scope="hooks:read hooks:write"`) || !strings.Contains(www, `resource_metadata="`+metadataURL+`"`) {
			t.Fatalf("WWW-Authenticate = %q, missing insufficient_scope/scope/resource_metadata", www)
		}
	})

	t.Run("internal verifier error returns 500", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/events", nil)
		req.Header.Set("Authorization", "Bearer backend-error")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})
}

func TestFormatWWWAuthenticate(t *testing.T) {
	if got := FormatWWWAuthenticate(WWWAuthenticateParams{}); got != "Bearer" {
		t.Fatalf("empty = %q, want Bearer", got)
	}
	got := FormatWWWAuthenticate(WWWAuthenticateParams{
		Realm:               "ahp",
		ResourceMetadataURL: "https://example.com/.well-known/oauth-protected-resource",
		Error:               "insufficient_scope",
		Scopes:              []string{"a", "b"},
	})
	want := `Bearer realm="ahp", resource_metadata="https://example.com/.well-known/oauth-protected-resource", error="insufficient_scope", scope="a b"`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTokenSourceAdapter(t *testing.T) {
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "static-oauth2-token"})
	provider := NewTokenSource(ts)

	cred, err := provider.Credential(context.Background(), Request{Destination: "https://example.com/events", Purpose: Event})
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	if cred.Type != "bearer" || cred.Token != "static-oauth2-token" {
		t.Fatalf("unexpected credential: %+v", cred)
	}

	preemptive, ok := provider.(PreemptiveProvider)
	if !ok {
		t.Fatal("expected TokenSource provider to implement PreemptiveProvider")
	}
	cached, err := preemptive.PreemptiveCredential(context.Background(), Request{Destination: "https://example.com/events", Purpose: Event})
	if err != nil || cached == nil || cached.Token != "static-oauth2-token" {
		t.Fatalf("PreemptiveCredential = %+v, %v", cached, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer static-oauth2-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := &http.Client{Transport: NewTokenSourceRoundTripper(ts, srv.Client().Transport)}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}
