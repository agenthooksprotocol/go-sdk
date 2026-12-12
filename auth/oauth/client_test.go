package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthooksprotocol/go-sdk/auth"
	"github.com/agenthooksprotocol/go-sdk/auth/oauth"
	"golang.org/x/oauth2"
)

type testAuthServer struct {
	server *httptest.Server

	mu                 sync.Mutex
	supportCIMD        bool
	supportDCR         bool
	codes              map[string]issuedCode
	tokens             map[string]*auth.TokenInfo
	refreshTokens      map[string]refreshRecord
	registeredClients  map[string]oauth.ClientInfo
	tokenRequests      []url.Values
	authorizeCalls     int
	dcrCalls           int
	refreshCalls       int
	nextTokenSeq       int
	issuerPath         string
	useOIDCFallbackURL bool
}

type issuedCode struct {
	clientID      string
	redirectURI   string
	codeChallenge string
	resource      string
	scopes        []string
}

type refreshRecord struct {
	clientID string
	resource string
	scopes   []string
}

func newTestAuthServer(t *testing.T, supportCIMD, supportDCR bool) *testAuthServer {
	t.Helper()
	as := &testAuthServer{
		supportCIMD:       supportCIMD,
		supportDCR:        supportDCR,
		codes:             make(map[string]issuedCode),
		tokens:            make(map[string]*auth.TokenInfo),
		refreshTokens:     make(map[string]refreshRecord),
		registeredClients: make(map[string]oauth.ClientInfo),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", as.handleMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server/", as.handleMetadata)
	mux.HandleFunc("/.well-known/openid-configuration", as.handleMetadata)
	mux.HandleFunc("/.well-known/openid-configuration/", as.handleMetadata)
	mux.HandleFunc("/authorize", as.handleAuthorize)
	mux.HandleFunc("/token", as.handleToken)
	mux.HandleFunc("/register", as.handleRegister)
	as.server = httptest.NewServer(mux)
	t.Cleanup(as.server.Close)
	return as
}

func (as *testAuthServer) issuer() string {
	return as.server.URL + as.issuerPath
}

func (as *testAuthServer) handleMetadata(w http.ResponseWriter, r *http.Request) {
	if as.useOIDCFallbackURL && strings.Contains(r.URL.Path, "oauth-authorization-server") {
		http.NotFound(w, r)
		return
	}
	meta := oauth.AuthorizationServerMetadata{
		Issuer:                            as.issuer(),
		AuthorizationEndpoint:             as.server.URL + "/authorize",
		TokenEndpoint:                     as.server.URL + "/token",
		CodeChallengeMethodsSupported:     []string{"S256"},
		ClientIDMetadataDocumentSupported: as.supportCIMD,
	}
	if as.supportDCR {
		meta.RegistrationEndpoint = as.server.URL + "/register"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meta)
}

func (as *testAuthServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	var meta oauth.ClientMetadata
	if err := json.NewDecoder(r.Body).Decode(&meta); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	as.mu.Lock()
	as.dcrCalls++
	info := oauth.ClientInfo{
		ClientID:     "dcr-client-123",
		ClientSecret: "dcr-secret-456",
		RedirectURIs: meta.RedirectURIs,
	}
	as.registeredClients[info.ClientID] = info
	as.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(info)
}

func (as *testAuthServer) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "invalid authorize request", http.StatusBadRequest)
		return
	}
	as.mu.Lock()
	as.authorizeCalls++
	code := "code-" + strings.Repeat("x", as.authorizeCalls)
	as.codes[code] = issuedCode{
		clientID:      q.Get("client_id"),
		redirectURI:   q.Get("redirect_uri"),
		codeChallenge: q.Get("code_challenge"),
		resource:      q.Get("resource"),
		scopes:        strings.Fields(q.Get("scope")),
	}
	as.mu.Unlock()

	redirectURI, _ := url.Parse(q.Get("redirect_uri"))
	rq := redirectURI.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	redirectURI.RawQuery = rq.Encode()
	http.Redirect(w, r, redirectURI.String(), http.StatusFound)
}

func (as *testAuthServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.tokenRequests = append(as.tokenRequests, r.Form)

	grantType := r.Form.Get("grant_type")
	resource := r.Form.Get("resource")
	var scopes []string
	var clientID string

	switch grantType {
	case "authorization_code":
		code := r.Form.Get("code")
		rec, ok := as.codes[code]
		if !ok {
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		delete(as.codes, code)
		// Verify PKCE S256 code_verifier.
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if computed != rec.codeChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		if rec.resource != resource {
			http.Error(w, "resource mismatch", http.StatusBadRequest)
			return
		}
		clientID = rec.clientID
		scopes = rec.scopes

	case "refresh_token":
		rt := r.Form.Get("refresh_token")
		rec, ok := as.refreshTokens[rt]
		if !ok {
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		as.refreshCalls++
		clientID = rec.clientID
		scopes = rec.scopes
		if resource == "" {
			resource = rec.resource
		}

	case "client_credentials":
		cid, _, ok := r.BasicAuth()
		if !ok {
			cid = r.Form.Get("client_id")
		}
		if cid == "" {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}
		clientID = cid
		scopes = strings.Fields(r.Form.Get("scope"))

	default:
		http.Error(w, "unsupported_grant_type", http.StatusBadRequest)
		return
	}

	as.nextTokenSeq++
	accessToken := "tok-" + strings.Repeat("a", as.nextTokenSeq)
	refreshToken := "ref-" + strings.Repeat("r", as.nextTokenSeq)
	as.tokens[accessToken] = &auth.TokenInfo{
		UserID:     "sub-" + clientID,
		Scopes:     scopes,
		Expiration: time.Now().Add(time.Hour),
		Resource:   resource,
	}
	as.refreshTokens[refreshToken] = refreshRecord{
		clientID: clientID,
		resource: resource,
		scopes:   scopes,
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": refreshToken,
		"scope":         strings.Join(scopes, " "),
	})
}

func (as *testAuthServer) verifier() auth.TokenVerifier {
	return func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		as.mu.Lock()
		defer as.mu.Unlock()
		info, ok := as.tokens[token]
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return info, nil
	}
}

func followAuthorizeRedirect(t *testing.T, authURL string) (string, string, error) {
	t.Helper()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(authURL)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return "", "", err
	}
	return loc.Query().Get("code"), loc.Query().Get("state"), nil
}

func TestEndToEndPKCERefreshAndStepUp(t *testing.T) {
	as := newTestAuthServer(t, false, false)

	var rs *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
			Resource:             rs.URL + "/hooks",
			AuthorizationServers: []string{as.issuer()},
			ScopesSupported:      []string{"hooks:read"},
		}).ServeHTTP(w, r)
	})
	mux.Handle("/hooks/read", auth.RequireBearerToken(as.verifier(), &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: "", // set dynamically below
		Scopes:              []string{"hooks:read"},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		info := auth.TokenInfoFromContext(r.Context())
		_, _ = w.Write([]byte(info.UserID + ":" + string(body)))
	})))

	// Wrap with dynamic ResourceMetadataURL once rs.URL is known.
	rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
				Resource:             rs.URL + "/hooks",
				AuthorizationServers: []string{as.issuer()},
				ScopesSupported:      []string{"hooks:read"},
			}).ServeHTTP(w, r)
		case "/hooks/read":
			auth.RequireBearerToken(as.verifier(), &auth.RequireBearerTokenOptions{
				ResourceMetadataURL: rs.URL + "/.well-known/oauth-protected-resource",
				Scopes:              []string{"hooks:read"},
				ExpectedResource:    rs.URL + "/hooks",
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				info := auth.TokenInfoFromContext(r.Context())
				_, _ = w.Write([]byte(info.UserID + ":" + string(body)))
			})).ServeHTTP(w, r)
		case "/hooks/write":
			auth.RequireBearerToken(as.verifier(), &auth.RequireBearerTokenOptions{
				ResourceMetadataURL: rs.URL + "/.well-known/oauth-protected-resource",
				Scopes:              []string{"hooks:write"},
				ExpectedResource:    rs.URL + "/hooks",
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				info := auth.TokenInfoFromContext(r.Context())
				_, _ = w.Write([]byte(strings.Join(info.Scopes, ",")))
			})).ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer rs.Close()

	store := oauth.NewInMemoryTokenStore()
	client := oauth.NewClient(oauth.Options{
		Store:                 store,
		ClientID:              "pre-registered-app",
		RedirectURL:           "http://127.0.0.1:8765/callback",
		AllowPrivateAddresses: true,
		Authorize: func(_ context.Context, authURL string) (string, string, error) {
			return followAuthorizeRedirect(t, authURL)
		},
	})

	// 1. Initial POST triggers 401 -> PRM -> AS metadata -> PKCE S256 -> exchange -> replay.
	resp, err := client.Post(rs.URL+"/hooks/read", "application/json", strings.NewReader(`{"hello":"world"}`))
	if err != nil {
		t.Fatalf("POST /hooks/read: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(body) != `sub-pre-registered-app:{"hello":"world"}` {
		t.Fatalf("body = %q", string(body))
	}

	// 2. Simulate token expiry -> automatic refresh via golang.org/x/oauth2 with RFC 8707 resource.
	tok, err := store.GetTokens(context.Background())
	if err != nil || tok == nil || tok.RefreshToken == "" {
		t.Fatalf("expected stored token with refresh token, got %+v, %v", tok, err)
	}
	tok.Expiry = time.Now().Add(-time.Minute)
	_ = store.SaveTokens(context.Background(), tok)

	resp, err = client.Post(rs.URL+"/hooks/read", "application/json", strings.NewReader(`{"second":true}`))
	if err != nil {
		t.Fatalf("POST /hooks/read (refresh): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh status = %d, want 200", resp.StatusCode)
	}
	as.mu.Lock()
	refreshCalls := as.refreshCalls
	lastForm := as.tokenRequests[len(as.tokenRequests)-1]
	as.mu.Unlock()
	if refreshCalls != 1 {
		t.Fatalf("refreshCalls = %d, want 1", refreshCalls)
	}
	if lastForm.Get("resource") != rs.URL+"/hooks" {
		t.Fatalf("refresh resource param = %q, want %q", lastForm.Get("resource"), rs.URL+"/hooks")
	}

	// 3. 403 insufficient_scope step-up merges hooks:read + hooks:write and replays.
	resp, err = client.Post(rs.URL+"/hooks/write", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /hooks/write: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up status = %d, want 200", resp.StatusCode)
	}
	scopes := strings.Split(string(body), ",")
	if !slices.Contains(scopes, "hooks:read") || !slices.Contains(scopes, "hooks:write") {
		t.Fatalf("expected stepped-up scopes [hooks:read hooks:write], got %v", scopes)
	}
}

func TestCIMDAndDCRAndClientCredentials(t *testing.T) {
	t.Run("CIMD", func(t *testing.T) {
		as := newTestAuthServer(t, true, true)
		var rs *httptest.Server
		rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/oauth-protected-resource" {
				auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
					Resource:             rs.URL,
					AuthorizationServers: []string{as.issuer()},
				}).ServeHTTP(w, r)
				return
			}
			auth.RequireBearerToken(as.verifier(), &auth.RequireBearerTokenOptions{
				ResourceMetadataURL: rs.URL + "/.well-known/oauth-protected-resource",
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(auth.TokenInfoFromContext(r.Context()).UserID))
			})).ServeHTTP(w, r)
		}))
		defer rs.Close()

		const cimdURL = "https://client.example.com/oauth-client.json"
		client := oauth.NewClient(oauth.Options{
			ClientMetadataURL:     cimdURL,
			RedirectURL:           "http://localhost:9000/cb",
			AllowPrivateAddresses: true,
			Authorize: func(_ context.Context, authURL string) (string, string, error) {
				return followAuthorizeRedirect(t, authURL)
			},
		})
		resp, err := client.Get(rs.URL + "/api")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "sub-"+cimdURL {
			t.Fatalf("status=%d body=%q, want 200 sub-%s", resp.StatusCode, string(body), cimdURL)
		}
		if as.dcrCalls != 0 {
			t.Fatalf("expected CIMD to be preferred over DCR, got %d DCR calls", as.dcrCalls)
		}
	})

	t.Run("DCR", func(t *testing.T) {
		as := newTestAuthServer(t, false, true)
		var rs *httptest.Server
		rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/oauth-protected-resource" {
				auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
					Resource:             rs.URL,
					AuthorizationServers: []string{as.issuer()},
				}).ServeHTTP(w, r)
				return
			}
			auth.RequireBearerToken(as.verifier(), &auth.RequireBearerTokenOptions{
				ResourceMetadataURL: rs.URL + "/.well-known/oauth-protected-resource",
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(auth.TokenInfoFromContext(r.Context()).UserID))
			})).ServeHTTP(w, r)
		}))
		defer rs.Close()

		store := oauth.NewInMemoryTokenStore()
		client := oauth.NewClient(oauth.Options{
			Store:                 store,
			RedirectURL:           "http://[::1]:9000/cb",
			ClientMetadata:        &oauth.ClientMetadata{ClientName: "AHP Go Test"},
			AllowPrivateAddresses: true,
			Authorize: func(_ context.Context, authURL string) (string, string, error) {
				return followAuthorizeRedirect(t, authURL)
			},
		})
		resp, err := client.Get(rs.URL + "/api")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "sub-dcr-client-123" {
			t.Fatalf("status=%d body=%q, want 200 sub-dcr-client-123", resp.StatusCode, string(body))
		}
		if as.dcrCalls != 1 {
			t.Fatalf("dcrCalls = %d, want 1", as.dcrCalls)
		}
		info, err := store.GetClientInfo(context.Background())
		if err != nil || info == nil || info.ClientID != "dcr-client-123" {
			t.Fatalf("expected DCR ClientInfo persisted in store, got %+v, %v", info, err)
		}
	})

	t.Run("ClientCredentials", func(t *testing.T) {
		as := newTestAuthServer(t, false, false)
		as.useOIDCFallbackURL = true
		var rs *httptest.Server
		rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/oauth-protected-resource" {
				auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
					Resource:             rs.URL,
					AuthorizationServers: []string{as.issuer()},
				}).ServeHTTP(w, r)
				return
			}
			// No resource_metadata in 401 -> tests well-known PRM fallback too!
			auth.RequireBearerToken(as.verifier(), &auth.RequireBearerTokenOptions{
				Scopes:           []string{"hooks:emit"},
				ExpectedResource: rs.URL,
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(auth.TokenInfoFromContext(r.Context()).UserID))
			})).ServeHTTP(w, r)
		}))
		defer rs.Close()

		client := oauth.NewClient(oauth.Options{
			GrantType:             oauth.GrantTypeClientCredentials,
			ClientID:              "m2m-client",
			ClientSecret:          "m2m-secret",
			Scopes:                []string{"hooks:emit"},
			AllowPrivateAddresses: true,
		})
		resp, err := client.Get(rs.URL + "/api")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "sub-m2m-client" {
			t.Fatalf("status=%d body=%q, want 200 sub-m2m-client", resp.StatusCode, string(body))
		}
	})
}

func TestValidateRedirectURL(t *testing.T) {
	valid := []string{
		"https://app.example.com/callback",
		"http://127.0.0.1:8080/callback",
		"http://[::1]:8080/callback",
		"http://localhost:3000/callback",
		"http://localhost/callback",
	}
	for _, u := range valid {
		if err := oauth.ValidateRedirectURL(u); err != nil {
			t.Errorf("ValidateRedirectURL(%q) unexpected error: %v", u, err)
		}
	}
	invalid := []string{
		"http://example.com/callback",
		"http://192.168.1.1:8080/callback",
		"https://app.example.com/callback#frag",
		"javascript:alert(1)",
	}
	for _, u := range invalid {
		if err := oauth.ValidateRedirectURL(u); err == nil {
			t.Errorf("ValidateRedirectURL(%q) expected error, got nil", u)
		}
	}
}

func TestExplicitAuthorizationHeaderPassthrough(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer manual-header" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := oauth.NewClient(oauth.Options{
		Store: &oauth.InMemoryTokenStore{},
	})
	_ = client.Transport.(*oauth.RoundTripper)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Bearer manual-header")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	// Ensure direct oauth2.TokenSource still compiles and works alongside oauth package.
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "direct"})
	if tok, err := ts.Token(); err != nil || tok.AccessToken != "direct" {
		t.Fatalf("StaticTokenSource: %v", err)
	}
}
