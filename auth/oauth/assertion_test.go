package oauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthooksprotocol/go-sdk/auth"
	"github.com/agenthooksprotocol/go-sdk/auth/oauth"
)

func generateTestRSAKey(t *testing.T) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return key, pkcs8PEM, pkcs1PEM
}

func generateTestECKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	ecBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecBytes})
	return key, pkcs8PEM, sec1PEM
}

func parseAndVerifyJWT(t *testing.T, token string, pub crypto.PublicKey) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	alg, _ := header["alg"].(string)

	switch alg {
	case "RS256":
		sum := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, sum[:], sig); err != nil {
			t.Fatalf("RS256 verify failed: %v", err)
		}
	case "RS384":
		sum := sha512.Sum384(signingInput)
		if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA384, sum[:], sig); err != nil {
			t.Fatalf("RS384 verify failed: %v", err)
		}
	case "RS512":
		sum := sha512.Sum512(signingInput)
		if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA512, sum[:], sig); err != nil {
			t.Fatalf("RS512 verify failed: %v", err)
		}
	case "ES256":
		if len(sig) != 64 {
			t.Fatalf("ES256 P1363 signature length = %d, want 64", len(sig))
		}
		sum := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub.(*ecdsa.PublicKey), sum[:], r, s) {
			t.Fatalf("ES256 verify failed")
		}
	case "ES384":
		if len(sig) != 96 {
			t.Fatalf("ES384 P1363 signature length = %d, want 96", len(sig))
		}
		sum := sha512.Sum384(signingInput)
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		if !ecdsa.Verify(pub.(*ecdsa.PublicKey), sum[:], r, s) {
			t.Fatalf("ES384 verify failed")
		}
	default:
		t.Fatalf("unexpected alg %q", alg)
	}
	return header, claims
}

func TestPrivateKeyJWTAssertions(t *testing.T) {
	rsaKey, rsaPKCS8, rsaPKCS1 := generateTestRSAKey(t)
	ec256Key, ec256PKCS8, ec256SEC1 := generateTestECKey(t, elliptic.P256())
	ec384Key, ec384PKCS8, _ := generateTestECKey(t, elliptic.P384())
	fixedNow := time.Unix(1700000000, 0)

	cases := []struct {
		name    string
		pkj     oauth.PrivateKeyJWT
		pub     crypto.PublicKey
		wantAlg string
		wantAud string
		wantKid string
	}{
		{
			name: "RS256 PKCS8",
			pkj: oauth.PrivateKeyJWT{
				ClientID:      "client-rsa",
				PrivateKeyPEM: rsaPKCS8,
				Algorithm:     "RS256",
				KeyID:         "rsa-key-1",
				Now:           func() time.Time { return fixedNow },
			},
			pub:     &rsaKey.PublicKey,
			wantAlg: "RS256",
			wantAud: "https://auth.example.com/token",
			wantKid: "rsa-key-1",
		},
		{
			name: "RS384 PKCS1",
			pkj: oauth.PrivateKeyJWT{
				ClientID:      "client-rsa-384",
				PrivateKeyPEM: rsaPKCS1,
				Algorithm:     "RS384",
				Audience:      "https://auth.example.com",
				Now:           func() time.Time { return fixedNow },
			},
			pub:     &rsaKey.PublicKey,
			wantAlg: "RS384",
			wantAud: "https://auth.example.com",
		},
		{
			name: "RS512 crypto.Signer",
			pkj: oauth.PrivateKeyJWT{
				ClientID:  "client-rsa-512",
				Signer:    rsaKey,
				Algorithm: "RS512",
				Now:       func() time.Time { return fixedNow },
			},
			pub:     &rsaKey.PublicKey,
			wantAlg: "RS512",
			wantAud: "https://auth.example.com/token",
		},
		{
			name: "ES256 PKCS8 inferred alg",
			pkj: oauth.PrivateKeyJWT{
				ClientID:      "client-ec256",
				PrivateKeyPEM: ec256PKCS8,
				KeyID:         "ec-key-1",
				Now:           func() time.Time { return fixedNow },
			},
			pub:     &ec256Key.PublicKey,
			wantAlg: "ES256",
			wantAud: "https://auth.example.com/token",
			wantKid: "ec-key-1",
		},
		{
			name: "ES256 SEC1 PEM",
			pkj: oauth.PrivateKeyJWT{
				ClientID:      "client-ec256-sec1",
				PrivateKeyPEM: ec256SEC1,
				Algorithm:     "ES256",
				Now:           func() time.Time { return fixedNow },
			},
			pub:     &ec256Key.PublicKey,
			wantAlg: "ES256",
			wantAud: "https://auth.example.com/token",
		},
		{
			name: "ES384 PKCS8 inferred alg",
			pkj: oauth.PrivateKeyJWT{
				ClientID:      "client-ec384",
				PrivateKeyPEM: ec384PKCS8,
				Now:           func() time.Time { return fixedNow },
			},
			pub:     &ec384Key.PublicKey,
			wantAlg: "ES384",
			wantAud: "https://auth.example.com/token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertion, err := tc.pkj.Assertion("https://auth.example.com/token")
			if err != nil {
				t.Fatalf("Assertion: %v", err)
			}
			header, claims := parseAndVerifyJWT(t, assertion, tc.pub)
			if header["alg"] != tc.wantAlg {
				t.Fatalf("alg = %v, want %s", header["alg"], tc.wantAlg)
			}
			if header["typ"] != "JWT" {
				t.Fatalf("typ = %v, want JWT", header["typ"])
			}
			if tc.wantKid != "" && header["kid"] != tc.wantKid {
				t.Fatalf("kid = %v, want %s", header["kid"], tc.wantKid)
			}
			if claims["iss"] != tc.pkj.ClientID || claims["sub"] != tc.pkj.ClientID {
				t.Fatalf("iss=%v sub=%v, want %s", claims["iss"], claims["sub"], tc.pkj.ClientID)
			}
			if claims["aud"] != tc.wantAud {
				t.Fatalf("aud = %v, want %s", claims["aud"], tc.wantAud)
			}
			if claims["jti"] == "" {
				t.Fatalf("expected non-empty jti")
			}
			if int64(claims["iat"].(float64)) != fixedNow.Unix() {
				t.Fatalf("iat = %v, want %d", claims["iat"], fixedNow.Unix())
			}
			if int64(claims["exp"].(float64)) != fixedNow.Add(60*time.Second).Unix() {
				t.Fatalf("exp = %v, want %d", claims["exp"], fixedNow.Add(60*time.Second).Unix())
			}
		})
	}

	t.Run("ValidationErrors", func(t *testing.T) {
		badCases := []oauth.PrivateKeyJWT{
			{PrivateKeyPEM: rsaPKCS8}, // missing ClientID
			{ClientID: "c", PrivateKeyPEM: []byte("not-pem")},
			{ClientID: "c", Signer: rsaKey, Algorithm: "ES256"},
			{ClientID: "c", Signer: ec256Key, Algorithm: "ES384"},
			{ClientID: "c", Signer: rsaKey, Algorithm: "HS256"},
		}
		for i, bad := range badCases {
			if _, err := bad.Assertion("https://auth.example.com/token"); err == nil {
				t.Errorf("badCase[%d]: expected error, got nil", i)
			}
		}
		if _, err := (&oauth.PrivateKeyJWT{ClientID: "c", Signer: rsaKey}).Assertion(""); err == nil {
			t.Errorf("expected error for empty audience and tokenEndpoint")
		}
	})
}

func TestPrivateKeyJWTTokenSourceAndAuthIntegration(t *testing.T) {
	ecKey, ecPEM, _ := generateTestECKey(t, elliptic.P256())
	var tokenCalls atomic.Int32

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthorizationServerMetadata{
				Issuer:        srv.URL,
				TokenEndpoint: srv.URL + "/token",
			})
		case "/token":
			tokenCalls.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.Form.Get("grant_type") != oauth.GrantTypeClientCredentials {
				http.Error(w, "wrong grant_type", http.StatusBadRequest)
				return
			}
			if r.Form.Get("client_assertion_type") != oauth.ClientAssertionTypeJWTBearer {
				http.Error(w, "wrong client_assertion_type", http.StatusBadRequest)
				return
			}
			if r.Form.Get("resource") != "https://api.example.com/hooks" {
				http.Error(w, "wrong resource", http.StatusBadRequest)
				return
			}
			if r.Form.Get("scope") != "hooks:read hooks:write" {
				http.Error(w, "wrong scope", http.StatusBadRequest)
				return
			}
			_, claims := parseAndVerifyJWT(t, r.Form.Get("client_assertion"), &ecKey.PublicKey)
			if claims["iss"] != "pkj-client" || claims["aud"] != srv.URL+"/token" {
				http.Error(w, "invalid assertion claims", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "pkj-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ts := oauth.PrivateKeyJWTTokenSource(oauth.PrivateKeyJWTConfig{
		ClientID:              "pkj-client",
		PrivateKeyPEM:         ecPEM,
		Algorithm:             "ES256",
		KeyID:                 "kid-1",
		Issuer:                srv.URL,
		Resource:              "https://api.example.com/hooks",
		Scopes:                []string{"hooks:read", "hooks:write"},
		AllowPrivateAddresses: true,
	})

	// Plugs directly into auth.NewTokenSource!
	provider := auth.NewTokenSource(ts)
	cred, err := provider.Credential(context.Background(), auth.Request{})
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	if cred.Type != "bearer" || cred.Token != "pkj-access-token" {
		t.Fatalf("cred = %+v", cred)
	}

	// Second call hits ReuseTokenSource cache (no second HTTP call).
	tok2, err := ts.Token()
	if err != nil || tok2.AccessToken != "pkj-access-token" {
		t.Fatalf("second Token: %v, %+v", err, tok2)
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("tokenCalls = %d, want 1 (cached)", got)
	}
}

func TestRoundTripperWithPrivateKeyJWTClientAuth(t *testing.T) {
	rsaKey, _, _ := generateTestRSAKey(t)

	var as *httptest.Server
	as = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthorizationServerMetadata{
				Issuer:        as.URL,
				TokenEndpoint: as.URL + "/token",
			})
		case "/token":
			_ = r.ParseForm()
			if r.Form.Get("client_assertion_type") != oauth.ClientAssertionTypeJWTBearer {
				http.Error(w, "missing client_assertion_type", http.StatusUnauthorized)
				return
			}
			_, claims := parseAndVerifyJWT(t, r.Form.Get("client_assertion"), &rsaKey.PublicKey)
			if claims["sub"] != "rt-pkj-client" {
				http.Error(w, "wrong sub", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "rt-pkj-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer as.Close()

	var rs *httptest.Server
	rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-protected-resource" {
			auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
				Resource:             rs.URL,
				AuthorizationServers: []string{as.URL},
			}).ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer rt-pkj-token" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+rs.URL+`/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ok-pkj"))
	}))
	defer rs.Close()

	client := oauth.NewClient(oauth.Options{
		GrantType: oauth.GrantTypeClientCredentials,
		ClientAuth: &oauth.PrivateKeyJWT{
			ClientID:  "rt-pkj-client",
			Signer:    rsaKey,
			Algorithm: "RS256",
		},
		AllowPrivateAddresses: true,
	})
	resp, err := client.Get(rs.URL + "/hooks")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok-pkj" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestJWTBearerTokenSource(t *testing.T) {
	var calls atomic.Int32
	var as *httptest.Server
	as = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthorizationServerMetadata{
				Issuer:        as.URL,
				TokenEndpoint: as.URL + "/token",
			})
		case "/token":
			calls.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != oauth.GrantTypeJWTBearer {
				http.Error(w, "wrong grant_type", http.StatusBadRequest)
				return
			}
			if r.Form.Get("assertion") != "workload-oidc-jwt" {
				http.Error(w, "wrong assertion", http.StatusBadRequest)
				return
			}
			if r.Form.Get("scope") != "hooks:emit" {
				http.Error(w, "wrong scope", http.StatusBadRequest)
				return
			}
			if r.Header.Get("Authorization") != "" || r.Form.Get("client_id") != "" {
				http.Error(w, "expected clientless request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "workload-access-token",
				"token_type":   "Bearer",
				"expires_in":   1800,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer as.Close()

	var rs *httptest.Server
	rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-protected-resource" {
			auth.ProtectedResourceMetadataHandler(&auth.ProtectedResourceMetadata{
				Resource:             rs.URL,
				AuthorizationServers: []string{as.URL},
			}).ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer rs.Close()

	ts := oauth.JWTBearerTokenSource(oauth.JWTBearerConfig{
		Assertion: func(ctx context.Context) (string, error) {
			return "workload-oidc-jwt", nil
		},
		Resource:              rs.URL,
		Scopes:                []string{"hooks:emit"},
		AllowPrivateAddresses: true,
	})

	tok, err := ts.Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok.AccessToken != "workload-access-token" {
		t.Fatalf("AccessToken = %q", tok.AccessToken)
	}
	// Cached by ReuseTokenSource.
	tok2, err := ts.Token()
	if err != nil || tok2.AccessToken != "workload-access-token" {
		t.Fatalf("second Token: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}
}

func TestTokenExchangeTokenSourceAndIDJAGChain(t *testing.T) {
	var idpCalls, asCalls atomic.Int32

	// Enterprise IdP supporting RFC 8693 Token Exchange -> ID-JAG.
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idpCalls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != oauth.GrantTypeTokenExchange {
			http.Error(w, "wrong grant_type", http.StatusBadRequest)
			return
		}
		if r.Form.Get("subject_token") != "user-id-token" || r.Form.Get("subject_token_type") != oauth.TokenTypeIDToken {
			http.Error(w, "wrong subject_token", http.StatusBadRequest)
			return
		}
		if r.Form.Get("actor_token") != "agent-actor-token" || r.Form.Get("actor_token_type") != oauth.TokenTypeAccessToken {
			http.Error(w, "wrong actor_token", http.StatusBadRequest)
			return
		}
		if r.Form.Get("requested_token_type") != oauth.TokenTypeIDJAG {
			http.Error(w, "wrong requested_token_type", http.StatusBadRequest)
			return
		}
		if r.Form.Get("audience") != "https://as.example.com" || r.Form.Get("resource") != "https://mcp.example.com/hooks" {
			http.Error(w, "wrong audience/resource", http.StatusBadRequest)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != "ema-client" || pass != "ema-secret" {
			http.Error(w, "missing basic auth", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      "signed-id-jag-jwt",
			"issued_token_type": oauth.TokenTypeIDJAG,
			"token_type":        "N_A",
			"expires_in":        300,
		})
	}))
	defer idp.Close()

	// Resource AS accepting ID-JAG via RFC 7523 jwt-bearer.
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asCalls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != oauth.GrantTypeJWTBearer || r.Form.Get("assertion") != "signed-id-jag-jwt" {
			http.Error(w, "invalid jwt-bearer grant", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "final-resource-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer as.Close()

	idJAGSource := oauth.TokenExchangeTokenSource(oauth.TokenExchangeConfig{
		TokenURL: idp.URL + "/token",
		SubjectToken: func(context.Context) (string, error) {
			return "user-id-token", nil
		},
		SubjectTokenType: oauth.TokenTypeIDToken,
		ActorToken: func(context.Context) (string, error) {
			return "agent-actor-token", nil
		},
		ActorTokenType:        oauth.TokenTypeAccessToken,
		RequestedTokenType:    oauth.TokenTypeIDJAG,
		Audience:              "https://as.example.com",
		Resource:              "https://mcp.example.com/hooks",
		Scopes:                []string{"hooks:read"},
		ClientAuth:            oauth.ClientSecretBasic("ema-client", "ema-secret"),
		AllowPrivateAddresses: true,
	})

	idJAG, err := idJAGSource.Token()
	if err != nil {
		t.Fatalf("TokenExchange Token: %v", err)
	}
	if idJAG.AccessToken != "signed-id-jag-jwt" {
		t.Fatalf("idJAG = %q", idJAG.AccessToken)
	}
	if idJAG.Extra("issued_token_type") != oauth.TokenTypeIDJAG {
		t.Fatalf("issued_token_type = %v, want %s", idJAG.Extra("issued_token_type"), oauth.TokenTypeIDJAG)
	}

	// Chain ID-JAG into JWTBearerTokenSource -> final resource token.
	finalTS := oauth.JWTBearerTokenSource(oauth.JWTBearerConfig{
		TokenURL: as.URL + "/token",
		Assertion: func(context.Context) (string, error) {
			tok, err := idJAGSource.Token()
			if err != nil {
				return "", err
			}
			return tok.AccessToken, nil
		},
		Resource:              "https://mcp.example.com/hooks",
		AllowPrivateAddresses: true,
	})

	finalTok, err := finalTS.Token()
	if err != nil {
		t.Fatalf("final Token: %v", err)
	}
	if finalTok.AccessToken != "final-resource-token" {
		t.Fatalf("finalTok = %q", finalTok.AccessToken)
	}
	// Both sources cached.
	if idpCalls.Load() != 1 || asCalls.Load() != 1 {
		t.Fatalf("idpCalls=%d asCalls=%d, want 1, 1", idpCalls.Load(), asCalls.Load())
	}
}

func TestValidateEndpointURLAndSSRFGuard(t *testing.T) {
	blocked := []string{
		"http://auth.example.com/token",
		"ftp://auth.example.com/token",
		"https://localhost/token",
		"https://sub.localhost/token",
		"https://LOCALHOST./token",
		"https://127.0.0.1/token",
		"https://127.0.0.1:8443/token",
		"https://[::1]/token",
		"https://10.0.0.1/token",
		"https://172.16.0.1/token",
		"https://192.168.1.1/token",
		"https://169.254.169.254/latest/meta-data",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://100.64.0.1/token",
		"https://[fc00::1]/token",
		"https://[fd00:ec2::254]/latest/meta-data",
		"https://[fe80::1]/token",
		"https://[::ffff:127.0.0.1]/token",
		"https://[::ffff:169.254.169.254]/token",
		"https://0.0.0.0/token",
		"https://[::]/token",
		"https://user:pass@auth.example.com/token",
		"https://auth.example.com/token#frag",
		"not-a-url",
	}
	for _, u := range blocked {
		if err := oauth.ValidateEndpointURL(u, false); err == nil {
			t.Errorf("ValidateEndpointURL(%q, false) expected error, got nil", u)
		}
	}

	allowedPublic := []string{
		"https://auth.example.com/token",
		"https://auth.example.com:8443/.well-known/oauth-authorization-server",
		"https://93.184.216.34/token",
		"https://[2606:2800:220:1:248:1893:25c8:1946]/token",
	}
	for _, u := range allowedPublic {
		if err := oauth.ValidateEndpointURL(u, false); err != nil {
			t.Errorf("ValidateEndpointURL(%q, false) unexpected error: %v", u, err)
		}
	}

	allowedPrivate := []string{
		"http://127.0.0.1:8080/token",
		"http://localhost:3000/token",
		"http://[::1]:8080/token",
		"https://10.0.0.1/token",
		"https://192.168.1.1/token",
	}
	for _, u := range allowedPrivate {
		if err := oauth.ValidateEndpointURL(u, true); err != nil {
			t.Errorf("ValidateEndpointURL(%q, true) unexpected error: %v", u, err)
		}
	}

	// Verify SSRF guard is enforced by default across discovery, DCR, RoundTripper, and token sources.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	ctx := context.Background()
	if _, err := oauth.DiscoverProtectedResourceMetadata(ctx, srv.Client(), srv.URL, "", false); err == nil {
		t.Errorf("DiscoverProtectedResourceMetadata should reject loopback URL by default")
	}
	if _, err := oauth.DiscoverAuthorizationServerMetadata(ctx, srv.Client(), srv.URL, false); err == nil {
		t.Errorf("DiscoverAuthorizationServerMetadata should reject loopback URL by default")
	}
	if _, err := oauth.RegisterClient(ctx, srv.Client(), srv.URL+"/register", &oauth.ClientMetadata{ClientName: "test"}, false); err == nil {
		t.Errorf("RegisterClient should reject loopback URL by default")
	}

	// RoundTripper without AllowPrivateAddresses rejects loopback discovery on 401.
	rtClient := oauth.NewClient(oauth.Options{
		GrantType:    oauth.GrantTypeClientCredentials,
		ClientID:     "c",
		ClientSecret: "s",
	})
	if _, err := rtClient.Get(srv.URL + "/hooks"); err == nil {
		t.Errorf("RoundTripper should reject loopback discovery when AllowPrivateAddresses is false")
	}

	// Token sources without AllowPrivateAddresses reject loopback TokenURL.
	rsaKey, _, _ := generateTestRSAKey(t)
	pkjTS := oauth.PrivateKeyJWTTokenSource(oauth.PrivateKeyJWTConfig{
		ClientID: "c",
		Signer:   rsaKey,
		TokenURL: srv.URL + "/token",
	})
	if _, err := pkjTS.Token(); err == nil {
		t.Errorf("PrivateKeyJWTTokenSource should reject loopback TokenURL by default")
	}

	jwtTS := oauth.JWTBearerTokenSource(oauth.JWTBearerConfig{
		TokenURL:  srv.URL + "/token",
		Assertion: func(context.Context) (string, error) { return "jwt", nil },
	})
	if _, err := jwtTS.Token(); err == nil {
		t.Errorf("JWTBearerTokenSource should reject loopback TokenURL by default")
	}

	exchTS := oauth.TokenExchangeTokenSource(oauth.TokenExchangeConfig{
		TokenURL:         srv.URL + "/token",
		SubjectToken:     func(context.Context) (string, error) { return "tok", nil },
		SubjectTokenType: oauth.TokenTypeIDToken,
	})
	if _, err := exchTS.Token(); err == nil {
		t.Errorf("TokenExchangeTokenSource should reject loopback TokenURL by default")
	}
}

func TestClientAuthenticators(t *testing.T) {
	ctx := context.Background()

	t.Run("ClientSecretPost", func(t *testing.T) {
		form := url.Values{}
		hdr := make(http.Header)
		hdr.Set("Authorization", "Basic stale")
		if err := oauth.ClientSecretPost("cid", "csec").AuthenticateClient(ctx, "https://auth.example.com/token", form, hdr); err != nil {
			t.Fatalf("AuthenticateClient: %v", err)
		}
		if hdr.Get("Authorization") != "" || form.Get("client_id") != "cid" || form.Get("client_secret") != "csec" {
			t.Fatalf("unexpected form=%v hdr=%v", form, hdr)
		}
	})

	t.Run("ClientAuthenticatorFunc", func(t *testing.T) {
		called := false
		fn := oauth.ClientAuthenticatorFunc(func(_ context.Context, tokenEndpoint string, form url.Values, headers http.Header) error {
			called = true
			headers.Set("X-Custom-Auth", tokenEndpoint)
			return nil
		})
		hdr := make(http.Header)
		if err := fn.AuthenticateClient(ctx, "https://auth.example.com/token", url.Values{}, hdr); err != nil {
			t.Fatalf("AuthenticateClient: %v", err)
		}
		if !called || hdr.Get("X-Custom-Auth") != "https://auth.example.com/token" {
			t.Fatalf("called=%v hdr=%v", called, hdr)
		}
	})
}
