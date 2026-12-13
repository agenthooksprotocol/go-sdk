package oauth_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthooksprotocol/go-sdk/auth"
	"github.com/agenthooksprotocol/go-sdk/auth/oauth"
	"golang.org/x/oauth2"
)

const audience = "https://EXAMPLE.com:443?tenant=%2F"

func TestDiscoveryAndTokenFailures(t *testing.T) {
	const clientID = "https://example.com/client.json"
	for _, tc := range []struct {
		name, methods, grant string
		custom               bool
		status               int
		code                 string
		want                 auth.Code
	}{
		{"browser", "", oauth.GrantTypeAuthorizationCode, false, 400, "invalid_grant", auth.CodeAccessDenied},
		{"unsupported PKCE", `,"code_challenge_methods_supported":["plain"]`, oauth.GrantTypeAuthorizationCode, false, 0, "", ""},
		{"service", `,"code_challenge_methods_supported":["plain"]`, oauth.GrantTypeClientCredentials, false, 429, "invalid_client", auth.CodeProviderFailed},
		{"custom", "", oauth.GrantTypeClientCredentials, true, 503, "invalid_client", auth.CodeProviderFailed},
		{"unknown", "", oauth.GrantTypeClientCredentials, false, 400, "vendor", auth.CodeProviderFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				issuer := "http://" + r.Host
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/.well-known/oauth-protected-resource":
					fmt.Fprintf(w, `{"authorization_servers":[%q]}`, issuer)
				case "/.well-known/oauth-authorization-server":
					fmt.Fprintf(w, `{"issuer":%q,"token_endpoint":"%s/token","authorization_endpoint":"%s/login","authorization_response_iss_parameter_supported":false,"client_id_metadata_document_supported":true%s}`, issuer, issuer, issuer, tc.methods)
				case "/token":
					calls.Add(1)
					id, secret, ok := r.BasicAuth()
					if !ok || id != url.QueryEscape(clientID) || secret != "secret" || r.FormValue("resource") != audience {
						t.Error("lost confidential registration or audience")
					}
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(tc.status)
					fmt.Fprintf(w, `{"error":%q,"error_description":"sensitive"}`, tc.code)
				default:
					w.WriteHeader(401)
				}
			}))
			defer srv.Close()
			meta, err := oauth.DiscoverAuthorizationServerMetadata(t.Context(), srv.Client(), srv.URL, true)
			if err != nil || meta.AuthorizationResponseISSParameterSupported == nil || *meta.AuthorizationResponseISSParameterSupported {
				t.Fatalf("expected explicit false: %+v, %v", meta, err)
			}
			opts := oauth.Options{ClientID: clientID, ClientSecret: "secret", Resource: audience + "#fragment", AllowPrivateAddresses: true, GrantType: tc.grant,
				Authorize: func(ctx context.Context, raw string) (string, string, error) {
					if tc.status == 0 {
						t.Fatal("browser opened without S256 support")
					}
					if issuer, required := oauth.AuthorizationResponseIssuer(ctx); issuer != srv.URL || required {
						t.Fatal("incorrect issuer metadata")
					}
					u, err := url.Parse(raw)
					if err != nil {
						t.Fatal(err)
					}
					q := u.Query()
					if q.Get("code_challenge_method") != "S256" || q.Get("resource") != audience {
						t.Fatal("incorrect PKCE or resource")
					}
					return "code", q.Get("state"), nil
				}}
			if tc.custom {
				opts.ClientAuth = oauth.ClientSecretBasic(clientID, "secret")
			}
			resp, err := oauth.NewClient(opts).Get(srv.URL)
			if err == nil {
				resp.Body.Close()
				t.Fatal("expected failure")
			}
			if tc.status == 0 {
				if !strings.Contains(err.Error(), "S256") {
					t.Fatal(err)
				}
				return
			}
			var endpoint *oauth.TokenEndpointError
			if !errors.As(err, &endpoint) || endpoint.Refresh || endpoint.StatusCode != tc.status ||
				endpoint.ErrorCode != tc.code || endpoint.RetryAfter != "60" || strings.Contains(err.Error(), "sensitive") ||
				auth.Classify(err).Code != tc.want || calls.Load() != 1 {
				t.Fatalf("unexpected failure: %v, calls %d", err, calls.Load())
			}
		})
	}
}

func TestHostRefresh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("resource") != audience || r.FormValue("grant_type") != "refresh_token" {
			t.Error("incorrect refresh parameters")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.FormValue("refresh_token") == "old" {
			fmt.Fprint(w, `{"access_token":"access","refresh_token":"rotated"}`)
			return
		}
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}))
	defer srv.Close()
	store := oauth.NewInMemoryTokenStore()
	rt := oauth.NewRoundTripper(oauth.Options{ClientID: "client", Resource: audience, AllowPrivateAddresses: true, Store: store})
	meta := oauth.AuthorizationServerMetadata{Issuer: srv.URL, TokenEndpoint: srv.URL, CodeChallengeMethodsSupported: []string{"plain"}}
	grant := oauth.RefreshGrant{Issuer: srv.URL, Resource: audience, ClientID: "client", RefreshToken: "old"}
	session, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, mode := range []string{"publish", "logout", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{})
			commit := make(chan struct{})
			stale := errors.New("lease superseded")
			var generation atomic.Int64
			task, err := rt.StartRefresh(session, meta, grant, func(ctx context.Context, tok *oauth2.Token) error {
				close(started)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-commit:
				}
				if tok.RefreshToken != "rotated" {
					t.Error("expected rotated token")
				}
				if !generation.CompareAndSwap(0, 1) {
					return stale
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer task.Shutdown()
			select {
			case <-started:
			case <-session.Done():
				t.Fatal(session.Err())
			}
			waiter, stop := context.WithCancel(session)
			stop()
			if !errors.Is(task.Wait(waiter), context.Canceled) {
				t.Fatal("waiter still active")
			}
			var want error
			switch mode {
			case "logout":
				generation.Store(2)
				want = stale
			case "shutdown":
				task.Shutdown()
				want = context.Canceled
			}
			close(commit)
			if err := task.Wait(session); !errors.Is(err, want) {
				t.Fatal(err)
			}
			if (generation.Load() == 1) != (mode == "publish") {
				t.Fatal("unexpected publication")
			}
			if saved, err := store.GetTokens(session); err != nil || saved != nil {
				t.Fatal("wrote automatic store")
			}
		})
	}
	publish := func(context.Context, *oauth2.Token) error { t.Error("unexpected publication"); return nil }
	if _, err := rt.StartRefresh(t.Context(), meta, grant, publish); err == nil {
		t.Fatal("unbounded refresh")
	}
	expired, stop := context.WithDeadline(session, time.Now().Add(-time.Second))
	defer stop()
	if _, err := rt.StartRefresh(expired, meta, grant, publish); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired session")
	}
	wrong := grant
	wrong.Resource += "/"
	if _, err := rt.StartRefresh(session, meta, wrong, publish); err == nil {
		t.Fatal("wrong audience")
	}
	wrong = grant
	wrong.ClientID = "other"
	if _, err := rt.StartRefresh(session, meta, wrong, publish); err == nil {
		t.Fatal("accepted grant from a different client")
	}
	jwtClient := oauth.NewRoundTripper(oauth.Options{Resource: audience, ClientAuth: &oauth.PrivateKeyJWT{ClientID: "client"}})
	if _, err := jwtClient.StartRefresh(session, meta, wrong, publish); err == nil {
		t.Fatal("accepted grant from a different JWT client")
	}
	grant.RefreshToken = "rejected"
	task, err := rt.StartRefresh(session, meta, grant, publish)
	if err != nil {
		t.Fatal(err)
	}
	defer task.Shutdown()
	err = task.Wait(session)
	var endpoint *oauth.TokenEndpointError
	if !errors.As(err, &endpoint) || !endpoint.Refresh || auth.Classify(err).Code != auth.CodeRefreshRejected {
		t.Fatalf("expected rejected refresh: %v", err)
	}
}
