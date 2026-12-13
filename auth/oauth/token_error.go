package oauth

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/agenthooksprotocol/go-sdk/auth"
	"golang.org/x/oauth2"
)

// TokenEndpointError retains only the HTTP status, raw Retry-After header,
// OAuth error code and grant phase. Treat server-supplied strings as untrusted.
// Use auth.Classify(err).Recovery() for the host action.
type TokenEndpointError struct {
	StatusCode int
	RetryAfter string `json:"-"`
	ErrorCode  string `json:"-"`
	Refresh    bool
}

func (e *TokenEndpointError) Error() string {
	return fmt.Sprintf("oauth: token endpoint returned HTTP %d", e.StatusCode)
}

// Unwrap exposes a sanitized classification at the provider boundary.
func (e *TokenEndpointError) Unwrap() error {
	code := auth.CodeProviderFailed
	if e.StatusCode != 408 && e.StatusCode != 429 && (e.StatusCode < 500 || e.StatusCode >= 600) {
		switch e.ErrorCode {
		case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "invalid_target", "access_denied":
			code = auth.CodeAccessDenied
			if e.Refresh {
				code = auth.CodeRefreshRejected
			}
		}
	}
	return &auth.Error{Code: code}
}

func endpointError(resp *http.Response, code string, refresh bool) error {
	return &TokenEndpointError{StatusCode: resp.StatusCode, RetryAfter: resp.Header.Get("Retry-After"), ErrorCode: code, Refresh: refresh}
}

func tokenError(err error, refresh bool) error {
	var failure *oauth2.RetrieveError
	if errors.As(err, &failure) && failure.Response != nil {
		return endpointError(failure.Response, failure.ErrorCode, refresh)
	}
	return err
}
