package oauth

import (
	"context"
	"errors"
	"slices"

	"golang.org/x/oauth2"
)

// RefreshGrant is a host-leased refresh token and its original binding.
type RefreshGrant struct {
	Issuer   string
	Resource string
	// ClientID, when known, must match Options.ClientID or PrivateKeyJWT.ClientID.
	ClientID     string
	RefreshToken string
}

// RefreshTask is owned by the host session. Keep one per leased grant.
type RefreshTask struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// StartRefresh exchanges a leased grant using the session's deadline, selected
// metadata and explicit Options.Resource and ClientID or ClientAuth. It neither
// reads nor writes the RoundTripper's store. Do not also refresh this grant
// through RoundTrip. The publisher must honor cancellation and atomically
// check the deadline and lease at commit, returning an error if logout or a
// newer login superseded it. Losing a rotated token can require a new login.
func (rt *RoundTripper) StartRefresh(session context.Context, meta AuthorizationServerMetadata, grant RefreshGrant, publish func(context.Context, *oauth2.Token) error) (*RefreshTask, error) {
	if _, ok := session.Deadline(); !ok || publish == nil {
		return nil, errors.New("oauth: refresh requires a session deadline and publisher")
	}
	resource, err := resourceIndicator(rt.opts.Resource)
	if err != nil || resource != grant.Resource || meta.Issuer == "" || meta.Issuer != grant.Issuer || grant.RefreshToken == "" {
		return nil, errors.New("oauth: missing or mismatched refresh grant")
	}
	client := ClientInfo{ClientID: rt.opts.ClientID, ClientSecret: rt.opts.ClientSecret}
	if jwt, ok := rt.opts.ClientAuth.(*PrivateKeyJWT); ok && jwt != nil {
		if client.ClientID != "" && client.ClientID != jwt.ClientID {
			return nil, errors.New("oauth: conflicting refresh client IDs")
		}
		client.ClientID = jwt.ClientID
	}
	if grant.ClientID != "" && grant.ClientID != client.ClientID {
		return nil, errors.New("oauth: mismatched refresh client ID")
	}
	if client.ClientID == "" && rt.opts.ClientAuth == nil {
		return nil, errors.New("oauth: refresh requires explicit client credentials")
	}
	if err := session.Err(); err != nil {
		return nil, err
	}
	meta.TokenEndpointAuthMethodsSupported = slices.Clone(meta.TokenEndpointAuthMethodsSupported)
	ctx, cancel := context.WithCancel(session)
	task := &RefreshTask{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(task.done)
		defer cancel()
		replacement, err := rt.exchangeRefresh(ctx, &meta, resource, &client, grant.RefreshToken)
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			err = publish(ctx, replacement)
		}
		task.err = err
	}()
	return task, nil
}

// Wait waits only for publication. Canceling ctx leaves the owner running.
// After success, reload the active grant from the store before delivery.
func (t *RefreshTask) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.done:
		if err := ctx.Err(); err != nil {
			return err
		}
		return t.err
	}
}

// Shutdown cancels exchange or publication and joins the owner.
func (t *RefreshTask) Shutdown() {
	t.cancel()
	<-t.done
}
