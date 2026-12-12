package oauth

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// RFC 6598 Carrier-Grade NAT (Shared Address Space) 100.64.0.0/10.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// ValidateEndpointURL checks that rawURL is a safe OAuth endpoint URL.
//
// When allowPrivate is false (the default), rawURL must use https and must not
// target localhost, loopback, RFC 1918 private, CGNAT, link-local / cloud
// metadata (e.g. 169.254.169.254, metadata.google.internal), IPv6 ULA/link-local,
// multicast, or unspecified addresses.
//
// When allowPrivate is true, http and private/local addresses are permitted
// (intended for local development and tests).
func ValidateEndpointURL(rawURL string, allowPrivate bool) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.Contains(rawURL, "#") {
		return fmt.Errorf("oauth: invalid endpoint URL %q", rawURL)
	}

	scheme := strings.ToLower(u.Scheme)
	if allowPrivate {
		if scheme != "https" && scheme != "http" {
			return fmt.Errorf("oauth: endpoint URL %q must use https or http", rawURL)
		}
		return nil
	}

	if scheme != "https" {
		return fmt.Errorf("oauth: endpoint URL %q must use https", rawURL)
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return fmt.Errorf("oauth: invalid endpoint URL %q", rawURL)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return fmt.Errorf("oauth: endpoint URL %q targets a disallowed local or metadata host", rawURL)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if isDisallowedAddr(addr) {
			return fmt.Errorf("oauth: endpoint URL %q targets a disallowed private or local address", rawURL)
		}
	}

	return nil
}

func isDisallowedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		!addr.IsGlobalUnicast() ||
		cgnatPrefix.Contains(addr)
}

func guardedHTTPClient(client *http.Client, allowPrivate bool) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	if allowPrivate {
		return client
	}
	cp := *client
	origCheck := cp.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := ValidateEndpointURL(req.URL.String(), false); err != nil {
			return err
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("oauth: stopped after 10 redirects")
		}
		return nil
	}
	return &cp
}
