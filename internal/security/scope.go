
package security

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

type Scope struct {
	AllowedHosts []string
}

// NormalizeHost normalizes a hostname.
func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(host, ".")
}

// ParseTarget parses and validates a target URL.
func ParseTarget(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("only HTTP and HTTPS are allowed")
	}

	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing hostname")
	}

	if u.User != nil {
		return nil, fmt.Errorf("URL credentials are not allowed")
	}

	return u, nil
}

// Allows checks whether a target belongs to authorized scope.
func (s Scope) Allows(rawURL string) error {
	u, err := ParseTarget(rawURL)
	if err != nil {
		return err
	}

	host := NormalizeHost(u.Hostname())

	allowed := false

	for _, candidate := range s.AllowedHosts {
		candidate = NormalizeHost(candidate)

		if candidate == "" {
			continue
		}

		if host == candidate ||
			strings.HasSuffix(host, "."+candidate) {
			allowed = true
			break
		}
	}

	if !allowed {
		return fmt.Errorf(
			"target %q is outside authorized scope",
			host,
		)
	}

	// Block private, loopback and link-local IP addresses.
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsGlobalUnicast() ||
			ip.IsPrivate() ||
			ip.IsLoopback() ||
			ip.IsLinkLocalUnicast() {
			return fmt.Errorf("restricted IP address blocked")
		}
	}

	return nil
}
