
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

func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(host, ".")
}

func (s Scope) Allows(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("only HTTP and HTTPS are allowed")
	}

	host := NormalizeHost(u.Hostname())
	if host == "" {
		return fmt.Errorf("missing hostname")
	}

	allowed := false

	for _, candidate := range s.AllowedHosts {
		candidate = NormalizeHost(candidate)

		if host == candidate ||
			strings.HasSuffix(host, "."+candidate) {
			allowed = true
			break
		}
	}

	if !allowed {
		return fmt.Errorf("target is outside authorized scope")
	}

	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsGlobalUnicast() ||
			ip.IsPrivate() ||
			ip.IsLoopback() ||
			ip.IsLinkLocalUnicast() {
			return fmt.Errorf("non-public IP blocked")
		}
	}

	return nil
}
