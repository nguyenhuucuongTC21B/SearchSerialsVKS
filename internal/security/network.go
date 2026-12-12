
package security

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(
			req *http.Request,
			via []*http.Request,
		) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 15 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConns: 10,
			MaxIdleConnsPerHost: 2,
		},
	}
}

func CheckDNS(ctx context.Context, hostname string) error {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, hostname)
	if err != nil {
		return fmt.Errorf("DNS lookup failed: %w", err)
	}

	if len(ips) == 0 {
		return fmt.Errorf("no DNS address found")
	}

	for _, entry := range ips {
		ip := entry.IP

		if !ip.IsGlobalUnicast() ||
			ip.IsPrivate() ||
			ip.IsLoopback() ||
			ip.IsLinkLocalUnicast() {
			return fmt.Errorf("DNS resolved to restricted address")
		}
	}

	return nil
}
