package sslanalyzer

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"time"
)

type SSLResult struct {
	Valid         bool      `json:"valid"`
	Issuer        string    `json:"issuer"`
	Subject       string    `json:"subject"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	DaysUntilExp  int       `json:"days_until_expiry"`
	SANs          []string  `json:"sans"`
	TLSVersion    string    `json:"tls_version"`
	CipherSuite   string    `json:"cipher_suite"`
	Protocol      string    `json:"protocol"`
}

func Analyze(targetURL string) (*SSLResult, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	host := parsed.Host
	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("not HTTPS")
	}

	if !containsPort(host) {
		host = host + ":443"
	}

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 10 * time.Second},
		"tcp",
		host,
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	cert := state.PeerCertificates[0]

	return &SSLResult{
		Valid:         isCertValid(cert),
		Issuer:        cert.Issuer.CommonName,
		Subject:       cert.Subject.CommonName,
		NotBefore:     cert.NotBefore,
		NotAfter:      cert.NotAfter,
		DaysUntilExp:  int(time.Until(cert.NotAfter).Hours() / 24),
		SANs:          cert.DNSNames,
		TLSVersion:    tlsVersionString(state.Version),
		CipherSuite:   tls.CipherSuiteName(state.CipherSuite),
		Protocol:      "TLS",
	}, nil
}

func isCertValid(cert *x509.Certificate) bool {
	now := time.Now()
	return now.After(cert.NotBefore) && now.Before(cert.NotAfter)
}

func tlsVersionString(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}

func containsPort(host string) bool {
	_, _, err := net.SplitHostPort(host)
	return err == nil
}