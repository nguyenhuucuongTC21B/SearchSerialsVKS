package recon

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// PortScanResult represents the result of a port scan
type PortScanResult struct {
	Host    string       `json:"host"`
	Ports   []PortStatus `json:"ports"`
	Duration string      `json:"duration"`
}

type PortStatus struct {
	Port    int    `json:"port"`
	State   string `json:"state"` // open, closed, filtered
	Service string `json:"service"`
}

// Common ports and their services
var commonPorts = map[int]string{
	21:   "FTP",
	22:   "SSH",
	23:   "Telnet",
	25:   "SMTP",
	53:   "DNS",
	80:   "HTTP",
	110:  "POP3",
	143:  "IMAP",
	443:  "HTTPS",
	993:  "IMAPS",
	995:  "POP3S",
	3306: "MySQL",
	3389: "RDP",
	5432: "PostgreSQL",
	5900: "VNC",
	8080: "HTTP-Proxy",
	8443: "HTTPS-Alt",
}

// ScanPorts performs TCP port scanning on a target host
func ScanPorts(ctx context.Context, host string, ports []int, timeout time.Duration) PortScanResult {
	result := PortScanResult{
		Host:  host,
		Ports: []PortStatus{},
	}

	start := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Limit concurrency
	sem := make(chan struct{}, 50)

	for _, port := range ports {
		select {
		case <-ctx.Done():
			break
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			address := fmt.Sprintf("%s:%d", host, p)
			conn, err := net.DialTimeout("tcp", address, timeout)

			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				result.Ports = append(result.Ports, PortStatus{
					Port:    p,
					State:   "closed",
					Service: commonPorts[p],
				})
			} else {
				conn.Close()
				result.Ports = append(result.Ports, PortStatus{
					Port:    p,
					State:   "open",
					Service: commonPorts[p],
				})
			}
		}(port)
	}

	wg.Wait()
	result.Duration = time.Since(start).String()

	return result
}

// ScanCommonPorts scans common ports on a target
func ScanCommonPorts(ctx context.Context, host string) PortScanResult {
	ports := []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 3389, 5432, 5900, 8080, 8443}
	return ScanPorts(ctx, host, ports, 2*time.Second)
}

// DNSLookup performs DNS resolution and returns all IP addresses
type DNSResult struct {
	Domain string   `json:"domain"`
	IPs    []string `json:"ips"`
	CNAME  string   `json:"cname,omitempty"`
	MX     []string `json:"mx,omitempty"`
	NS     []string `json:"ns,omitempty"`
	TXT    []string `json:"txt,omitempty"`
}

func DNSLookup(ctx context.Context, domain string) DNSResult {
	result := DNSResult{
		Domain: domain,
	}

	// A records
	ips, err := net.LookupHost(domain)
	if err == nil {
		result.IPs = ips
	}

	// CNAME
	cname, err := net.LookupCNAME(domain)
	if err == nil {
		result.CNAME = cname
	}

	// MX records
	mx, err := net.LookupMX(domain)
	if err == nil {
		for _, m := range mx {
			result.MX = append(result.MX, m.Host)
		}
	}

	// NS records
	ns, err := net.LookupNS(domain)
	if err == nil {
		for _, n := range ns {
			result.NS = append(result.NS, n.Host)
		}
	}

	// TXT records
	txt, err := net.LookupTXT(domain)
	if err == nil {
		result.TXT = txt
	}

	return result
}

// GeoIPLookup performs basic geoip lookup (placeholder - would use external API)
type GeoIPResult struct {
	IP       string `json:"ip"`
	Country  string `json:"country"`
	City     string `json:"city"`
	Org      string `json:"org"`
}

func GeoIPLookup(ip string) GeoIPResult {
	// Placeholder - in production, would use MaxMind or similar
	return GeoIPResult{
		IP:      ip,
		Country: "Unknown",
		City:    "Unknown",
		Org:     "Unknown",
	}
}

// SubdomainEnum performs basic subdomain enumeration using common prefixes
func SubdomainEnum(ctx context.Context, domain string) []string {
	commonSubdomains := []string{
		"www", "mail", "ftp", "localhost", "webmail", "smtp", "pop",
		"ns1", "ns2", "dns", "dns1", "dns2", "mx", "mx1", "mx2",
		"admin", "api", "app", "dev", "staging", "test", "beta",
		"portal", "shop", "store", "blog", "news", "forum",
	}

	var discovered []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, sub := range commonSubdomains {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()

			fqdn := fmt.Sprintf("%s.%s", s, domain)
			_, err := net.LookupHost(fqdn)

			if err == nil {
				mu.Lock()
				discovered = append(discovered, fqdn)
				mu.Unlock()
			}
		}(sub)
	}

	wg.Wait()
	return discovered
}

// ReverseDNS performs reverse DNS lookup
func ReverseDNS(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil {
		return ""
	}
	if len(names) > 0 {
		return names[0]
	}
	return ""
}

// GetLocalIPs returns all local IP addresses
func GetLocalIPs() []string {
	var ips []string

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				ips = append(ips, ipnet.IP.String())
			}
		}
	}

	return ips
}

// ParseTarget validates and normalizes a target (IP or domain)
func ParseTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", fmt.Errorf("empty target")
	}

	// Check if it's an IP
	if ip := net.ParseIP(target); ip != nil {
		return ip.String(), nil
	}

	// Check if it's a domain
	if strings.Contains(target, ".") {
		return target, nil
	}

	return "", fmt.Errorf("invalid target: %s", target)
}