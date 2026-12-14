package nettacker

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// PortScanConfig holds configuration for port scanning
type PortScanConfig struct {
	Targets    []string
	Ports      []int
	Timeout    time.Duration
	Workers    int
	ScanType   string // "tcp", "udp", "syn"
	DetectOS   bool
	DetectSvc  bool
}

// PortScanResult contains results from port scanning
type PortScanResult struct {
	Host      string       `json:"host"`
	OpenPorts []OpenPort   `json:"open_ports"`
	ClosedPorts int       `json:"closed_ports"`
	FilteredPorts int     `json:"filtered_ports"`
	Duration  string      `json:"duration"`
	OS        string      `json:"os,omitempty"`
}

// OpenPort represents an open port with service info
type OpenPort struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
	Version string `json:"version,omitempty"`
	Product string `json:"product,omitempty"`
}

// Common ports with service names
var commonServices = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
	143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
	1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL",
	3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
	8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 9090: "Web-Console",
	27017: "MongoDB",
}

// ScanPorts performs advanced port scanning
func ScanPorts(ctx context.Context, config PortScanConfig) []PortScanResult {
	var results []PortScanResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, config.Workers)

	for _, target := range config.Targets {
		wg.Add(1)
		sem <- struct{}{}

		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()

			result := scanSingleHost(ctx, t, config)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(target)
	}

	wg.Wait()
	return results
}

func scanSingleHost(ctx context.Context, host string, config PortScanConfig) PortScanResult {
	result := PortScanResult{
		Host: host,
	}

	start := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, config.Workers)

	for _, port := range config.Ports {
		select {
		case <-ctx.Done():
			return result
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			openPort := checkPort(ctx, host, p, config.Timeout)
			if openPort != nil {
				mu.Lock()
				result.OpenPorts = append(result.OpenPorts, *openPort)
				mu.Unlock()
			} else {
				mu.Lock()
				result.ClosedPorts++
				mu.Unlock()
			}
		}(port)
	}

	wg.Wait()
	result.Duration = time.Since(start).String()

	// Sort open ports
	sort.Slice(result.OpenPorts, func(i, j int) bool {
		return result.OpenPorts[i].Port < result.OpenPorts[j].Port
	})

	// OS detection (simplified)
	if config.DetectOS {
		result.OS = detectOS(host, result.OpenPorts)
	}

	return result
}

func checkPort(ctx context.Context, host string, port int, timeout time.Duration) *OpenPort {
	address := fmt.Sprintf("%s:%d", host, port)

	dialer := net.Dialer{
		Timeout: timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil
	}
	defer conn.Close()

	service := commonServices[port]
	if service == "" {
		service = "unknown"
	}

	return &OpenPort{
		Port:    port,
		State:   "open",
		Service: service,
	}
}

func detectOS(host string, ports []OpenPort) string {
	// Simplified OS detection based on open ports
	portSet := make(map[int]bool)
	for _, p := range ports {
		portSet[p.Port] = true
	}

	// Windows indicators
	if portSet[135] && portSet[139] && portSet[445] {
		return "Windows (likely)"
	}

	// Linux indicators
	if portSet[22] && portSet[80] && !portSet[135] {
		return "Linux (likely)"
	}

	// macOS indicators
	if portSet[22] && portSet[548] {
		return "macOS (likely)"
	}

	return "Unknown"
}

// ParseCIDR expands CIDR notation to list of IPs
func ParseCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	var ips []string
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		ips = append(ips, ip.String())
	}

	// Remove network and broadcast addresses
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}

	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ParseTargets parses various target formats
func ParseTargets(targets []string) ([]string, error) {
	var allTargets []string

	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}

		// Check if CIDR
		if strings.Contains(target, "/") {
			ips, err := ParseCIDR(target)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR: %s", target)
			}
			allTargets = append(allTargets, ips...)
		} else {
			// Single IP or domain
			allTargets = append(allTargets, target)
		}
	}

	return allTargets, nil
}

// GeneratePortRange generates port list from range string
func GeneratePortRange(portRange string) []int {
	var ports []int

	// Handle comma-separated ranges
	ranges := strings.Split(portRange, ",")
	for _, r := range ranges {
		r = strings.TrimSpace(r)

		if strings.Contains(r, "-") {
			// Range like 80-443
			parts := strings.Split(r, "-")
			if len(parts) == 2 {
				start := parsePort(parts[0])
				end := parsePort(parts[1])
				for p := start; p <= end; p++ {
					ports = append(ports, p)
				}
			}
		} else {
			// Single port
			ports = append(ports, parsePort(r))
		}
	}

	return ports
}

func parsePort(s string) int {
	var port int
	fmt.Sscanf(s, "%d", &port)
	return port
}

// CommonPortSets returns predefined port sets
func CommonPortSets() map[string][]int {
	return map[string][]int{
		"top10":   {21, 22, 23, 25, 53, 80, 110, 143, 443, 3389},
		"top100":  generateTop100Ports(),
		"web":     {80, 443, 8080, 8443, 3000, 5000, 9090},
		"database": {1433, 1521, 3306, 5432, 27017, 6379},
		"all":     generateAllPorts(),
	}
}

func generateTop100Ports() []int {
	// Top 100 most common ports
	return []int{
		1, 7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
		113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513,
		514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
		1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
		2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
		5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009,
		8080, 8081, 8443, 8888, 9090, 9100, 9999, 10000, 32768, 49152, 49153, 49154,
		49155, 49156, 49157,
	}
}

func generateAllPorts() []int {
	ports := make([]int, 65535)
	for i := range ports {
		ports[i] = i + 1
	}
	return ports
}