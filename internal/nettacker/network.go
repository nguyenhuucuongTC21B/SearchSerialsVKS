package nettacker

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// NetworkScanResult contains network discovery results
type NetworkScanResult struct {
	Host     string `json:"host"`
	Alive    bool   `json:"alive"`
	RTT      string `json:"rtt"`
	MAC      string `json:"mac,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
}

// NetworkScanConfig holds configuration for network discovery
type NetworkScanConfig struct {
	Targets []string
	Method  string // "icmp", "tcp", "arp"
	Workers int
	Timeout time.Duration
}

// DiscoverHosts performs network host discovery
func DiscoverHosts(ctx context.Context, config NetworkScanConfig) []NetworkScanResult {
	var results []NetworkScanResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, config.Workers)

	for _, target := range config.Targets {
		wg.Add(1)
		sem <- struct{}{}

		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()

			result := discoverHost(ctx, t, config)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(target)
	}

	wg.Wait()
	return results
}

func discoverHost(ctx context.Context, host string, config NetworkScanConfig) NetworkScanResult {
	result := NetworkScanResult{
		Host: host,
	}

	switch config.Method {
	case "icmp":
		result = pingICMP(ctx, host, config.Timeout)
	case "tcp":
		result = pingTCP(ctx, host, config.Timeout)
	case "arp":
		result = pingARP(ctx, host, config.Timeout)
	default:
		result = pingICMP(ctx, host, config.Timeout)
	}

	return result
}

func pingICMP(ctx context.Context, host string, timeout time.Duration) NetworkScanResult {
	result := NetworkScanResult{Host: host}

	// Use system ping command for simplicity
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", fmt.Sprintf("%d", timeout.Milliseconds()), host)
	} else {
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", fmt.Sprintf("%d", timeout.Seconds()), host)
	}

	output, err := cmd.Output()
	if err != nil {
		return result
	}

	result.Alive = true
	result.RTT = extractRTT(string(output))

	return result
}

func pingTCP(ctx context.Context, host string, timeout time.Duration) NetworkScanResult {
	result := NetworkScanResult{Host: host}

	// Try common ports
	ports := []int{80, 443, 22, 21}
	start := time.Now()

	for _, port := range ports {
		address := fmt.Sprintf("%s:%d", host, port)
		dialer := net.Dialer{Timeout: timeout}
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			conn.Close()
			result.Alive = true
			result.RTT = time.Since(start).String()
			return result
		}
	}

	return result
}

func pingARP(ctx context.Context, host string, timeout time.Duration) NetworkScanResult {
	result := NetworkScanResult{Host: host}

	// ARP ping requires root/admin privileges
	// This is a simplified implementation
	cmd := exec.CommandContext(ctx, "arping", "-c", "1", "-W", fmt.Sprintf("%d", timeout.Seconds()), host)
	output, err := cmd.Output()
	if err != nil {
		return result
	}

	result.Alive = true
	result.MAC = extractMAC(string(output))

	return result
}

func extractRTT(pingOutput string) string {
	// Extract RTT from ping output
	lines := strings.Split(pingOutput, "\n")
	for _, line := range lines {
		if strings.Contains(line, "time=") {
			parts := strings.Split(line, "time=")
			if len(parts) > 1 {
				rtt := strings.Split(parts[1], " ")[0]
				return rtt + "ms"
			}
		}
	}
	return "N/A"
}

func extractMAC(arpOutput string) string {
	lines := strings.Split(arpOutput, "\n")
	for _, line := range lines {
		if strings.Contains(line, "[") && strings.Contains(line, "]") {
			start := strings.Index(line, "[")
			end := strings.Index(line, "]")
			if start != -1 && end != -1 {
				return line[start+1 : end]
			}
		}
	}
	return ""
}

// ScanSubnet performs subnet scanning
func ScanSubnet(ctx context.Context, cidr string, workers int, timeout time.Duration) []NetworkScanResult {
	ips, err := ParseCIDR(cidr)
	if err != nil {
		return nil
	}

	config := NetworkScanConfig{
		Targets: ips,
		Method:  "icmp",
		Workers: workers,
		Timeout: timeout,
	}

	return DiscoverHosts(ctx, config)
}

// GetLocalNetworkInfo returns information about local network interfaces
func GetLocalNetworkInfo() []NetworkInterfaceInfo {
	var interfaces []NetworkInterfaceInfo

	ifaces, err := net.Interfaces()
	if err != nil {
		return interfaces
	}

	for _, iface := range ifaces {
		info := NetworkInterfaceInfo{
			Name:  iface.Name,
			MAC:   iface.HardwareAddr.String(),
			Flags: iface.Flags.String(),
		}

		addrs, err := iface.Addrs()
		if err == nil {
			for _, addr := range addrs {
				info.Addresses = append(info.Addresses, addr.String())
			}
		}

		interfaces = append(interfaces, info)
	}

	return interfaces
}

// NetworkInterfaceInfo contains network interface information
type NetworkInterfaceInfo struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	Addresses []string `json:"addresses"`
	Flags     string   `json:"flags"`
}