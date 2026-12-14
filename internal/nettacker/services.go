package nettacker

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// ServiceCheckResult contains results from service-specific checks
type ServiceCheckResult struct {
	Host     string          `json:"host"`
	Port     int             `json:"port"`
	Service  string          `json:"service"`
	Checks   []ServiceFinding `json:"checks"`
	Reachable bool           `json:"reachable"`
}

// ServiceFinding represents a service-specific finding
type ServiceFinding struct {
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Details  string `json:"details"`
}

// ServiceScanConfig holds configuration for service scanning
type ServiceScanConfig struct {
	Targets []string
	Ports   []int
	Timeout time.Duration
	Workers int
}

// ScanServices performs service-specific security checks
func ScanServices(ctx context.Context, config ServiceScanConfig) []ServiceCheckResult {
	var results []ServiceCheckResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, config.Workers)

	for _, target := range config.Targets {
		for _, port := range config.Ports {
			wg.Add(1)
			sem <- struct{}{}

			go func(t string, p int) {
				defer wg.Done()
				defer func() { <-sem }()

				result := checkService(ctx, t, p, config.Timeout)
				if result != nil {
					mu.Lock()
					results = append(results, *result)
					mu.Unlock()
				}
			}(target, port)
		}
	}

	wg.Wait()
	return results
}

func checkService(ctx context.Context, host string, port int, timeout time.Duration) *ServiceCheckResult {
	address := fmt.Sprintf("%s:%d", host, port)

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil
	}
	defer conn.Close()

	service := identifyService(port)
	result := &ServiceCheckResult{
		Host:      host,
		Port:      port,
		Service:   service,
		Reachable: true,
	}

	// Run service-specific checks
	switch service {
	case "FTP":
		result.Checks = checkFTP(ctx, address, timeout)
	case "SSH":
		result.Checks = checkSSH(ctx, address, timeout)
	case "SMTP":
		result.Checks = checkSMTP(ctx, address, timeout)
	case "SMB":
		result.Checks = checkSMB(ctx, address, timeout)
	case "HTTP", "HTTPS":
		result.Checks = checkHTTPService(ctx, host, port, timeout)
	case "MySQL":
		result.Checks = checkMySQL(ctx, address, timeout)
	case "Redis":
		result.Checks = checkRedis(ctx, address, timeout)
	case "MongoDB":
		result.Checks = checkMongoDB(ctx, address, timeout)
	default:
		result.Checks = []ServiceFinding{
			{
				Type:     "Info",
				Severity: "INFO",
				Title:    "Service Detected",
				Details:  fmt.Sprintf("Service %s running on port %d", service, port),
			},
		}
	}

	return result
}

func identifyService(port int) string {
	services := map[int]string{
		21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
		80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
		445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
		1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
		5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS",
		27017: "MongoDB",
	}
	if s, ok := services[port]; ok {
		return s
	}
	return "Unknown"
}

func checkFTP(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return findings
	}

	banner := string(buf[:n])
	findings = append(findings, ServiceFinding{
		Type:     "Banner",
		Severity: "INFO",
		Title:    "FTP Banner",
		Details:  strings.TrimSpace(banner),
	})

	// Check for anonymous login
	if strings.Contains(strings.ToLower(banner), "anonymous") {
		findings = append(findings, ServiceFinding{
			Type:     "Security",
			Severity: "HIGH",
			Title:    "Anonymous FTP Login Possible",
			Details:  "FTP server may allow anonymous access",
		})
	}

	return findings
}

func checkSSH(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return findings
	}

	banner := string(buf[:n])
	findings = append(findings, ServiceFinding{
		Type:     "Banner",
		Severity: "INFO",
		Title:    "SSH Banner",
		Details:  strings.TrimSpace(banner),
	})

	// Check for weak algorithms
	if strings.Contains(banner, "SSH-1") {
		findings = append(findings, ServiceFinding{
			Type:     "Security",
			Severity: "HIGH",
			Title:    "SSHv1 Detected",
			Details:  "SSH version 1 is insecure and should be disabled",
		})
	}

	return findings
}

func checkSMTP(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return findings
	}

	banner := string(buf[:n])
	findings = append(findings, ServiceFinding{
		Type:     "Banner",
		Severity: "INFO",
		Title:    "SMTP Banner",
		Details:  strings.TrimSpace(banner),
	})

	// Check for open relay
	fmt.Fprintf(conn, "EHLO test.com\r\n")
	conn.SetReadDeadline(time.Now().Add(timeout))
	n, err = conn.Read(buf)
	if err == nil {
		response := string(buf[:n])
		if strings.Contains(response, "250") {
			findings = append(findings, ServiceFinding{
				Type:     "Security",
				Severity: "MEDIUM",
				Title:    "SMTP Server Responds to EHLO",
				Details:  "Verify if server allows open relay",
			})
		}
	}

	return findings
}

func checkSMB(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	findings = append(findings, ServiceFinding{
		Type:     "Security",
		Severity: "MEDIUM",
		Title:    "SMB Service Detected",
		Details:  "SMB port is open - check for SMBv1 and anonymous access",
	})

	return findings
}

func checkHTTPService(ctx context.Context, host string, port int, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}

	url := fmt.Sprintf("%s://%s:%d/", scheme, host, port)

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	resp, err := client.Get(url)
	if err != nil {
		findings = append(findings, ServiceFinding{
			Type:     "Error",
			Severity: "INFO",
			Title:    "HTTP Request Failed",
			Details:  err.Error(),
		})
		return findings
	}
	defer resp.Body.Close()

	findings = append(findings, ServiceFinding{
		Type:     "Info",
		Severity: "INFO",
		Title:    "HTTP Service",
		Details:  fmt.Sprintf("Status: %d, Server: %s", resp.StatusCode, resp.Header.Get("Server")),
	})

	// Check for missing security headers
	securityHeaders := []string{
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Strict-Transport-Security",
	}

	for _, header := range securityHeaders {
		if resp.Header.Get(header) == "" {
			findings = append(findings, ServiceFinding{
				Type:     "Security",
				Severity: "LOW",
				Title:    fmt.Sprintf("Missing Header: %s", header),
				Details:  fmt.Sprintf("HTTP header %s is not set", header),
			})
		}
	}

	return findings
}

func checkMySQL(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return findings
	}

	banner := string(buf[:n])
	findings = append(findings, ServiceFinding{
		Type:     "Banner",
		Severity: "INFO",
		Title:    "MySQL Banner",
		Details:  strings.TrimSpace(banner),
	})

	return findings
}

func checkRedis(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	// Try INFO command
	fmt.Fprintf(conn, "INFO\r\n")
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		findings = append(findings, ServiceFinding{
			Type:     "Security",
			Severity: "HIGH",
			Title:    "Redis Connection Failed",
			Details:  err.Error(),
		})
		return findings
	}

	response := string(buf[:n])
	if strings.Contains(response, "redis_version") {
		findings = append(findings, ServiceFinding{
			Type:     "Security",
			Severity: "HIGH",
			Title:    "Redis Exposed Without Auth",
			Details:  "Redis server responded to INFO command without authentication",
		})
	}

	return findings
}

func checkMongoDB(ctx context.Context, address string, timeout time.Duration) []ServiceFinding {
	var findings []ServiceFinding

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return findings
	}
	defer conn.Close()

	findings = append(findings, ServiceFinding{
		Type:     "Security",
		Severity: "MEDIUM",
		Title:    "MongoDB Port Open",
		Details:  "Verify MongoDB authentication is enabled",
	})

	return findings
}