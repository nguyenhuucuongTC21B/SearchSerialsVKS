package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type Severity string

const (
	SeverityHigh    Severity = "HIGH"
	SeverityMedium  Severity = "MEDIUM"
	SeverityLow     Severity = "LOW"
	SeverityReview  Severity = "REVIEW"
	SeverityInfo    Severity = "INFO"
)

type Finding struct {
	Severity     Severity `json:"severity"`
	Category     string   `json:"category"`
	Title        string   `json:"title"`
	Evidence     string   `json:"evidence"`
	Remediation  string   `json:"remediation"`
}

type ScanResult struct {
	Target    string     `json:"target"`
	Status    string     `json:"status"`
	StartedAt time.Time  `json:"started_at"`
	Findings  []Finding  `json:"findings"`
	Error     string     `json:"error,omitempty"`
}

type Scanner struct {
	scope interface{ AllowedHosts() []string }
}

func NewScanner(scope interface{ AllowedHosts() []string }) *Scanner {
	return &Scanner{scope: scope}
}

func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.String()
}

func UniqueTargets(targets []string) []string {
	seen := make(map[string]bool)
	result := []string{}
	for _, t := range targets {
		normalized := NormalizeURL(t)
		if normalized != "" && !seen[normalized] {
			seen[normalized] = true
			result = append(result, normalized)
		}
	}
	return result
}

func (s *Scanner) ScanBatch(ctx context.Context, targets []string, concurrency int) []ScanResult {
	results := make([]ScanResult, 0, len(targets))
	sem := make(chan struct{}, concurrency)

	for _, target := range targets {
		sem <- struct{}{}
		go func(t string) {
			defer func() { <-sem }()
			result := s.scanTarget(ctx, t)
			results = append(results, result)
		}(target)
	}

	// Đợi tất cả goroutine hoàn thành
	for i := 0; i < cap(sem); i++ {
		sem <- struct{}{}
	}

	return results
}

func (s *Scanner) scanTarget(ctx context.Context, target string) ScanResult {
	result := ScanResult{
		Target:    target,
		Status:    "COMPLETED",
		StartedAt: time.Now(),
		Findings:  []Finding{},
	}

	// HTTP Client với timeout
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		result.Status = "ERROR"
		result.Error = err.Error()
		return result
	}

	req.Header.Set("User-Agent", "SearchSerialsVKS/2.0 Security Scanner")

	resp, err := client.Do(req)
	if err != nil {
		result.Status = "ERROR"
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))

	// === TÍCH HỢP 5 ANALYZER MỚI ===

	// 1. HTTP Security Headers
	result.Findings = append(result.Findings, analyzeSecurityHeaders(resp)...)

	// 2. Technology Fingerprinting
	result.Findings = append(result.Findings, analyzeTechnology(resp, body)...)

	// 3. SSL/TLS Analysis
	result.Findings = append(result.Findings, analyzeSSL(target)...)

	// 4. WAF Detection
	result.Findings = append(result.Findings, detectWAF(resp)...)

	// 5. OWASP Top 10 Checks
	result.Findings = append(result.Findings, checkOWASP(resp, body)...)

	return result
}

// === ANALYZER 1: HTTP Security Headers ===
func analyzeSecurityHeaders(resp *http.Response) []Finding {
	findings := []Finding{}

	securityHeaders := map[string]struct {
		severity    Severity
		title       string
		remediation string
	}{
		"Content-Security-Policy": {
			SeverityLow,
			"Content Security Policy is missing",
			"Review and configure Content-Security-Policy header to prevent XSS and injection attacks",
		},
		"X-Frame-Options": {
			SeverityMedium,
			"X-Frame-Options header is missing",
			"Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking attacks",
		},
		"X-Content-Type-Options": {
			SeverityLow,
			"X-Content-Type-Options header is missing",
			"Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing",
		},
		"Strict-Transport-Security": {
			SeverityMedium,
			"HTTP Strict Transport Security (HSTS) is missing",
			"Add Strict-Transport-Security header to enforce HTTPS connections",
		},
		"X-XSS-Protection": {
			SeverityLow,
			"X-XSS-Protection header is missing",
			"Add X-XSS-Protection: 1; mode=block for legacy browser XSS protection",
		},
		"Referrer-Policy": {
			SeverityReview,
			"Referrer-Policy header is missing",
			"Add Referrer-Policy header to control referrer information",
		},
		"Permissions-Policy": {
			SeverityReview,
			"Permissions-Policy header is missing",
			"Add Permissions-Policy header to control browser features",
		},
	}

	for header, info := range securityHeaders {
		if resp.Header.Get(header) == "" {
			findings = append(findings, Finding{
				Severity:    info.severity,
				Category:    "HTTP Security",
				Title:       info.title,
				Evidence:    header,
				Remediation: info.remediation,
			})
		}
	}

	return findings
}

// === ANALYZER 2: Technology Fingerprinting ===
func analyzeTechnology(resp *http.Response, body []byte) []Finding {
	findings := []Finding{}
	bodyStr := string(body)

	techPatterns := map[string]struct {
		pattern *regexp.Regexp
		tech    string
	}{
		"WordPress": {regexp.MustCompile(`(?i)(wp-content|wp-includes|wordpress)`), "WordPress CMS"},
		"Drupal":    {regexp.MustCompile(`(?i)(drupal\.settings|sites/default)`), "Drupal CMS"},
		"Joomla":    {regexp.MustCompile(`(?i)(Joomla!|/media/jui)`), "Joomla CMS"},
		"Laravel":   {regexp.MustCompile(`(?i)(laravel_session|XSRF-TOKEN)`), "Laravel Framework"},
		"Django":    {regexp.MustCompile(`(?i)(csrftoken|__csrf_magic)`), "Django Framework"},
		"React":     {regexp.MustCompile(`(?i)(data-reactroot|react-dom)`), "React Framework"},
		"Vue.js":    {regexp.MustCompile(`(?i)(vue\.js|v-bind|v-model)`), "Vue.js Framework"},
		"Angular":   {regexp.MustCompile(`(?i)(ng-version|angular\.js)`), "Angular Framework"},
		"Bootstrap": {regexp.MustCompile(`(?i)(bootstrap\.min\.css|bootstrap\.min\.js)`), "Bootstrap CSS"},
		"jQuery":    {regexp.MustCompile(`(?i)(jquery-[0-9.]+\.min\.js)`), "jQuery Library"},
	}

	for name, info := range techPatterns {
		if info.pattern.MatchString(bodyStr) {
			findings = append(findings, Finding{
				Severity:    SeverityInfo,
				Category:    "Technology",
				Title:       fmt.Sprintf("Technology detected: %s", name),
				Evidence:    info.tech,
				Remediation: fmt.Sprintf("Ensure %s is updated to the latest version", name),
			})
		}
	}

	// Check server header
	if server := resp.Header.Get("Server"); server != "" {
		findings = append(findings, Finding{
			Severity:    SeverityInfo,
			Category:    "Technology",
			Title:       fmt.Sprintf("Server software: %s", server),
			Evidence:    server,
			Remediation: "Ensure server software is updated and properly configured",
		})
	}

	// Check X-Powered-By
	if powered := resp.Header.Get("X-Powered-By"); powered != "" {
		findings = append(findings, Finding{
			Severity:    SeverityInfo,
			Category:    "Technology",
			Title:       fmt.Sprintf("Powered by: %s", powered),
			Evidence:    powered,
			Remediation: "Consider removing X-Powered-By header to reduce information disclosure",
		})
	}

	return findings
}

// === ANALYZER 3: SSL/TLS Analysis ===
func analyzeSSL(target string) []Finding {
	findings := []Finding{}

	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" {
		findings = append(findings, Finding{
			Severity:    SeverityHigh,
			Category:    "SSL/TLS",
			Title:       "Connection is not using HTTPS",
			Evidence:    target,
			Remediation: "Use HTTPS for all connections to encrypt data in transit",
		})
		return findings
	}

	host := parsed.Host
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 10 * time.Second},
		"tcp",
		host,
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		findings = append(findings, Finding{
			Severity:    SeverityHigh,
			Category:    "SSL/TLS",
			Title:       "SSL/TLS connection failed",
			Evidence:    err.Error(),
			Remediation: "Check SSL certificate configuration and ensure port 443 is open",
		})
		return findings
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return findings
	}

	cert := state.PeerCertificates[0]
	daysUntilExp := int(time.Until(cert.NotAfter).Hours() / 24)

	if daysUntilExp < 30 {
		findings = append(findings, Finding{
			Severity:    SeverityHigh,
			Category:    "SSL/TLS",
			Title:       fmt.Sprintf("SSL certificate expires in %d days", daysUntilExp),
			Evidence:    fmt.Sprintf("Not After: %s", cert.NotAfter.Format("2006-01-02")),
			Remediation: "Renew SSL certificate before expiration",
		})
	}

	if daysUntilExp < 7 {
		findings = append(findings, Finding{
			Severity:    SeverityHigh,
			Category:    "SSL/TLS",
			Title:       "SSL certificate is expiring soon",
			Evidence:    fmt.Sprintf("Expires: %s", cert.NotAfter.Format("2006-01-02")),
			Remediation: "Urgently renew SSL certificate",
		})
	}

	// Check TLS version
	if state.Version < tls.VersionTLS12 {
		findings = append(findings, Finding{
			Severity:    SeverityHigh,
			Category:    "SSL/TLS",
			Title:       "Outdated TLS version detected",
			Evidence:    fmt.Sprintf("TLS Version: %d", state.Version),
			Remediation: "Upgrade to TLS 1.2 or higher",
		})
	}

	return findings
}

// === ANALYZER 4: WAF Detection ===
func detectWAF(resp *http.Response) []Finding {
	findings := []Finding{}

	wafSignatures := map[string]struct {
		header string
		value  string
		name   string
	}{
		"Cloudflare":  {"cf-ray", "", "Cloudflare WAF"},
		"Sucuri":      {"X-Sucuri-ID", "", "Sucuri WAF"},
		"AWS WAF":     {"X-AWS-WAF", "", "AWS WAF"},
		"CloudFront":  {"X-Amz-Cf-Id", "", "AWS CloudFront"},
		"Azure WAF":   {"X-Azure-Ref", "", "Azure WAF"},
		"Incapsula":   {"X-Iinfo", "", "Incapsula WAF"},
		"ModSecurity": {"X-Mod-Security", "", "ModSecurity WAF"},
	}

	for name, sig := range wafSignatures {
		if sig.value == "" {
			if resp.Header.Get(sig.header) != "" {
				findings = append(findings, Finding{
					Severity:    SeverityInfo,
					Category:    "WAF",
					Title:       fmt.Sprintf("WAF detected: %s", name),
					Evidence:    sig.header,
					Remediation: fmt.Sprintf("WAF %s is protecting this application", name),
				})
				return findings // Chỉ cần phát hiện 1 WAF
			}
		} else {
			if strings.Contains(strings.ToLower(resp.Header.Get(sig.header)), strings.ToLower(sig.value)) {
				findings = append(findings, Finding{
					Severity:    SeverityInfo,
					Category:    "WAF",
					Title:       fmt.Sprintf("WAF detected: %s", name),
					Evidence:    fmt.Sprintf("%s: %s", sig.header, resp.Header.Get(sig.header)),
					Remediation: fmt.Sprintf("WAF %s is protecting this application", name),
				})
				return findings
			}
		}
	}

	// Nếu không phát hiện WAF, có thể là thông tin hữu ích
	findings = append(findings, Finding{
		Severity:    SeverityReview,
		Category:    "WAF",
		Title:       "No WAF detected",
		Evidence:    "No WAF signatures found in response headers",
		Remediation: "Consider implementing a Web Application Firewall for additional protection",
	})

	return findings
}

// === ANALYZER 5: OWASP Top 10 Checks ===
func checkOWASP(resp *http.Response, body []byte) []Finding {
	findings := []Finding{}
	bodyStr := string(body)

	// A01: Broken Access Control - Check for directory listing
	if strings.Contains(bodyStr, "Index of /") || strings.Contains(bodyStr, "<title>Directory listing") {
		findings = append(findings, Finding{
			Severity:    SeverityHigh,
			Category:    "OWASP A01",
			Title:       "Directory listing is enabled",
			Evidence:    "Index of /",
			Remediation: "Disable directory listing in web server configuration",
		})
	}

	// A02: Cryptographic Failures - Check for mixed content
	if strings.Contains(bodyStr, "http://") && resp.Request.URL.Scheme == "https" {
		findings = append(findings, Finding{
			Severity:    SeverityMedium,
			Category:    "OWASP A02",
			Title:       "Mixed content detected (HTTP resources on HTTPS page)",
			Evidence:    "http:// references found in HTTPS page",
			Remediation: "Update all resource URLs to use HTTPS",
		})
	}

	// A03: Injection - Check for SQL error messages
	sqlErrorPatterns := []string{
		"SQL syntax", "mysql_fetch", "ORA-", "PostgreSQL", "SQLite",
		"Unclosed quotation mark", "SQL Server",
	}
	for _, pattern := range sqlErrorPatterns {
		if strings.Contains(bodyStr, pattern) {
			findings = append(findings, Finding{
				Severity:    SeverityHigh,
				Category:    "OWASP A03",
				Title:       "Potential SQL injection error message detected",
				Evidence:    pattern,
				Remediation: "Use parameterized queries and suppress detailed error messages",
			})
			break
		}
	}

	// A05: Security Misconfiguration - Check for default pages
	defaultPages := []string{"default.aspx", "index.php", "welcome.html"}
	for _, page := range defaultPages {
		if strings.Contains(strings.ToLower(bodyStr), strings.ToLower(page)) {
			findings = append(findings, Finding{
				Severity:    SeverityLow,
				Category:    "OWASP A05",
				Title:       fmt.Sprintf("Default page detected: %s", page),
				Evidence:    page,
				Remediation: "Replace default pages with custom content",
			})
			break
		}
	}

	// A07: Identification and Authentication - Check for login forms
	if strings.Contains(bodyStr, "<form") && (strings.Contains(bodyStr, "password") || strings.Contains(bodyStr, "login")) {
		findings = append(findings, Finding{
			Severity:    SeverityReview,
			Category:    "OWASP A07",
			Title:       "Login form detected - verify authentication security",
			Evidence:    "Form with password/login fields",
			Remediation: "Ensure proper authentication mechanisms, rate limiting, and account lockout policies",
		})
	}

	return findings
}