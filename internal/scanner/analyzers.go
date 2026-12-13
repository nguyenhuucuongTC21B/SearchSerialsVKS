package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// === ANALYZER 1: HTTP Security Headers (Bổ sung) ===
func analyzeAdditionalSecurityHeaders(resp *http.Response) []Finding {
	findings := []Finding{}

	additionalHeaders := map[string]struct {
		severity    Severity
		title       string
		remediation string
	}{
		"X-Frame-Options": {
			SeverityMedium,
			"X-Frame-Options header is missing",
			"Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking attacks",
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
		"Permissions-Policy": {
			SeverityReview,
			"Permissions-Policy header is missing",
			"Add Permissions-Policy header to control browser features",
		},
	}

	for header, info := range additionalHeaders {
		if resp.Header.Get(header) == "" {
			findings = append(findings, Finding{
				Category:    "HTTP Security",
				Severity:    info.severity,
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
				Category:    "Technology",
				Severity:    SeverityInfo,
				Title:       fmt.Sprintf("Technology detected: %s", name),
				Evidence:    info.tech,
				Remediation: fmt.Sprintf("Ensure %s is updated to the latest version", name),
			})
		}
	}

	// Check server header
	if server := resp.Header.Get("Server"); server != "" {
		findings = append(findings, Finding{
			Category:    "Technology",
			Severity:    SeverityInfo,
			Title:       fmt.Sprintf("Server software: %s", server),
			Evidence:    server,
			Remediation: "Ensure server software is updated and properly configured",
		})
	}

	// Check X-Powered-By
	if powered := resp.Header.Get("X-Powered-By"); powered != "" {
		findings = append(findings, Finding{
			Category:    "Technology",
			Severity:    SeverityInfo,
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
			Category:    "SSL/TLS",
			Severity:    SeverityHigh,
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
			Category:    "SSL/TLS",
			Severity:    SeverityHigh,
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

	if daysUntilExp < 7 {
		findings = append(findings, Finding{
			Category:    "SSL/TLS",
			Severity:    SeverityHigh,
			Title:       "SSL certificate is expiring soon",
			Evidence:    fmt.Sprintf("Expires: %s", cert.NotAfter.Format("2006-01-02")),
			Remediation: "Urgently renew SSL certificate",
		})
	} else if daysUntilExp < 30 {
		findings = append(findings, Finding{
			Category:    "SSL/TLS",
			Severity:    SeverityMedium,
			Title:       fmt.Sprintf("SSL certificate expires in %d days", daysUntilExp),
			Evidence:    fmt.Sprintf("Not After: %s", cert.NotAfter.Format("2006-01-02")),
			Remediation: "Renew SSL certificate before expiration",
		})
	}

	// Check TLS version
	if state.Version < tls.VersionTLS12 {
		findings = append(findings, Finding{
			Category:    "SSL/TLS",
			Severity:    SeverityHigh,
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
					Category:    "WAF",
					Severity:    SeverityInfo,
					Title:       fmt.Sprintf("WAF detected: %s", name),
					Evidence:    sig.header,
					Remediation: fmt.Sprintf("WAF %s is protecting this application", name),
				})
				return findings
			}
		} else {
			if strings.Contains(strings.ToLower(resp.Header.Get(sig.header)), strings.ToLower(sig.value)) {
				findings = append(findings, Finding{
					Category:    "WAF",
					Severity:    SeverityInfo,
					Title:       fmt.Sprintf("WAF detected: %s", name),
					Evidence:    fmt.Sprintf("%s: %s", sig.header, resp.Header.Get(sig.header)),
					Remediation: fmt.Sprintf("WAF %s is protecting this application", name),
				})
				return findings
			}
		}
	}

	findings = append(findings, Finding{
		Category:    "WAF",
		Severity:    SeverityReview,
		Title:       "No WAF detected",
		Evidence:    "No WAF signatures found in response headers",
		Remediation: "Consider implementing a Web Application Firewall for additional protection",
	})

	return findings
}

// === ANALYZER 5: OWASP Top 10 Checks ===
func checkOWASP(body []byte, isHTTPS bool) []Finding {
	findings := []Finding{}
	bodyStr := string(body)

	// A01: Broken Access Control - Check for directory listing
	if strings.Contains(bodyStr, "Index of /") || strings.Contains(bodyStr, "<title>Directory listing") {
		findings = append(findings, Finding{
			Category:    "OWASP A01",
			Severity:    SeverityHigh,
			Title:       "Directory listing is enabled",
			Evidence:    "Index of /",
			Remediation: "Disable directory listing in web server configuration",
		})
	}

	// A02: Cryptographic Failures - Check for mixed content
	if strings.Contains(bodyStr, "http://") && isHTTPS {
		findings = append(findings, Finding{
			Category:    "OWASP A02",
			Severity:    SeverityMedium,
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
				Category:    "OWASP A03",
				Severity:    SeverityHigh,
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
				Category:    "OWASP A05",
				Severity:    SeverityLow,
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
			Category:    "OWASP A07",
			Severity:    SeverityReview,
			Title:       "Login form detected - verify authentication security",
			Evidence:    "Form with password/login fields",
			Remediation: "Ensure proper authentication mechanisms, rate limiting, and account lockout policies",
		})
	}

	return findings
}