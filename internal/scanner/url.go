package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/security"
)

type Scanner struct {
	Scope  security.Scope
	Client *http.Client
}

func NewScanner(scope security.Scope) *Scanner {
	return &Scanner{
		Scope:  scope,
		Client: security.NewHTTPClient(),
	}
}

func (s *Scanner) ScanURL(
	ctx context.Context,
	target string,
) ScanResult {
	started := time.Now()

	result := ScanResult{
		Target:    target,
		Status:    "RUNNING",
		StartedAt: started,
		Pages:     []PageResult{},
		Findings:  []Finding{},
	}

	// Validate authorization scope.
	if err := s.Scope.Allows(target); err != nil {
		result.Status = "BLOCKED"
		result.Error = err.Error()
		result.FinishedAt = time.Now()
		return result
	}

	u, err := url.Parse(target)
	if err != nil {
		result.Status = "FAILED"
		result.Error = err.Error()
		result.FinishedAt = time.Now()
		return result
	}

	// Check DNS resolution before making a request.
	if err := security.CheckDNS(ctx, u.Hostname()); err != nil {
		result.Status = "BLOCKED"
		result.Error = err.Error()
		result.FinishedAt = time.Now()
		return result
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		target,
		nil,
	)

	if err != nil {
		result.Status = "FAILED"
		result.Error = err.Error()
		result.FinishedAt = time.Now()
		return result
	}

	req.Header.Set(
		"User-Agent",
		"SearchSerialsVKS/2.0 Authorized-Audit",
	)

	resp, err := s.Client.Do(req)
	if err != nil {
		result.Status = "FAILED"
		result.Error = err.Error()
		result.FinishedAt = time.Now()
		return result
	}

	defer resp.Body.Close()

	page := PageResult{
		URL:        target,
		StatusCode: resp.StatusCode,
		Findings:   []Finding{},
	}

	// Analyze HTTP security headers.
	s.analyzeHeaders(resp, &page)

	// Analyze HTML content using a strict size limit.
	contentType := resp.Header.Get("Content-Type")

	var bodyBytes []byte

	if strings.Contains(
		strings.ToLower(contentType),
		"text/html",
	) {
		body := io.LimitReader(
			resp.Body,
			2*1024*1024,
		)

		doc, parseErr := goquery.NewDocumentFromReader(body)

		if parseErr == nil {
			s.analyzeHTML(doc, &page)
		} else {
			result.Findings = append(
				result.Findings,
				Finding{
					Category: "HTML",
					Severity: SeverityInfo,
					Title: "HTML parsing failed",
					Evidence: parseErr.Error(),
					Remediation: "Review the response content.",
				},
			)
		}
	} else {
		// Đọc body cho các analyzer khác (không phải HTML)
		bodyBytes, _ = io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	}

	// === TÍCH HỢP 5 ANALYZER MỚI ===
	
	// 1. Additional HTTP Security Headers
	page.Findings = append(page.Findings, analyzeAdditionalSecurityHeaders(resp)...)

	// 2. Technology Fingerprinting
	if len(bodyBytes) > 0 {
		page.Findings = append(page.Findings, analyzeTechnology(resp, bodyBytes)...)
	}

	// 3. SSL/TLS Analysis
	page.Findings = append(page.Findings, analyzeSSL(target)...)

	// 4. WAF Detection
	page.Findings = append(page.Findings, detectWAF(resp)...)

	// 5. OWASP Top 10 Checks
	isHTTPS := u.Scheme == "https"
	if len(bodyBytes) > 0 {
		page.Findings = append(page.Findings, checkOWASP(bodyBytes, isHTTPS)...)
	}

	result.Pages = append(result.Pages, page)
	result.Findings = append(
		result.Findings,
		page.Findings...,
	)

	result.Status = "COMPLETED"
	result.FinishedAt = time.Now()

	return result
}

// Analyze HTTP response headers.
func (s *Scanner) analyzeHeaders(
	resp *http.Response,
	page *PageResult,
) {
	checks := map[string]string{
		"Content-Security-Policy":
			"Content Security Policy is missing",

		"X-Content-Type-Options":
			"Content type protection is missing",

		"Referrer-Policy":
			"Referrer Policy is missing",
	}

	for header, message := range checks {
		if resp.Header.Get(header) == "" {
			page.Findings = append(
				page.Findings,
				Finding{
					Category: "HTTP Security",
					Severity: SeverityLow,
					Title: message,
					Evidence: header,
					Remediation: fmt.Sprintf(
						"Review and configure %s",
						header,
					),
				},
			)
		}
	}

	if resp.Request != nil &&
		resp.Request.URL.Scheme != "https" {

		page.Findings = append(
			page.Findings,
			Finding{
				Category: "Transport",
				Severity: SeverityMedium,
				Title: "HTTP connection detected",
				Evidence: resp.Request.URL.String(),
				Remediation: "Use HTTPS with valid TLS.",
			},
		)
	}
}

// Analyze HTML for passive security indicators.
func (s *Scanner) analyzeHTML(
	doc *goquery.Document,
	page *PageResult,
) {
	// Login indicators.
	doc.Find("input[type=password]").Each(
		func(i int, selection *goquery.Selection) {
			page.Findings = append(
				page.Findings,
				Finding{
					Category: "Login",
					Severity: SeverityInfo,
					Title: "Password field detected",
					Evidence: "Password input exists",
					Remediation: "Review authentication security.",
				},
			)
		},
	)

	// Password forms using GET.
	doc.Find("form").Each(
		func(i int, form *goquery.Selection) {
			method, exists := form.Attr("method")

			if !exists {
				method = "GET"
			}

			hasPassword := form.Find(
				"input[type=password]",
			).Length() > 0

			if hasPassword &&
				strings.EqualFold(method, "GET") {

				page.Findings = append(
					page.Findings,
					Finding{
						Category: "Login",
						Severity: SeverityMedium,
						Title: "Password form may use GET",
						Evidence: "Password form uses GET method",
						Remediation: "Use POST over HTTPS.",
					},
				)
			}
		},
	)

	// Serial and license references.
	pageText := strings.ToLower(doc.Text())

	serialKeywords := []string{
		"serial",
		"license",
		"activation key",
		"product key",
	}

	for _, keyword := range serialKeywords {
		if strings.Contains(pageText, keyword) {
			page.Findings = append(
				page.Findings,
				Finding{
					Category: "Serial Analyzer",
					Severity: SeverityInfo,
					Title: "Serial or License reference detected",
					Evidence: keyword,
					Remediation: "Review server-side license validation.",
				},
			)
		}
	}

	// Administrative route references.
	adminKeywords := []string{
		"admin",
		"dashboard",
		"manage",
		"control-panel",
	}

	doc.Find("a[href]").Each(
		func(i int, link *goquery.Selection) {
			href, exists := link.Attr("href")

			if !exists {
				return
			}

			for _, keyword := range adminKeywords {
				if strings.Contains(
					strings.ToLower(href),
					keyword,
				) {
					page.Findings = append(
						page.Findings,
						Finding{
							Category: "Permission",
							Severity: SeverityReview,
							Title: "Administrative route reference detected",
							Evidence: href,
							Remediation: "Verify server-side authorization.",
						},
					)

					break
				}
			}
		},
	)
}