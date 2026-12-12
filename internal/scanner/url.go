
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

	"github.com/yourusername/SearchSerialsVKS/internal/security"
)

type Scanner struct {
	Scope  security.Scope
	Client *http.Client
}

func NewScanner(scope security.Scope) *Scanner {
	return &Scanner{
		Scope: scope,
		Client: security.NewHTTPClient(),
	}
}

func (s *Scanner) ScanURL(
	ctx context.Context,
	target string,
) ScanResult {
	now := time.Now()

	result := ScanResult{
		Target:    target,
		Status:    "RUNNING",
		StartedAt: now,
		Pages:     []PageResult{},
		Findings:  []Finding{},
	}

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

	s.analyzeHeaders(resp, &page)

	contentType := resp.Header.Get("Content-Type")

	if strings.Contains(contentType, "text/html") {
		limited := io.LimitReader(resp.Body, 2*1024*1024)

		doc, parseErr := goquery.NewDocumentFromReader(limited)

		if parseErr == nil {
			s.analyzeHTML(doc, &page)
		}
	}

	result.Pages = append(result.Pages, page)
	result.Findings = append(result.Findings, page.Findings...)

	result.Status = "COMPLETED"
	result.FinishedAt = time.Now()

	return result
}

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
						"Review and configure %s", header,
					),
				},
			)
		}
	}

	if resp.Request.URL.Scheme != "https" {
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

func (s *Scanner) analyzeHTML(
	doc *goquery.Document,
	page *PageResult,
) {
	doc.Find("input[type=password]").Each(
		func(i int, selection *goquery.Selection) {
			page.Findings = append(
				page.Findings,
				Finding{
					Category: "Login",
					Severity: SeverityInfo,
					Title: "Password field detected",
					Evidence: "Password input exists",
					Remediation: "Review authentication flow.",
				},
			)
		},
	)

	doc.Find("form").Each(
		func(i int, form *goquery.Selection) {
			method, exists := form.Attr("method")

			if !exists || strings.EqualFold(method, "get") {
				hasPassword := form.Find(
					"input[type=password]",
				).Length() > 0

				if hasPassword {
					page.Findings = append(
						page.Findings,
						Finding{
							Category: "Login",
							Severity: SeverityMedium,
							Title: "Review password form method",
							Evidence: "Password form may use GET",
							Remediation: "Use POST over HTTPS.",
						},
					)
				}
			}
		},
	)
}
