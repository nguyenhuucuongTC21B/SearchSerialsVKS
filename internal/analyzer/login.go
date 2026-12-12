
package analyzer

import (
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func AnalyzeLogin(doc *goquery.Document) []scanner.Finding {
	var findings []scanner.Finding

	doc.Find("input[type=password]").Each(
		func(i int, input *goquery.Selection) {
			findings = append(findings, scanner.Finding{
				Category: "Login",
				Severity: scanner.SeverityInfo,
				Title: "Password field detected",
				Evidence: "Password input found in HTML",
				Remediation: "Review authentication implementation.",
			})
		},
	)

	doc.Find("form").Each(
		func(i int, form *goquery.Selection) {
			method, exists := form.Attr("method")

			if !exists {
				method = "GET"
			}

			if strings.EqualFold(method, "GET") &&
				form.Find("input[type=password]").Length() > 0 {

				findings = append(findings, scanner.Finding{
					Category: "Login",
					Severity: scanner.SeverityMedium,
					Title: "Password form may use GET",
					Evidence: "Password form method is GET",
					Remediation: "Change to POST over HTTPS.",
				})
			}
		},
	)

	return findings
}
