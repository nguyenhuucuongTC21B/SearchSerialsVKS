
package analyzer

import (
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func AnalyzePermission(doc *goquery.Document) []scanner.Finding {
	var findings []scanner.Finding

	keywords := []string{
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

			for _, keyword := range keywords {
				if strings.Contains(
					strings.ToLower(href), keyword,
				) {
					findings = append(findings, scanner.Finding{
						Category: "Permission",
						Severity: scanner.SeverityReview,
						Title: "Administrative route reference detected",
						Evidence: href,
						Remediation: "Verify server-side role enforcement.",
					})
					break
				}
			}
		},
	)

	return findings
}
