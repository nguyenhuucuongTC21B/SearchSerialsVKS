
package analyzer

import (
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func AnalyzeSerial(doc *goquery.Document) []scanner.Finding {
	var findings []scanner.Finding

	if doc == nil {
		return findings
	}

	text := strings.ToLower(doc.Text())

	patterns := []string{
		"serial",
		"license",
		"activation key",
		"product key",
	}

	for _, keyword := range patterns {
		if strings.Contains(text, keyword) {
			findings = append(findings, scanner.Finding{
				Category: "Serial Analyzer",
				Severity: scanner.SeverityInfo,
				Title: "Serial or License reference detected",
				Evidence: keyword,
				Remediation: "Review server-side license validation.",
			})
		}
	}

	scriptPattern := []string{
		"license",
		"serial",
		"activation",
	}

	doc.Find("script").Each(
		func(i int, script *goquery.Selection) {
			content := strings.ToLower(script.Text())

			for _, keyword := range scriptPattern {
				if strings.Contains(content, keyword) {
					findings = append(findings, scanner.Finding{
						Category: "Serial Analyzer",
						Severity: scanner.SeverityReview,
						Title: "Client-side license reference detected",
						Evidence: keyword,
						Remediation: "Verify license decisions server-side.",
					})
					break
				}
			}
		},
	)

	return findings
}
