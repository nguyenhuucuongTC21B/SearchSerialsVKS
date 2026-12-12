
package analyzer

import (
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func AnalyzeSerial(doc *goquery.Document) []scanner.Finding {
	var findings []scanner.Finding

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

	// Ch? phát hi?n d?u hi?u tham chi?u trong mã JavaScript.
	// Không d?c ho?c thu th?p giá tr? Serial th?c t?.

	scriptPattern := regexp.MustCompile(
		`(?i)(serial|license).{0,80}(valid|active|check)`,
	)

	doc.Find("script").Each(
		func(i int, script *goquery.Selection) {
			content := script.Text()

			if scriptPattern.MatchString(content) {
				findings = append(findings, scanner.Finding{
					Category: "Serial Analyzer",
					Severity: scanner.SeverityReview,
					Title: "Client-side license logic requires review",
					Evidence: "Possible license validation reference",
					Remediation: "Verify that license decisions are enforced server-side.",
				})
			}
		},
	)

	return findings
}
