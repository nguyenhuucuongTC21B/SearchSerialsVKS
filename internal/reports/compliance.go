package reports

import (
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

type OWASPCategory struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Findings    int    `json:"findings"`
}

type ComplianceReport struct {
	Categories []OWASPCategory `json:"categories"`
	TotalScore int             `json:"total_score"`
}

var owaspMapping = map[string]string{
	"SQL Injection":                              "A03:2021",
	"XSS":                                        "A03:2021",
	"Broken Authentication":                      "A07:2021",
	"Sensitive Data Exposure":                    "A02:2021",
	"XML External Entities":                      "A05:2021",
	"Broken Access Control":                      "A01:2021",
	"Security Misconfiguration":                  "A05:2021",
	"Cross-Site Request Forgery":                 "A01:2021",
	"Using Components with Known Vulnerabilities": "A06:2021",
	"Insufficient Logging":                       "A09:2021",
	"HTTP Security":                              "A05:2021",
	"SSL/TLS":                                    "A02:2021",
	"OWASP A01":                                  "A01:2021",
	"OWASP A02":                                  "A02:2021",
	"OWASP A03":                                  "A03:2021",
	"OWASP A05":                                  "A05:2021",
	"OWASP A07":                                  "A07:2021",
}

func GenerateOWASPReport(results []scanner.ScanResult) ComplianceReport {
	categoryMap := make(map[string]int)

	for _, result := range results {
		for _, finding := range result.Findings {
			if category, ok := owaspMapping[finding.Category]; ok {
				categoryMap[category]++
			}
		}
	}

	categories := []OWASPCategory{
		{ID: "A01:2021", Name: "Broken Access Control", Description: "Restrictions on what authenticated users are allowed to do are not properly enforced"},
		{ID: "A02:2021", Name: "Cryptographic Failures", Description: "Failures related to cryptography that lead to exposure of sensitive data"},
		{ID: "A03:2021", Name: "Injection", Description: "SQL, NoSQL, OS command, object injection vulnerabilities"},
		{ID: "A05:2021", Name: "Security Misconfiguration", Description: "Missing or misconfigured security hardening"},
		{ID: "A06:2021", Name: "Vulnerable and Outdated Components", Description: "Using components with known vulnerabilities"},
		{ID: "A07:2021", Name: "Identification and Authentication Failures", Description: "Authentication and session management flaws"},
		{ID: "A09:2021", Name: "Security Logging and Monitoring Failures", Description: "Insufficient logging, detection, monitoring and active response"},
	}

	totalFindings := 0
	for i := range categories {
		categories[i].Findings = categoryMap[categories[i].ID]
		totalFindings += categories[i].Findings
	}

	score := 100
	if totalFindings > 0 {
		score = 100 - (totalFindings * 5)
		if score < 0 {
			score = 0
		}
	}

	return ComplianceReport{
		Categories: categories,
		TotalScore: score,
	}
}