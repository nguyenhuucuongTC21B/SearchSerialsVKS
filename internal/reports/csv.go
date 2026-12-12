
package reports

import (
	"encoding/csv"
	"os"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func ExportCSV(
	path string,
	results []scanner.ScanResult,
) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	writer.Write([]string{
		"Target",
		"Status",
		"Category",
		"Severity",
		"Finding",
		"Evidence",
		"Remediation",
	})

	for _, result := range results {
		if len(result.Findings) == 0 {
			writer.Write([]string{
				result.Target,
				result.Status,
				"",
				"",
				"",
				"",
				"",
			})
		}

		for _, finding := range result.Findings {
			writer.Write([]string{
				result.Target,
				result.Status,
				finding.Category,
				string(finding.Severity),
				finding.Title,
				finding.Evidence,
				finding.Remediation,
			})
		}
	}

	return writer.Error()
}
