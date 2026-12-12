
package reports

import (
	"fmt"

	"github.com/jung-kurt/gofpdf"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func ExportPDF(
	path string,
	results []scanner.ScanResult,
) error {
	pdf := gofpdf.New("P", "mm", "A4", "")

	pdf.SetTitle("SearchSerialsVKS Security Report", false)
	pdf.AddPage()

	pdf.SetFont("Arial", "B", 18)
	pdf.SetTextColor(0, 100, 150)

	pdf.CellFormat(
		190, 12,
		"SearchSerialsVKS",
		"", 1, "C", false, 0, "",
	)

	pdf.SetTextColor(30, 30, 30)
	pdf.SetFont("Arial", "", 10)

	pdf.Cell(190, 8, "Authorized Security Audit Report")
	pdf.Ln(12)

	for _, result := range results {
		pdf.SetFont("Arial", "B", 11)
		pdf.MultiCell(
			190, 7,
			"Target: "+result.Target,
			"", "L", false,
		)

		pdf.SetFont("Arial", "", 9)
		pdf.Cell(190, 6, "Status: "+result.Status)
		pdf.Ln(7)

		for _, finding := range result.Findings {
			pdf.SetFont("Arial", "B", 9)
			pdf.MultiCell(
				190, 6,
				fmt.Sprintf(
					"[%s] %s",
					finding.Severity,
					finding.Title,
				),
				"", "L", false,
			)

			pdf.SetFont("Arial", "", 8)
			pdf.MultiCell(
				190, 5,
				"Category: "+finding.Category+
					"\nEvidence: "+finding.Evidence+
					"\nRecommendation: "+finding.Remediation,
				"", "L", false,
			)
			pdf.Ln(3)
		}

		pdf.Ln(5)
	}

	return pdf.OutputFileAndClose(path)
}
