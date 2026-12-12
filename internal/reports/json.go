
package reports

import (
	"encoding/json"
	"os"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func ExportJSON(
	path string,
	results []scanner.ScanResult,
) error {
	data, err := json.MarshalIndent(
		results, "", "  ",
	)

	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0600)
}
