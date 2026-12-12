
package reports

import (
	"encoding/json"
	"os"

	"github.com/yourusername/SearchSerialsVKS/internal/scanner"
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
