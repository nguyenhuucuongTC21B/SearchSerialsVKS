package app

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

type DiffResult struct {
	NewFindings       []scanner.Finding
	ResolvedFindings  []scanner.Finding
	UnchangedFindings []scanner.Finding
}

func (d *Desktop) buildDiffView() fyne.CanvasObject {
	history := d.loadHistory()

	if len(history) < 2 {
		return d.panel(
			d.text("SO SÁNH KẾT QUẢ", "SCAN COMPARISON"),
			widget.NewLabel(d.text(
				"Cần ít nhất 2 lần quét để so sánh. Hãy thực hiện thêm các lượt quét.",
				"Need at least 2 scans to compare. Please perform more scans.",
			)),
		)
	}

	// Tạo options cho select
	options := []string{}
	for _, scan := range history {
		label := fmt.Sprintf("%s - %s (%d findings)",
			scan.StartedAt.Format("2006-01-02 15:04"),
			scan.Target,
			len(scan.Findings))
		options = append(options, label)
	}

	scan1Select := widget.NewSelect(options, nil)
	scan2Select := widget.NewSelect(options, nil)

	scan1Select.SetSelectedIndex(0)
	if len(history) > 1 {
		scan2Select.SetSelectedIndex(1)
	}

	resultLabel := widget.NewLabel("")
	resultLabel.Wrapping = fyne.TextWrapWord

	compareButton := widget.NewButton(d.text("SO SÁNH", "COMPARE"), func() {
		idx1 := scan1Select.SelectedIndex()
		idx2 := scan2Select.SelectedIndex()

		if idx1 < 0 || idx2 < 0 || idx1 >= len(history) || idx2 >= len(history) {
			resultLabel.SetText(d.text("Vui lòng chọn 2 lần quét", "Please select 2 scans"))
			return
		}

		if idx1 == idx2 {
			resultLabel.SetText(d.text("Vui lòng chọn 2 lần quét khác nhau", "Please select 2 different scans"))
			return
		}

		diff := compareScans(history[idx1], history[idx2])

		var output string
		output += fmt.Sprintf("🆕 %s: %d\n", d.text("Phát hiện mới", "New findings"), len(diff.NewFindings))
		output += fmt.Sprintf("✅ %s: %d\n", d.text("Đã khắc phục", "Resolved"), len(diff.ResolvedFindings))
		output += fmt.Sprintf("⚠️ %s: %d\n\n", d.text("Không thay đổi", "Unchanged"), len(diff.UnchangedFindings))

		if len(diff.NewFindings) > 0 {
			output += "=== NEW FINDINGS ===\n"
			for _, f := range diff.NewFindings {
				output += fmt.Sprintf("[%s] %s - %s\n", f.Severity, f.Category, f.Title)
			}
			output += "\n"
		}

		if len(diff.ResolvedFindings) > 0 {
			output += "=== RESOLVED FINDINGS ===\n"
			for _, f := range diff.ResolvedFindings {
				output += fmt.Sprintf("[%s] %s - %s\n", f.Severity, f.Category, f.Title)
			}
		}

		resultLabel.SetText(output)
	})
	compareButton.Importance = widget.HighImportance

	return d.panel(
		d.text("SO SÁNH KẾT QUẢ", "SCAN COMPARISON"),
		container.NewVBox(
			widget.NewLabel(d.text("Lần quét 1 (Cũ hơn):", "Scan 1 (Older):")),
			scan1Select,
			widget.NewLabel(d.text("Lần quét 2 (Mới hơn):", "Scan 2 (Newer):")),
			scan2Select,
			compareButton,
			widget.NewSeparator(),
			resultLabel,
		),
	)
}

func compareScans(scan1, scan2 scanner.ScanResult) DiffResult {
	result := DiffResult{}

	findings1Map := make(map[string]bool)
	for _, f := range scan1.Findings {
		key := f.Category + ":" + f.Title
		findings1Map[key] = true
	}

	findings2Map := make(map[string]bool)
	for _, f := range scan2.Findings {
		key := f.Category + ":" + f.Title
		findings2Map[key] = true
	}

	// New findings (in scan2 but not in scan1)
	for _, f := range scan2.Findings {
		key := f.Category + ":" + f.Title
		if !findings1Map[key] {
			result.NewFindings = append(result.NewFindings, f)
		} else {
			result.UnchangedFindings = append(result.UnchangedFindings, f)
		}
	}

	// Resolved findings (in scan1 but not in scan2)
	for _, f := range scan1.Findings {
		key := f.Category + ":" + f.Title
		if !findings2Map[key] {
			result.ResolvedFindings = append(result.ResolvedFindings, f)
		}
	}

	return result
}