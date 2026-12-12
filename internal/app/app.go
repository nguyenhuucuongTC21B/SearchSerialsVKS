
package app

import (
	"context"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/database"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/reports"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/security"
)

type Desktop struct {
	App      fyne.App
	Window   fyne.Window
	Store    *database.Store
	Scanner  *scanner.Scanner
	Results  []scanner.ScanResult
	Language string

	URLInput   *widget.Entry
	BatchInput *widget.Entry
	Output     *widget.Entry
	Status     *widget.Label
	Consent    *widget.Check
}

func New() (*Desktop, error) {
	store, err := database.NewStore("searchserialsvks.db")
	if err != nil {
		return nil, err
	}

	a := app.NewWithID("com.searchserialsvks.desktop")
	a.Settings().SetTheme(theme.DarkTheme())

	d := &Desktop{
		App:      a,
		Window:   a.NewWindow("SearchSerialsVKS V2.0 PRO"),
		Store:    store,
		Language: "VI",
		Results:  []scanner.ScanResult{},
	}

	d.Window.Resize(fyne.NewSize(1100, 750))

	return d, nil
}

func (d *Desktop) Run() {
	d.buildUI()
	d.Window.ShowAndRun()
}

func (d *Desktop) text(vi, en string) string {
	if d.Language == "EN" {
		return en
	}
	return vi
}

func (d *Desktop) buildUI() {
	d.URLInput = widget.NewEntry()
	d.URLInput.SetPlaceHolder("https://example.com")

	d.BatchInput = widget.NewMultiLineEntry()
	d.BatchInput.SetPlaceHolder(
		"One URL per line",
	)
	d.BatchInput.SetMinRowsVisible(5)

	d.Output = widget.NewMultiLineEntry()
	d.Output.SetMinRowsVisible(16)
	d.Output.Disable()

	d.Status = widget.NewLabel("READY")

	d.Consent = widget.NewCheck(
		"I confirm that I am authorized to test these targets",
		nil,
	)

	language := widget.NewSelect(
		[]string{"VI", "EN"},
		func(value string) {
			d.Language = value
			d.buildUI()
		},
	)
	language.SetSelected(d.Language)

	startButton := widget.NewButton(
		"START SCAN",
		d.startScan,
	)

	jsonButton := widget.NewButton(
		"EXPORT JSON",
		d.exportJSON,
	)

	csvButton := widget.NewButton(
		"EXPORT CSV",
		d.exportCSV,
	)

	pdfButton := widget.NewButton(
		"EXPORT PDF",
		d.exportPDF,
	)

	header := container.NewVBox(
		widget.NewLabelWithStyle(
			"SEARCHSERIALSVKS",
			fyne.TextAlignCenter,
			fyne.TextStyle{Bold: true},
		),
		widget.NewLabel(
			"Enterprise Security Audit Platform",
		),
	)

	inputs := container.NewVBox(
		widget.NewLabel(
			d.text("Target URL", "Target URL"),
		),
		d.URLInput,
		widget.NewLabel(
			d.text("Batch URLs", "Batch URLs"),
		),
		d.BatchInput,
		d.Consent,
		container.NewHBox(
			language,
			startButton,
		),
	)

	exports := container.NewHBox(
		jsonButton,
		csvButton,
		pdfButton,
	)

	content := container.NewBorder(
		container.NewVBox(
			header,
			inputs,
			exports,
			d.Status,
		),
		nil,
		nil,
		nil,
		d.Output,
	)

	d.Window.SetContent(content)
}

func (d *Desktop) startScan() {
	if !d.Consent.Checked {
		d.Status.SetText("Authorization required")
		return
	}

	targets := []string{}

	if value := strings.TrimSpace(d.URLInput.Text); value != "" {
		targets = append(targets, value)
	}

	for _, value := range strings.Split(
		d.BatchInput.Text,
		"\n",
	) {
		value = strings.TrimSpace(value)
		if value != "" {
			targets = append(targets, value)
		}
	}

	targets = scanner.UniqueTargets(targets)

	if len(targets) == 0 {
		d.Status.SetText("No URL provided")
		return
	}

	// Explicit authorization scope.
	// Do not automatically authorize arbitrary targets.
	scopeHosts := []string{}

	for _, target := range targets {
		normalized := scanner.NormalizeURL(target)
		if normalized == "" {
			continue
		}

		parsed, err := security.ParseTarget(normalized)
		if err != nil {
			continue
		}

		scopeHosts = append(
			scopeHosts,
			parsed.Hostname(),
		)
	}

	if len(scopeHosts) == 0 {
		d.Status.SetText("No valid targets")
		return
	}

	scope := security.Scope{
		AllowedHosts: scopeHosts,
	}

	d.Scanner = scanner.NewScanner(scope)
	d.Results = nil

	d.Status.SetText("SCANNING")

	go func() {
		ctx := context.Background()

		results := d.Scanner.ScanBatch(
			ctx,
			targets,
			2,
		)

		for _, result := range results {
			d.Results = append(
				d.Results,
				result,
			)

			if d.Store != nil {
				_ = d.Store.Save(result)
			}
		}

		fyne.Do(func() {
			d.showResults()
		})
	}()
}

func (d *Desktop) showResults() {
	var output strings.Builder

	for _, result := range d.Results {
		fmt.Fprintf(
			&output,
			"\nTARGET: %s\nSTATUS: %s\n",
			result.Target,
			result.Status,
		)

		for _, finding := range result.Findings {
			fmt.Fprintf(
				&output,
				"[%s] %s\n",
				finding.Severity,
				finding.Title,
			)

			fmt.Fprintf(
				&output,
				"Evidence: %s\n",
				finding.Evidence,
			)

			fmt.Fprintf(
				&output,
				"Recommendation: %s\n\n",
				finding.Remediation,
			)
		}
	}

	d.Output.SetText(output.String())
	d.Status.SetText("SCAN COMPLETED")
}

func (d *Desktop) exportJSON() {
	if err := reports.ExportJSON(
		"SearchSerialsVKS.json",
		d.Results,
	); err != nil {
		d.Status.SetText(err.Error())
		return
	}

	d.Status.SetText("JSON exported")
}

func (d *Desktop) exportCSV() {
	if err := reports.ExportCSV(
		"SearchSerialsVKS.csv",
		d.Results,
	); err != nil {
		d.Status.SetText(err.Error())
		return
	}

	d.Status.SetText("CSV exported")
}

func (d *Desktop) exportPDF() {
	if err := reports.ExportPDF(
		"SearchSerialsVKS.pdf",
		d.Results,
	); err != nil {
		d.Status.SetText(err.Error())
		return
	}

	d.Status.SetText("PDF exported")
}
