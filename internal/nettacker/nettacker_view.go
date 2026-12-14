package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/nettacker"
)

func (d *Desktop) buildNettackerView() fyne.CanvasObject {
	targetEntry := widget.NewMultiLineEntry()
	targetEntry.SetPlaceHolder(d.text("Nhập target (IP, CIDR, domain)...", "Enter targets (IP, CIDR, domain)..."))
	targetEntry.SetMinRowsVisible(3)

	moduleSelect := widget.NewSelect([]string{
		d.text("Port Scanner", "Port Scanner"),
		d.text("Subdomain Enumeration", "Subdomain Enumeration"),
		d.text("Directory Discovery", "Directory Discovery"),
		d.text("Vulnerability Check", "Vulnerability Check"),
		d.text("Service Scanner", "Service Scanner"),
		d.text("Network Discovery", "Network Discovery"),
		d.text("Drift Detection", "Drift Detection"),
	}, nil)
	moduleSelect.SetSelectedIndex(0)

	workersEntry := widget.NewEntry()
	workersEntry.SetText("10")
	workersEntry.SetPlaceHolder("Workers")

	timeoutEntry := widget.NewEntry()
	timeoutEntry.SetText("5")
	timeoutEntry.SetPlaceHolder("Timeout (seconds)")

	evasionCheck := widget.NewCheck(d.text("Bật evasion techniques", "Enable evasion techniques"), nil)

	executeBtn := widget.NewButton(d.text("BẮT ĐẦU QUÉT", "START SCAN"), func() {
		targets := strings.Split(targetEntry.Text, "\n")
		module := moduleSelect.Selected
		workers := 10
		timeout := 5

		fmt.Sscanf(workersEntry.Text, "%d", &workers)
		fmt.Sscanf(timeoutEntry.Text, "%d", &timeout)

		d.executeNettackerModule(targets, module, workers, timeout, evasionCheck.Checked)
	})
	executeBtn.Importance = widget.HighImportance

	reportBtn := widget.NewButton(d.text("XUẤT BÁO CÁO", "EXPORT REPORT"), func() {
		d.exportNettackerReport()
	})
	reportBtn.Importance = widget.MediumImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(20)
	outputEntry.Disable()

	d.nettackerOutput = outputEntry

	return d.panel(
		d.text("OWASP NETTACKER MODULES", "OWASP NETTACKER MODULES"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Chỉ sử dụng cho mục đích kiểm tra bảo mật hợp pháp", "⚠️  Only use for authorized security testing")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Targets:", "Targets:")),
			targetEntry,
			container.NewGridWithColumns(4,
				container.NewVBox(
					widget.NewLabel(d.text("Module:", "Module:")),
					moduleSelect,
				),
				container.NewVBox(
					widget.NewLabel(d.text("Workers:", "Workers:")),
					workersEntry,
				),
				container.NewVBox(
					widget.NewLabel(d.text("Timeout:", "Timeout:")),
					timeoutEntry,
				),
				container.NewVBox(
					widget.NewLabel("", ""),
					evasionCheck,
				),
			),
			container.NewHBox(executeBtn, reportBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Results:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) executeNettackerModule(targets []string, module string, workers, timeout int, evasion bool) {
	d.Status.SetText(fmt.Sprintf("Running %s...", module))

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout*10)*time.Second)
	defer cancel()

	if evasion {
		d.Status.SetText("Applying evasion techniques...")
	}

	var output string

	switch module {
	case d.text("Port Scanner", "Port Scanner"):
		output = d.runPortScanner(ctx, targets, workers, timeout)

	case d.text("Subdomain Enumeration", "Subdomain Enumeration"):
		output = d.runSubdomainEnum(ctx, targets, workers, timeout)

	case d.text("Directory Discovery", "Directory Discovery"):
		output = d.runDirectoryDiscovery(ctx, targets, workers, timeout)

	case d.text("Vulnerability Check", "Vulnerability Check"):
		output = d.runVulnerabilityCheck(ctx, targets, workers, timeout)

	case d.text("Service Scanner", "Service Scanner"):
		output = d.runServiceScanner(ctx, targets, workers, timeout)

	case d.text("Network Discovery", "Network Discovery"):
		output = d.runNetworkDiscovery(ctx, targets, workers, timeout)

	case d.text("Drift Detection", "Drift Detection"):
		output = d.runDriftDetection(ctx, targets)
	}

	if d.nettackerOutput != nil {
		d.nettackerOutput.SetText(output)
	}
	d.Status.SetText("NETTACKER SCAN COMPLETED")
}

func (d *Desktop) runPortScanner(ctx context.Context, targets []string, workers, timeout int) string {
	ports := nettacker.CommonPortSets()["top100"]

	config := nettacker.PortScanConfig{
		Targets:  targets,
		Ports:    ports,
		Timeout:  time.Duration(timeout) * time.Second,
		Workers:  workers,
		DetectOS: true,
	}

	results := nettacker.ScanPorts(ctx, config)

	var output strings.Builder
	output.WriteString("=== Port Scan Results ===\n\n")

	for _, result := range results {
		output.WriteString(fmt.Sprintf("🎯 Host: %s\n", result.Host))
		output.WriteString(fmt.Sprintf("   OS: %s\n", result.OS))
		output.WriteString(fmt.Sprintf("   Duration: %s\n", result.Duration))
		output.WriteString(fmt.Sprintf("   Open Ports: %d\n", len(result.OpenPorts)))
		output.WriteString(fmt.Sprintf("   Closed Ports: %d\n\n", result.ClosedPorts))

		if len(result.OpenPorts) > 0 {
			output.WriteString("   Open Ports List:\n")
			for _, port := range result.OpenPorts {
				output.WriteString(fmt.Sprintf("     ✅ %d/tcp - %s\n", port.Port, port.Service))
			}
			output.WriteString("\n")
		}
	}

	return output.String()
}

func (d *Desktop) runSubdomainEnum(ctx context.Context, targets []string, workers, timeout int) string {
	var output strings.Builder
	output.WriteString("=== Subdomain Enumeration Results ===\n\n")

	wordlist := nettacker.DefaultSubdomainWordlist()

	for _, target := range targets {
		config := nettacker.SubdomainConfig{
			Domain:   target,
			Wordlist: wordlist,
			Workers:  workers,
			Timeout:  timeout,
		}

		result := nettacker.SubdomainEnumeration(ctx, config)

		output.WriteString(fmt.Sprintf("🎯 Domain: %s\n", result.Domain))
		output.WriteString(fmt.Sprintf("   Found: %d subdomains\n\n", result.TotalFound))

		if len(result.Subdomains) > 0 {
			output.WriteString("   Discovered Subdomains:\n")
			for _, sub := range result.Subdomains {
				output.WriteString(fmt.Sprintf("     ✅ %s\n", sub))
			}
			output.WriteString("\n")
		}
	}

	return output.String()
}

func (d *Desktop) runDirectoryDiscovery(ctx context.Context, targets []string, workers, timeout int) string {
	var output strings.Builder
	output.WriteString("=== Directory Discovery Results ===\n\n")

	wordlist := nettacker.DefaultDirectoryWordlist()
	extensions := nettacker.DefaultExtensions()

	for _, target := range targets {
		config := nettacker.DirectoryConfig{
			URL:        target,
			Wordlist:   wordlist,
			Workers:    workers,
			Timeout:    time.Duration(timeout) * time.Second,
			Extensions: extensions,
		}

		result := nettacker.DirectoryDiscovery(ctx, config)

		output.WriteString(fmt.Sprintf("🎯 URL: %s\n", result.URL))
		output.WriteString(fmt.Sprintf("   Tested: %d paths\n", result.TotalTested))
		output.WriteString(fmt.Sprintf("   Found: %d paths\n", len(result.Found)))
		output.WriteString(fmt.Sprintf("   Duration: %s\n\n", result.Duration))

		if len(result.Found) > 0 {
			output.WriteString("   Discovered Paths:\n")
			for _, found := range result.Found {
				output.WriteString(fmt.Sprintf("     [%d] %s (%d bytes)\n",
					found.StatusCode, found.Path, found.Size))
			}
			output.WriteString("\n")
		}
	}

	return output.String()
}

func (d *Desktop) runVulnerabilityCheck(ctx context.Context, targets []string, workers, timeout int) string {
	var output strings.Builder
	output.WriteString("=== Vulnerability Check Results ===\n\n")

	for _, target := range targets {
		result := nettacker.CheckVulnerabilities(ctx, target)

		output.WriteString(fmt.Sprintf("🎯 Target: %s\n", result.Target))
		output.WriteString(fmt.Sprintf("   Vulnerabilities Found: %d\n\n", len(result.Vulnerabilities)))

		if len(result.Vulnerabilities) > 0 {
			for _, vuln := range result.Vulnerabilities {
				output.WriteString(fmt.Sprintf("   [%s] %s\n", vuln.Severity, vuln.Title))
				output.WriteString(fmt.Sprintf("      %s\n\n", vuln.Details))
			}
		}
	}

	return output.String()
}

func (d *Desktop) runServiceScanner(ctx context.Context, targets []string, workers, timeout int) string {
	ports := []int{21, 22, 25, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 27017}

	config := nettacker.ServiceScanConfig{
		Targets: targets,
		Ports:   ports,
		Timeout: time.Duration(timeout) * time.Second,
		Workers: workers,
	}

	results := nettacker.ScanServices(ctx, config)

	var output strings.Builder
	output.WriteString("=== Service Scanner Results ===\n\n")

	for _, result := range results {
		output.WriteString(fmt.Sprintf("🎯 %s:%d (%s)\n", result.Host, result.Port, result.Service))
		output.WriteString(fmt.Sprintf("   Reachable: %v\n", result.Reachable))

		if len(result.Checks) > 0 {
			output.WriteString("   Findings:\n")
			for _, check := range result.Checks {
				output.WriteString(fmt.Sprintf("     [%s] %s: %s\n", check.Severity, check.Title, check.Details))
			}
		}
		output.WriteString("\n")
	}

	return output.String()
}

func (d *Desktop) runNetworkDiscovery(ctx context.Context, targets []string, workers, timeout int) string {
	config := nettacker.NetworkScanConfig{
		Targets: targets,
		Method:  "icmp",
		Workers: workers,
		Timeout: time.Duration(timeout) * time.Second,
	}

	results := nettacker.DiscoverHosts(ctx, config)

	var output strings.Builder
	output.WriteString("=== Network Discovery Results ===\n\n")

	aliveCount := 0
	for _, result := range results {
		if result.Alive {
			aliveCount++
		}
	}

	output.WriteString(fmt.Sprintf("Total Hosts: %d\n", len(results)))
	output.WriteString(fmt.Sprintf("Alive Hosts: %d\n\n", aliveCount))

	for _, result := range results {
		if result.Alive {
			output.WriteString(fmt.Sprintf("✅ %s (RTT: %s)\n", result.Host, result.RTT))
		}
	}

	return output.String()
}

func (d *Desktop) runDriftDetection(ctx context.Context, targets []string) string {
	historyFile := "scan_history.json"

	histories, err := nettacker.LoadScanHistory(historyFile)
	if err != nil || len(histories) < 2 {
		return "Not enough scan history for drift detection. Run at least 2 scans first."
	}

	prev := histories[len(histories)-2]
	current := histories[len(histories)-1]

	drift := nettacker.DetectDrift(prev.Data, current.Data)
	output := nettacker.FormatDriftResult(drift)

	return output
}

func (d *Desktop) exportNettackerReport() {
	if d.nettackerOutput == nil || d.nettackerOutput.Text == "" {
		d.Status.SetText("No results to export")
		return
	}

	outputPath := "nettacker_report.html"
	config := nettacker.ReportConfig{
		Title:  "SearchSerialsVKS Nettacker Report",
		Format: "html",
		Output: outputPath,
		Results: map[string]string{
			"output": d.nettackerOutput.Text,
		},
	}

	err := nettacker.GenerateReport(config)
	if err != nil {
		d.Status.SetText(fmt.Sprintf("Export failed: %v", err))
		return
	}

	d.Status.SetText(fmt.Sprintf("Report exported to: %s", outputPath))
}