package app

import (
	"context"
	"fmt"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/recon"
)

func (d *Desktop) buildReconView() fyne.CanvasObject {
	// Target input
	targetInput := widget.NewEntry()
	targetInput.SetPlaceHolder(d.text("Nhập IP hoặc domain...", "Enter IP or domain..."))

	// Tool selection
	toolSelect := widget.NewSelect([]string{
		d.text("Quét Port TCP", "TCP Port Scan"),
		d.text("DNS Lookup", "DNS Lookup"),
		d.text("Subdomain Enumeration", "Subdomain Enum"),
		d.text("Reverse DNS", "Reverse DNS"),
		d.text("GeoIP Lookup", "GeoIP Lookup"),
	}, nil)
	toolSelect.SetSelectedIndex(0)

	// Execute button
	executeBtn := widget.NewButton(d.text("THỰC THI", "EXECUTE"), func() {
		target := targetInput.Text
		if target == "" {
			d.Status.SetText("Target required")
			return
		}

		tool := toolSelect.Selected
		d.executeReconTool(target, tool)
	})
	executeBtn.Importance = widget.HighImportance

	// Results display
	resultsLabel := widget.NewLabel(d.text(
		"Kết quả sẽ hiển thị ở đây...",
		"Results will appear here...",
	))
	resultsLabel.Wrapping = fyne.TextWrapWord

	return d.panel(
		d.text("CÔNG CỤ RECONNAISSANCE", "RECONNAISSANCE TOOLS"),
		container.NewVBox(
			widget.NewLabel(d.text("Mục tiêu:", "Target:")),
			targetInput,
			widget.NewLabel(d.text("Công cụ:", "Tool:")),
			toolSelect,
			executeBtn,
			widget.NewSeparator(),
			resultsLabel,
		),
	)
}

func (d *Desktop) executeReconTool(target, tool string) {
	d.Status.SetText(fmt.Sprintf("Running %s on %s...", tool, target))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var output string

	switch tool {
	case d.text("Quét Port TCP", "TCP Port Scan"):
		result := recon.ScanCommonPorts(ctx, target)
		output = formatPortScanResult(result)

	case d.text("DNS Lookup", "DNS Lookup"):
		result := recon.DNSLookup(ctx, target)
		output = formatDNSResult(result)

	case d.text("Subdomain Enumeration", "Subdomain Enum"):
		subdomains := recon.SubdomainEnum(ctx, target)
		output = formatSubdomainResult(target, subdomains)

	case d.text("Reverse DNS", "Reverse DNS"):
		hostname := recon.ReverseDNS(target)
		output = fmt.Sprintf("Reverse DNS for %s: %s", target, hostname)

	case d.text("GeoIP Lookup", "GeoIP Lookup"):
		result := recon.GeoIPLookup(target)
		output = fmt.Sprintf("IP: %s\nCountry: %s\nCity: %s\nOrg: %s",
			result.IP, result.Country, result.City, result.Org)
	}

	d.showReconResults(output)
}

func formatPortScanResult(result recon.PortScanResult) string {
	output := fmt.Sprintf("=== Port Scan Results for %s ===\n\n", result.Host)
	output += fmt.Sprintf("Duration: %s\n\n", result.Duration)

	openPorts := 0
	for _, port := range result.Ports {
		if port.State == "open" {
			openPorts++
			output += fmt.Sprintf("✅ Port %d (%s) - OPEN\n", port.Port, port.Service)
		}
	}

	output += fmt.Sprintf("\nTotal open ports: %d\n", openPorts)
	return output
}

func formatDNSResult(result recon.DNSResult) string {
	output := fmt.Sprintf("=== DNS Lookup for %s ===\n\n", result.Domain)

	if len(result.IPs) > 0 {
		output += "A Records:\n"
		for _, ip := range result.IPs {
			output += fmt.Sprintf("  - %s\n", ip)
		}
		output += "\n"
	}

	if result.CNAME != "" {
		output += fmt.Sprintf("CNAME: %s\n\n", result.CNAME)
	}

	if len(result.MX) > 0 {
		output += "MX Records:\n"
		for _, mx := range result.MX {
			output += fmt.Sprintf("  - %s\n", mx)
		}
		output += "\n"
	}

	if len(result.NS) > 0 {
		output += "NS Records:\n"
		for _, ns := range result.NS {
			output += fmt.Sprintf("  - %s\n", ns)
		}
		output += "\n"
	}

	if len(result.TXT) > 0 {
		output += "TXT Records:\n"
		for _, txt := range result.TXT {
			output += fmt.Sprintf("  - %s\n", txt)
		}
	}

	return output
}

func formatSubdomainResult(domain string, subdomains []string) string {
	output := fmt.Sprintf("=== Subdomain Enumeration for %s ===\n\n", domain)
	output += fmt.Sprintf("Discovered %d subdomains:\n\n", len(subdomains))

	for _, sub := range subdomains {
		output += fmt.Sprintf("  - %s\n", sub)
	}

	return output
}

func (d *Desktop) showReconResults(output string) {
	d.Output.SetText(output)
	d.Status.SetText("RECON COMPLETED")
}