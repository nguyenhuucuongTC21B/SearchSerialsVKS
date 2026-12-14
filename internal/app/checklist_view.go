package app

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

type ChecklistItem struct {
	ID       string
	Category string
	Item     string
	Checked  bool
}

func (d *Desktop) buildChecklistView() fyne.CanvasObject {
	categorySelect := widget.NewSelect(
		[]string{
			d.text("OWASP Top 10 2021", "OWASP Top 10 2021"),
			d.text("CIS Controls v8", "CIS Controls v8"),
			d.text("NIST CSF", "NIST CSF"),
			d.text("HTTP Security Headers", "HTTP Security Headers"),
			d.text("SSL/TLS Best Practices", "SSL/TLS Best Practices"),
		},
		nil,
	)
	categorySelect.SetSelectedIndex(0)

	loadBtn := widget.NewButton(d.text("TẢI CHECKLIST", "LOAD CHECKLIST"), func() {
		d.loadChecklist(categorySelect.Selected)
	})
	loadBtn.Importance = widget.HighImportance

	exportBtn := widget.NewButton(d.text("XUẤT BÁO CÁO", "EXPORT REPORT"), func() {
		d.exportChecklistReport()
	})
	exportBtn.Importance = widget.MediumImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(20)
	outputEntry.Disable()

	return d.panel(
		d.text("CHECKLIST BẢO MẬT", "SECURITY CHECKLIST"),
		container.NewVBox(
			widget.NewLabel(d.text("Chọn tiêu chuẩn:", "Select standard:")),
			container.NewHBox(categorySelect, loadBtn, exportBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Checklist:", "Checklist:")),
			outputEntry,
		),
	)
}

func (d *Desktop) loadChecklist(category string) {
	var items []ChecklistItem

	switch category {
	case d.text("OWASP Top 10 2021", "OWASP Top 10 2021"):
		items = getOWASPChecklist()
	case d.text("CIS Controls v8", "CIS Controls v8"):
		items = getCISChecklist()
	case d.text("NIST CSF", "NIST CSF"):
		items = getNISTChecklist()
	case d.text("HTTP Security Headers", "HTTP Security Headers"):
		items = getHeadersChecklist()
	case d.text("SSL/TLS Best Practices", "SSL/TLS Best Practices"):
		items = getSSLChecklist()
	}

	d.currentChecklist = items
	d.renderChecklist(items)
}

func (d *Desktop) renderChecklist(items []ChecklistItem) {
	var output strings.Builder
	output.WriteString("=== Security Checklist ===\n\n")

	currentCategory := ""
	completed := 0
	total := len(items)

	for _, item := range items {
		if item.Category != currentCategory {
			currentCategory = item.Category
			output.WriteString(fmt.Sprintf("\n📂 %s\n", currentCategory))
			output.WriteString(strings.Repeat("-", 50) + "\n")
		}

		checkbox := "☐"
		if item.Checked {
			checkbox = "✅"
			completed++
		}
		output.WriteString(fmt.Sprintf("%s [%s] %s\n", checkbox, item.ID, item.Item))
	}

	output.WriteString(fmt.Sprintf("\n\n📊 PROGRESS: %d/%d (%.1f%%)\n", completed, total, float64(completed)/float64(total)*100))

	if d.checklistOutput != nil {
		d.checklistOutput.SetText(output.String())
	}
	d.Status.SetText("CHECKLIST LOADED")
}

func (d *Desktop) exportChecklistReport() {
	if len(d.currentChecklist) == 0 {
		d.Status.SetText("No checklist loaded")
		return
	}

	var output strings.Builder
	output.WriteString("=== Security Checklist Report ===\n")
	output.WriteString(fmt.Sprintf("Generated: %s\n\n", d.text("Hôm nay", "Today")))

	completed := 0
	for _, item := range d.currentChecklist {
		if item.Checked {
			completed++
		}
	}

	output.WriteString(fmt.Sprintf("Completion: %d/%d (%.1f%%)\n\n", completed, len(d.currentChecklist), float64(completed)/float64(len(d.currentChecklist))*100))

	for _, item := range d.currentChecklist {
		status := "PENDING"
		if item.Checked {
			status = "COMPLETED"
		}
		output.WriteString(fmt.Sprintf("[%s] %s - %s\n", status, item.ID, item.Item))
	}

	if d.checklistOutput != nil {
		d.checklistOutput.SetText(output.String())
	}
	d.Status.SetText("CHECKLIST REPORT EXPORTED")
}

func getOWASPChecklist() []ChecklistItem {
	return []ChecklistItem{
		{"A01", "Broken Access Control", "Enforce least privilege"},
		{"A01", "Broken Access Control", "Implement deny by default"},
		{"A01", "Broken Access Control", "Validate user permissions on every request"},
		{"A02", "Cryptographic Failures", "Use TLS for all data in transit"},
		{"A02", "Cryptographic Failures", "Encrypt sensitive data at rest"},
		{"A02", "Cryptographic Failures", "Use strong, up-to-date algorithms"},
		{"A03", "Injection", "Use parameterized queries"},
		{"A03", "Injection", "Validate and sanitize all inputs"},
		{"A03", "Injection", "Implement WAF"},
		{"A04", "Insecure Design", "Perform threat modeling"},
		{"A04", "Insecure Design", "Use secure design patterns"},
		{"A05", "Security Misconfiguration", "Remove default accounts"},
		{"A05", "Security Misconfiguration", "Disable directory listing"},
		{"A05", "Security Misconfiguration", "Keep software updated"},
		{"A06", "Vulnerable Components", "Maintain component inventory"},
		{"A06", "Vulnerable Components", "Monitor for vulnerabilities"},
		{"A07", "Auth Failures", "Implement MFA"},
		{"A07", "Auth Failures", "Enforce strong password policy"},
		{"A08", "Data Integrity", "Use signed packages"},
		{"A08", "Data Integrity", "Implement integrity checks"},
		{"A09", "Logging Failures", "Implement centralized logging"},
		{"A09", "Logging Failures", "Monitor for suspicious activity"},
		{"A10", "SSRF", "Validate all URLs"},
		{"A10", "SSRF", "Implement network segmentation"},
	}
}

func getCISChecklist() []ChecklistItem {
	return []ChecklistItem{
		{"CIS-1", "Inventory", "Maintain hardware inventory"},
		{"CIS-1", "Inventory", "Maintain software inventory"},
		{"CIS-2", "Software", "Establish secure configuration process"},
		{"CIS-3", "Data", "Implement data management process"},
		{"CIS-4", "Assets", "Implement secure asset configuration"},
		{"CIS-5", "Accounts", "Establish account management process"},
		{"CIS-6", "Access", "Establish access control management"},
		{"CIS-7", "Vulnerability", "Establish vulnerability management"},
		{"CIS-8", "Audit", "Establish audit log management"},
		{"CIS-9", "Email", "Implement email protection"},
		{"CIS-10", "Malware", "Implement malware defenses"},
		{"CIS-11", "Recovery", "Establish data recovery capability"},
		{"CIS-12", "Network", "Manage network infrastructure"},
		{"CIS-13", "Monitoring", "Establish network monitoring"},
	}
}

func getNISTChecklist() []ChecklistItem {
	return []ChecklistItem{
		{"ID.AM", "Identify - Asset Management", "Physical devices inventoried"},
		{"ID.AM", "Identify - Asset Management", "Software platforms inventoried"},
		{"ID.BE", "Identify - Business Environment", "Mission described"},
		{"ID.GV", "Identify - Governance", "Cybersecurity policy established"},
		{"ID.RA", "Identify - Risk Assessment", "Risk assessments performed"},
		{"PR.AC", "Protect - Access Control", "Access control managed"},
		{"PR.AT", "Protect - Awareness", "Security training provided"},
		{"PR.DS", "Protect - Data Security", "Data protected at rest"},
		{"PR.IP", "Protect - Info Protection", "Security policies maintained"},
		{"PR.MA", "Protect - Maintenance", "Maintenance performed securely"},
		{"PR.PT", "Protect - Protective Tech", "Protective technology deployed"},
		{"DE.AE", "Detect - Anomalies", "Anomalies detected"},
		{"DE.CM", "Detect - Monitoring", "Monitoring conducted"},
		{"RS.RP", "Respond - Response Planning", "Response plan executed"},
		{"RC.RP", "Recover - Recovery Planning", "Recovery plan executed"},
	}
}

func getHeadersChecklist() []ChecklistItem {
	return []ChecklistItem{
		{"H1", "HTTP Headers", "Content-Security-Policy configured"},
		{"H2", "HTTP Headers", "X-Frame-Options set to DENY/SAMEORIGIN"},
		{"H3", "HTTP Headers", "X-Content-Type-Options: nosniff"},
		{"H4", "HTTP Headers", "Strict-Transport-Security enabled"},
		{"H5", "HTTP Headers", "X-XSS-Protection enabled"},
		{"H6", "HTTP Headers", "Referrer-Policy configured"},
		{"H7", "HTTP Headers", "Permissions-Policy configured"},
		{"H8", "HTTP Headers", "Cache-Control properly set"},
		{"H9", "HTTP Headers", "Server header removed/obscured"},
		{"H10", "HTTP Headers", "X-Powered-By removed"},
	}
}

func getSSLChecklist() []ChecklistItem {
	return []ChecklistItem{
		{"S1", "SSL/TLS", "TLS 1.2 or higher enforced"},
		{"S2", "SSL/TLS", "TLS 1.0 and 1.1 disabled"},
		{"S3", "SSL/TLS", "Strong cipher suites only"},
		{"S4", "SSL/TLS", "Certificate valid and not expiring soon"},
		{"S5", "SSL/TLS", "HSTS enabled with long max-age"},
		{"S6", "SSL/TLS", "OCSP stapling enabled"},
		{"S7", "SSL/TLS", "Certificate chain complete"},
		{"S8", "SSL/TLS", "Perfect Forward Secrecy enabled"},
		{"S9", "SSL/TLS", "SSL session tickets disabled (if needed)"},
		{"S10", "SSL/TLS", "Certificate transparency monitored"},
	}
}