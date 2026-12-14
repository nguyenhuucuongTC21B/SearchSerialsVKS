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

	d.checklistOutput = outputEntry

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
		{ID: "A01", Category: "Broken Access Control", Item: "Enforce least privilege", Checked: false},
		{ID: "A01", Category: "Broken Access Control", Item: "Implement deny by default", Checked: false},
		{ID: "A01", Category: "Broken Access Control", Item: "Validate user permissions on every request", Checked: false},
		{ID: "A02", Category: "Cryptographic Failures", Item: "Use TLS for all data in transit", Checked: false},
		{ID: "A02", Category: "Cryptographic Failures", Item: "Encrypt sensitive data at rest", Checked: false},
		{ID: "A02", Category: "Cryptographic Failures", Item: "Use strong, up-to-date algorithms", Checked: false},
		{ID: "A03", Category: "Injection", Item: "Use parameterized queries", Checked: false},
		{ID: "A03", Category: "Injection", Item: "Validate and sanitize all inputs", Checked: false},
		{ID: "A03", Category: "Injection", Item: "Implement WAF", Checked: false},
		{ID: "A04", Category: "Insecure Design", Item: "Perform threat modeling", Checked: false},
		{ID: "A04", Category: "Insecure Design", Item: "Use secure design patterns", Checked: false},
		{ID: "A05", Category: "Security Misconfiguration", Item: "Remove default accounts", Checked: false},
		{ID: "A05", Category: "Security Misconfiguration", Item: "Disable directory listing", Checked: false},
		{ID: "A05", Category: "Security Misconfiguration", Item: "Keep software updated", Checked: false},
		{ID: "A06", Category: "Vulnerable Components", Item: "Maintain component inventory", Checked: false},
		{ID: "A06", Category: "Vulnerable Components", Item: "Monitor for vulnerabilities", Checked: false},
		{ID: "A07", Category: "Auth Failures", Item: "Implement MFA", Checked: false},
		{ID: "A07", Category: "Auth Failures", Item: "Enforce strong password policy", Checked: false},
		{ID: "A08", Category: "Data Integrity", Item: "Use signed packages", Checked: false},
		{ID: "A08", Category: "Data Integrity", Item: "Implement integrity checks", Checked: false},
		{ID: "A09", Category: "Logging Failures", Item: "Implement centralized logging", Checked: false},
		{ID: "A09", Category: "Logging Failures", Item: "Monitor for suspicious activity", Checked: false},
		{ID: "A10", Category: "SSRF", Item: "Validate all URLs", Checked: false},
		{ID: "A10", Category: "SSRF", Item: "Implement network segmentation", Checked: false},
	}
}

func getCISChecklist() []ChecklistItem {
	return []ChecklistItem{
		{ID: "CIS-1", Category: "Inventory", Item: "Maintain hardware inventory", Checked: false},
		{ID: "CIS-1", Category: "Inventory", Item: "Maintain software inventory", Checked: false},
		{ID: "CIS-2", Category: "Software", Item: "Establish secure configuration process", Checked: false},
		{ID: "CIS-3", Category: "Data", Item: "Implement data management process", Checked: false},
		{ID: "CIS-4", Category: "Assets", Item: "Implement secure asset configuration", Checked: false},
		{ID: "CIS-5", Category: "Accounts", Item: "Establish account management process", Checked: false},
		{ID: "CIS-6", Category: "Access", Item: "Establish access control management", Checked: false},
		{ID: "CIS-7", Category: "Vulnerability", Item: "Establish vulnerability management", Checked: false},
		{ID: "CIS-8", Category: "Audit", Item: "Establish audit log management", Checked: false},
		{ID: "CIS-9", Category: "Email", Item: "Implement email protection", Checked: false},
		{ID: "CIS-10", Category: "Malware", Item: "Implement malware defenses", Checked: false},
		{ID: "CIS-11", Category: "Recovery", Item: "Establish data recovery capability", Checked: false},
		{ID: "CIS-12", Category: "Network", Item: "Manage network infrastructure", Checked: false},
		{ID: "CIS-13", Category: "Monitoring", Item: "Establish network monitoring", Checked: false},
	}
}

func getNISTChecklist() []ChecklistItem {
	return []ChecklistItem{
		{ID: "ID.AM", Category: "Identify - Asset Management", Item: "Physical devices inventoried", Checked: false},
		{ID: "ID.AM", Category: "Identify - Asset Management", Item: "Software platforms inventoried", Checked: false},
		{ID: "ID.BE", Category: "Identify - Business Environment", Item: "Mission described", Checked: false},
		{ID: "ID.GV", Category: "Identify - Governance", Item: "Cybersecurity policy established", Checked: false},
		{ID: "ID.RA", Category: "Identify - Risk Assessment", Item: "Risk assessments performed", Checked: false},
		{ID: "PR.AC", Category: "Protect - Access Control", Item: "Access control managed", Checked: false},
		{ID: "PR.AT", Category: "Protect - Awareness", Item: "Security training provided", Checked: false},
		{ID: "PR.DS", Category: "Protect - Data Security", Item: "Data protected at rest", Checked: false},
		{ID: "PR.IP", Category: "Protect - Info Protection", Item: "Security policies maintained", Checked: false},
		{ID: "PR.MA", Category: "Protect - Maintenance", Item: "Maintenance performed securely", Checked: false},
		{ID: "PR.PT", Category: "Protect - Protective Tech", Item: "Protective technology deployed", Checked: false},
		{ID: "DE.AE", Category: "Detect - Anomalies", Item: "Anomalies detected", Checked: false},
		{ID: "DE.CM", Category: "Detect - Monitoring", Item: "Monitoring conducted", Checked: false},
		{ID: "RS.RP", Category: "Respond - Response Planning", Item: "Response plan executed", Checked: false},
		{ID: "RC.RP", Category: "Recover - Recovery Planning", Item: "Recovery plan executed", Checked: false},
	}
}

func getHeadersChecklist() []ChecklistItem {
	return []ChecklistItem{
		{ID: "H1", Category: "HTTP Headers", Item: "Content-Security-Policy configured", Checked: false},
		{ID: "H2", Category: "HTTP Headers", Item: "X-Frame-Options set to DENY/SAMEORIGIN", Checked: false},
		{ID: "H3", Category: "HTTP Headers", Item: "X-Content-Type-Options: nosniff", Checked: false},
		{ID: "H4", Category: "HTTP Headers", Item: "Strict-Transport-Security enabled", Checked: false},
		{ID: "H5", Category: "HTTP Headers", Item: "X-XSS-Protection enabled", Checked: false},
		{ID: "H6", Category: "HTTP Headers", Item: "Referrer-Policy configured", Checked: false},
		{ID: "H7", Category: "HTTP Headers", Item: "Permissions-Policy configured", Checked: false},
		{ID: "H8", Category: "HTTP Headers", Item: "Cache-Control properly set", Checked: false},
		{ID: "H9", Category: "HTTP Headers", Item: "Server header removed/obscured", Checked: false},
		{ID: "H10", Category: "HTTP Headers", Item: "X-Powered-By removed", Checked: false},
	}
}

func getSSLChecklist() []ChecklistItem {
	return []ChecklistItem{
		{ID: "S1", Category: "SSL/TLS", Item: "TLS 1.2 or higher enforced", Checked: false},
		{ID: "S2", Category: "SSL/TLS", Item: "TLS 1.0 and 1.1 disabled", Checked: false},
		{ID: "S3", Category: "SSL/TLS", Item: "Strong cipher suites only", Checked: false},
		{ID: "S4", Category: "SSL/TLS", Item: "Certificate valid and not expiring soon", Checked: false},
		{ID: "S5", Category: "SSL/TLS", Item: "HSTS enabled with long max-age", Checked: false},
		{ID: "S6", Category: "SSL/TLS", Item: "OCSP stapling enabled", Checked: false},
		{ID: "S7", Category: "SSL/TLS", Item: "Certificate chain complete", Checked: false},
		{ID: "S8", Category: "SSL/TLS", Item: "Perfect Forward Secrecy enabled", Checked: false},
		{ID: "S9", Category: "SSL/TLS", Item: "SSL session tickets disabled (if needed)", Checked: false},
		{ID: "S10", Category: "SSL/TLS", Item: "Certificate transparency monitored", Checked: false},
	}
}