package app

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/forensics"
)

func (d *Desktop) buildForensicsView() fyne.CanvasObject {
	// Consent checkbox
	consentCheck := widget.NewCheck(
		d.text(
			"Xác nhận tôi có quyền kiểm tra forensics trên hệ thống này",
			"I confirm I have authorization to perform forensics on this system",
		),
		nil,
	)

	// Action buttons
	discoverBtn := widget.NewButton(d.text("KHÁM PHÁ TRÌNH DUYỆT", "DISCOVER BROWSERS"), func() {
		if !consentCheck.Checked {
			d.Status.SetText("Authorization required")
			return
		}
		d.runBrowserDiscovery()
	})
	discoverBtn.Importance = widget.HighImportance

	auditBtn := widget.NewButton(d.text("KIỂM TRA BẢO MẬT", "SECURITY AUDIT"), func() {
		if !consentCheck.Checked {
			d.Status.SetText("Authorization required")
			return
		}
		d.runSecurityAudit()
	})
	auditBtn.Importance = widget.MediumImportance

	exportBtn := widget.NewButton(d.text("XUẤT BÁO CÁO", "EXPORT REPORT"), func() {
		if !consentCheck.Checked {
			d.Status.SetText("Authorization required")
			return
		}
		d.exportForensicsReport()
	})
	exportBtn.Importance = widget.MediumImportance

	// Results display
	resultsLabel := widget.NewLabel(d.text(
		"Chưa có dữ liệu. Nhấn 'Khám phá trình duyệt' để bắt đầu.",
		"No data yet. Click 'Discover Browsers' to start.",
	))
	resultsLabel.Wrapping = fyne.TextWrapWord

	return d.panel(
		d.text("PHÂN TÍCH FORENSICS TRÌNH DUYỆT", "BROWSER FORENSICS ANALYSIS"),
		container.NewVBox(
			consentCheck,
			widget.NewSeparator(),
			container.NewHBox(discoverBtn, auditBtn, exportBtn),
			widget.NewSeparator(),
			resultsLabel,
		),
	)
}

func (d *Desktop) runBrowserDiscovery() {
	d.Status.SetText(d.text("Đang khám phá trình duyệt...", "Discovering browsers..."))

	profiles := forensics.DiscoverProfiles()

	var output string
	output += fmt.Sprintf("=== %s ===\n\n", d.text("TRÌNH DUYỆT ĐƯỢC TÌM THẤY", "DISCOVERED BROWSERS"))

	for _, bp := range profiles {
		output += fmt.Sprintf("🌐 %s\n", bp.Name)
		output += fmt.Sprintf("   Path: %s\n", bp.Path)
		output += fmt.Sprintf("   Profiles: %d\n\n", len(bp.Profiles))

		for _, p := range bp.Profiles {
			output += fmt.Sprintf("   📁 %s\n", p.Name)
			output += fmt.Sprintf("      Passwords: %d files\n", p.PasswordCount)
			output += fmt.Sprintf("      Cookies: %d files\n", p.CookieCount)
			output += fmt.Sprintf("      History: %d files\n", p.HistoryCount)
			output += fmt.Sprintf("      Extensions: %d\n", p.ExtensionCount)
			output += fmt.Sprintf("      Last Modified: %s\n\n", p.LastModified)
		}
	}

	if len(profiles) == 0 {
		output += d.text("Không tìm thấy trình duyệt nào.", "No browsers found.")
	}

	d.showForensicsResults(output)
}

func (d *Desktop) runSecurityAudit() {
	d.Status.SetText(d.text("Đang kiểm tra bảo mật...", "Running security audit..."))

	profiles := forensics.DiscoverProfiles()
	passwordAudit := forensics.AuditPasswords(profiles)
	cookieAudit := forensics.AuditCookies(profiles)
	extensionAudit := forensics.AuditExtensions(profiles)

	var output string
	output += fmt.Sprintf("=== %s ===\n\n", d.text("BÁO CÁO KIỂM TRA BẢO MẬT", "SECURITY AUDIT REPORT"))

	output += fmt.Sprintf("🔐 %s\n", d.text("KIỂM TRA MẬT KHẨU", "PASSWORD AUDIT"))
	output += fmt.Sprintf("   Total: %d\n", passwordAudit.TotalCount)
	output += fmt.Sprintf("   Strong: %d\n", passwordAudit.StrongCount)
	output += fmt.Sprintf("   Weak: %d\n\n", passwordAudit.WeakCount)

	output += fmt.Sprintf("🍪 %s\n", d.text("KIỂM TRA COOKIE", "COOKIE AUDIT"))
	output += fmt.Sprintf("   Total: %d\n", cookieAudit.TotalCount)
	output += fmt.Sprintf("   Secure: %d\n", cookieAudit.SecureCount)
	output += fmt.Sprintf("   HttpOnly: %d\n", cookieAudit.HttpOnlyCount)
	output += fmt.Sprintf("   Expired: %d\n\n", cookieAudit.ExpiredCount)

	output += fmt.Sprintf("🧩 %s\n", d.text("KIỂM TRA EXTENSION", "EXTENSION AUDIT"))
	output += fmt.Sprintf("   Total: %d\n", extensionAudit.TotalCount)
	output += fmt.Sprintf("   High Risk: %d\n\n", extensionAudit.HighRiskCount)

	d.showForensicsResults(output)
}

func (d *Desktop) exportForensicsReport() {
	d.Status.SetText(d.text("Đang xuất báo cáo...", "Exporting report..."))

	report := forensics.GenerateForensicsReport()
	outputPath := "forensics_report.json"

	err := forensics.ExportReport(report, outputPath)
	if err != nil {
		d.Status.SetText(fmt.Sprintf("Export failed: %v", err))
		return
	}

	d.Status.SetText(fmt.Sprintf("Report exported to: %s", outputPath))
}

func (d *Desktop) showForensicsResults(output string) {
	// Update the results label in forensics view
	// This is a simplified version - in production, would use a proper UI update mechanism
	d.Output.SetText(output)
	d.Status.SetText("FORENSICS COMPLETED")
}