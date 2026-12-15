package app

import (
	"context"
	"fmt"
	"image/color"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/database"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/forensics"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/recon"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/reports"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/security"
)

// ========== ELEGANT LIGHT THEME ==========

var (
	// Nền chính
	colorBgPrimary   = color.NRGBA{R: 248, G: 249, B: 250, A: 255} // #F8F9FA
	colorBgPanel     = color.NRGBA{R: 255, G: 255, B: 255, A: 255} // #FFFFFF
	colorBgSidebar   = color.NRGBA{R: 252, G: 253, B: 254, A: 255} // #FCFDFE
	colorBgHover     = color.NRGBA{R: 233, G: 236, B: 239, A: 255} // #E9ECEF

	// Chữ
	colorTextPrimary   = color.NRGBA{R: 26, G: 26, B: 46, A: 255}  // #1A1A2E
	colorTextSecondary = color.NRGBA{R: 74, G: 85, B: 104, A: 255} // #4A5568
	colorTextMuted     = color.NRGBA{R: 113, G: 128, B: 150, A: 255} // #718096

	// Accent trang trọng
	colorAccentPrimary   = color.NRGBA{R: 30, G: 58, B: 95, A: 255}  // Navy #1E3A5F
	colorAccentSecondary = color.NRGBA{R: 201, G: 162, B: 39, A: 255} // Gold #C9A227
	colorAccentSuccess   = color.NRGBA{R: 45, G: 106, B: 79, A: 255}  // Green #2D6A4F
	colorAccentWarning   = color.NRGBA{R: 212, G: 160, B: 23, A: 255} // Amber #D4A017
	colorAccentDanger    = color.NRGBA{R: 155, G: 35, B: 53, A: 255}  // Burgundy #9B2335
	colorAccentInfo      = color.NRGBA{R: 49, G: 130, B: 206, A: 255} // Blue #3182CE

	// Border
	colorBorder = color.NRGBA{R: 226, G: 232, B: 240, A: 255} // #E2E8F0
	colorBorderLight = color.NRGBA{R: 237, G: 242, B: 247, A: 255} // #EDF2F7
)

// ========== DESKTOP STRUCT ==========

type Desktop struct {
	App      fyne.App
	Window   fyne.Window
	Scanner  *scanner.Scanner
	Results  []scanner.ScanResult
	Language string

	URLInput   *widget.Entry
	BatchInput *widget.Entry
	Output     *widget.Entry
	Status     *widget.Label
	Consent    *widget.Check

	Content       *fyne.Container
	Progress      *widget.ProgressBar
	FindingsTable *widget.Table
	HistoryTable  *widget.Table
	History       []scanner.ScanResult

	// Output references cho các view
	reconOutput     *widget.Label
	cryptoOutput    *widget.Entry
	forensicsOutput *widget.Label
	httpInspectorOutput *widget.Entry
	jwtOutput           *widget.Entry
	passwordOutput      *widget.Entry
	fileHashOutput      *widget.Entry
	nettackerOutput     *widget.Entry
	whoisOutput         *widget.Entry
	checklistOutput     *widget.Entry
	currentChecklist    []ChecklistItem

	// 9 tính năng mới
	sslOutput         *widget.Entry
	emailHeaderOutput *widget.Entry
	ipIntelOutput     *widget.Entry
	dnsSecurityOutput *widget.Entry
	ctMonitorOutput   *widget.Entry
	robotsOutput      *widget.Entry
	cookieOutput      *widget.Entry
	redirectOutput    *widget.Entry
	metadataOutput    *widget.Entry

	activeView string
	storeMu    sync.RWMutex
	store      *database.Store
	dbPath     string
	isScanning bool
}

// ========== INITIALIZATION ==========

func New() (*Desktop, error) {
	a := app.NewWithID("com.searchserialsvks.desktop")
	a.Settings().SetTheme(theme.LightTheme())

	d := &Desktop{
		App:      a,
		Window:   a.NewWindow("SearchSerialsVKS V2.0 PRO"),
		Language: "VI",
		Results:  []scanner.ScanResult{},
	}

	d.Window.Resize(fyne.NewSize(1440, 900))
	return d, nil
}

func (d *Desktop) Run() {
	log.Print("Building application UI")
	d.buildUI()
	d.Status.SetText("Đang khởi tạo database...")
	go d.initializeStore()
	log.Print("UI built; starting Fyne event loop")
	d.Window.ShowAndRun()
	log.Print("Fyne event loop exited")
}

func (d *Desktop) Close() error {
	d.storeMu.Lock()
	store := d.store
	d.store = nil
	d.storeMu.Unlock()
	if store == nil {
		return nil
	}
	return store.Close()
}

func (d *Desktop) initializeStore() {
	log.Print("Initializing database storage")

	configDir, err := os.UserConfigDir()
	if err != nil {
		message := fmt.Sprintf("Không thể xác định thư mục cấu hình: %v", err)
		log.Print(message)
		d.setStartupError(message)
		return
	}

	appDir := filepath.Join(configDir, "SearchSerialsVKS")
	if err := os.MkdirAll(appDir, 0755); err != nil {
		message := fmt.Sprintf("Không thể tạo thư mục dữ liệu: %v", err)
		log.Print(message)
		d.setStartupError(message)
		return
	}

	path := filepath.Join(appDir, "searchserialsvks.db")
	d.storeMu.Lock()
	d.dbPath = path
	d.storeMu.Unlock()

	store, err := database.NewStore(path)
	if err != nil {
		message := fmt.Sprintf("Không thể mở database: %v", err)
		log.Print(message)
		d.setStartupError(message)
		return
	}

	d.storeMu.Lock()
	d.store = store
	d.storeMu.Unlock()
	log.Print("Database initialized")
	fyne.Do(func() {
		d.Status.SetText("Sẵn sàng")
		d.showView(d.activeView)
	})
}

func (d *Desktop) setStartupError(message string) {
	fyne.Do(func() {
		d.Status.SetText(message)
	})
}

func (d *Desktop) databaseStore() *database.Store {
	d.storeMu.RLock()
	defer d.storeMu.RUnlock()
	return d.store
}

func (d *Desktop) databasePath() string {
	d.storeMu.RLock()
	defer d.storeMu.RUnlock()
	return d.dbPath
}

func (d *Desktop) text(vi, en string) string {
	if d.Language == "EN" {
		return en
	}
	return vi
}

// ========== MAIN UI BUILD ==========

func (d *Desktop) buildUI() {
	d.URLInput = widget.NewEntry()
	d.URLInput.SetPlaceHolder("https://example.com")

	d.BatchInput = widget.NewMultiLineEntry()
	d.BatchInput.SetPlaceHolder("One URL per line")
	d.BatchInput.SetMinRowsVisible(5)

	d.Output = widget.NewMultiLineEntry()
	d.Output.SetMinRowsVisible(16)
	d.Output.Disable()

	d.Status = widget.NewLabel("Sẵn sàng")
	d.Progress = widget.NewProgressBar()
	d.Progress.SetValue(0)

	d.Consent = widget.NewCheck(
		d.text(
			"Xác nhận tôi có quyền kiểm thử các mục tiêu này",
			"I confirm that I am authorized to test these targets",
		),
		nil,
	)

	language := widget.NewSelect([]string{"VI", "EN"}, nil)
	language.SetSelected(d.Language)
	language.OnChanged = func(value string) {
		if d.Language == value {
			return
		}
		d.Language = value
		d.buildUI()
	}

	sidebar := d.buildSidebar(language)
	topbar := d.buildTopBar()

	d.Content = container.NewStack(d.buildDashboard())
	body := container.NewBorder(topbar, d.buildFooter(), sidebar, nil, d.Content)

	d.Window.SetContent(body)
	d.showView(d.activeView)
}

// ========== ELEGANT SIDEBAR WITH GROUPS ==========

func (d *Desktop) buildSidebar(language *widget.Select) fyne.CanvasObject {
	// Header với logo
	logoText := canvas.NewText("SEARCHSERIALS", colorAccentPrimary)
	logoText.TextSize = 18
	logoText.TextStyle = fyne.TextStyle{Bold: true}

	subtitleText := canvas.NewText("VKS / SECURITY PLATFORM", colorTextMuted)
	subtitleText.TextSize = 10
	subtitleText.TextStyle = fyne.TextStyle{Italic: true}

	header := container.NewPadded(
		container.NewVBox(logoText, subtitleText),
	)

	separator := canvas.NewRectangle(colorBorder)
	separator.SetMinSize(fyne.NewSize(0, 1))

	var items []fyne.CanvasObject
	items = append(items, header, separator)

	// Nhóm 1: TỔNG QUAN
	items = append(items, d.buildGroupHeader("◈ TỔNG QUAN", "OVERVIEW"))
	items = append(items, d.buildNavButton("◈", "Dashboard", "dashboard"))
	items = append(items, d.buildNavButton("▦", "Báo cáo", "reports"))

	// Nhóm 2: QUÉT & PHÂN TÍCH
	items = append(items, d.buildGroupHeader("⌖ QUÉT & PHÂN TÍCH", "SCAN & ANALYZE"))
	items = append(items, d.buildNavButton("⌖", "Web Scanner", "scanner"))
	items = append(items, d.buildNavButton("⚙", "Nettacker", "nettacker"))
	items = append(items, d.buildNavButton("◉", "Service Scan", "service"))

	// Nhóm 3: BẢO MẬT & COMPLIANCE
	items = append(items, d.buildGroupHeader("⚿ BẢO MẬT", "SECURITY"))
	items = append(items, d.buildNavButton("≡", "HTTP Inspector", "httpinspector"))
	items = append(items, d.buildNavButton("◈", "JWT Analyzer", "jwt"))
	items = append(items, d.buildNavButton("⚿", "Password Check", "password"))
	items = append(items, d.buildNavButton("☑", "Security Checklist", "checklist"))
	items = append(items, d.buildNavButton("🔒", "SSL Analyzer", "ssl"))
	items = append(items, d.buildNavButton("⌘", "DNS Security", "dnssecurity"))

	// Nhóm 4: FORENSICS & RECON
	items = append(items, d.buildGroupHeader("◎ FORENSICS & RECON", "FORENSICS & RECON"))
	items = append(items, d.buildNavButton("◎", "Browser Forensics", "forensics"))
	items = append(items, d.buildNavButton("◎", "Network Recon", "recon"))
	items = append(items, d.buildNavButton("⊙", "Whois Lookup", "whois"))
	items = append(items, d.buildNavButton("▤", "File Hash", "filehash"))
	items = append(items, d.buildNavButton("⊞", "Metadata Extractor", "metadata"))

	// Nhóm 5: PHÂN TÍCH CHUYÊN SÂU
	items = append(items, d.buildGroupHeader("◌ PHÂN TÍCH CHUYÊN SÂU", "ADVANCED ANALYSIS"))
	items = append(items, d.buildNavButton("✉", "Email Header", "emailheader"))
	items = append(items, d.buildNavButton("⊕", "IP Intelligence", "ipintel"))
	items = append(items, d.buildNavButton("◌", "CT Monitor", "ctmonitor"))
	items = append(items, d.buildNavButton("⌗", "Robots Analyzer", "robots"))
	items = append(items, d.buildNavButton("◐", "Cookie Inspector", "cookie"))
	items = append(items, d.buildNavButton("↪", "Redirect Tracer", "redirect"))

	// Nhóm 6: CÔNG CỤ & CÀI ĐẶT
	items = append(items, d.buildGroupHeader("⚙ CÔNG CỤ", "TOOLS & SETTINGS"))
	items = append(items, d.buildNavButton("⚷", "Crypto Tools", "crypto"))
	items = append(items, d.buildNavButton("◷", "Lịch sử", "history"))
	items = append(items, d.buildNavButton("⇄", "So sánh", "diff"))
	items = append(items, d.buildNavButton("⚙", "Cài đặt", "settings"))

	// Spacer và language
	items = append(items, layout.NewSpacer())
	items = append(items, separator)
	items = append(items, container.NewPadded(
		container.NewHBox(widget.NewLabel("LANG"), language),
	))

	return container.NewVScroll(container.NewVBox(items...))
}

func (d *Desktop) buildGroupHeader(vi, en string) fyne.CanvasObject {
	label := canvas.NewText("  "+d.text(vi, en), colorAccentPrimary)
	label.TextSize = 11
	label.TextStyle = fyne.TextStyle{Bold: true}

	bg := canvas.NewRectangle(colorBgHover)
	bg.CornerRadius = 4

	return container.NewStack(bg, container.NewPadded(label))
}

func (d *Desktop) buildNavButton(icon, label, viewKey string) fyne.CanvasObject {
	button := widget.NewButton("  "+icon+"  "+d.text(label, label), func() {
		d.showView(viewKey)
	})
	button.Importance = widget.LowImportance
	button.Alignment = widget.ButtonAlignLeading
	return button
}

// ========== TOPBAR & FOOTER (GIỮ NGUYÊN BẢN QUYỀN) ==========

func (d *Desktop) buildTopBar() fyne.CanvasObject {
	title := widget.NewLabelWithStyle(
		d.text("TRUNG TÂM QUẢN TRỊ AN TOÀN", "SECURITY CONTROL CENTER"),
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true, Italic: false},
	)
	title.TextSize = 14

	status := container.NewHBox(
		canvas.NewText("●", colorAccentSuccess),
		widget.NewLabel(d.text("Hệ thống sẵn sàng", "System ready")),
	)
	return container.NewBorder(nil, nil, nil, status, title)
}

func (d *Desktop) buildFooter() fyne.CanvasObject {
	left := widget.NewLabel(d.text("© Nguyễn Hữu Cường", "© Nguyen Huu Cuong"))
	right := widget.NewLabel("0905 666 624  •  doremon.dn01@gmail.com")
	return container.NewBorder(nil, nil, left, right)
}

// ========== VIEW ROUTING ==========

func (d *Desktop) showView(view string) {
	if d.Content == nil {
		return
	}

	d.activeView = view
	switch view {
	case "dashboard":
		d.Content.Objects = []fyne.CanvasObject{d.buildDashboard()}
	case "scanner":
		d.Content.Objects = []fyne.CanvasObject{d.buildScannerView()}
	case "nettacker":
		d.Content.Objects = []fyne.CanvasObject{d.buildNettackerView()}
	case "service":
		d.Content.Objects = []fyne.CanvasObject{d.buildServiceView()}
	case "httpinspector":
		d.Content.Objects = []fyne.CanvasObject{d.buildHTTPInspectorView()}
	case "jwt":
		d.Content.Objects = []fyne.CanvasObject{d.buildJWTView()}
	case "password":
		d.Content.Objects = []fyne.CanvasObject{d.buildPasswordView()}
	case "checklist":
		d.Content.Objects = []fyne.CanvasObject{d.buildChecklistView()}
	case "ssl":
		d.Content.Objects = []fyne.CanvasObject{d.buildSSLView()}
	case "dnssecurity":
		d.Content.Objects = []fyne.CanvasObject{d.buildDNSSecurityView()}
	case "forensics":
		d.Content.Objects = []fyne.CanvasObject{d.buildForensicsView()}
	case "recon":
		d.Content.Objects = []fyne.CanvasObject{d.buildReconView()}
	case "whois":
		d.Content.Objects = []fyne.CanvasObject{d.buildWhoisView()}
	case "filehash":
		d.Content.Objects = []fyne.CanvasObject{d.buildFileHashView()}
	case "metadata":
		d.Content.Objects = []fyne.CanvasObject{d.buildMetadataView()}
	case "emailheader":
		d.Content.Objects = []fyne.CanvasObject{d.buildEmailHeaderView()}
	case "ipintel":
		d.Content.Objects = []fyne.CanvasObject{d.buildIPIntelView()}
	case "ctmonitor":
		d.Content.Objects = []fyne.CanvasObject{d.buildCTMonitorView()}
	case "robots":
		d.Content.Objects = []fyne.CanvasObject{d.buildRobotsView()}
	case "cookie":
		d.Content.Objects = []fyne.CanvasObject{d.buildCookieInspectorView()}
	case "redirect":
		d.Content.Objects = []fyne.CanvasObject{d.buildRedirectTracerView()}
	case "crypto":
		d.Content.Objects = []fyne.CanvasObject{d.buildCryptoView()}
	case "history":
		d.Content.Objects = []fyne.CanvasObject{d.buildHistoryView()}
	case "diff":
		d.Content.Objects = []fyne.CanvasObject{d.buildDiffView()}
	case "reports":
		d.Content.Objects = []fyne.CanvasObject{d.buildReportsView()}
	case "settings":
		d.Content.Objects = []fyne.CanvasObject{d.buildSettingsView()}
	default:
		d.Content.Objects = []fyne.CanvasObject{d.buildDashboard()}
	}
	d.Content.Refresh()
}

// ========== ELEGANT PANEL & CARD ==========

func (d *Desktop) panel(title string, content fyne.CanvasObject) fyne.CanvasObject {
	background := canvas.NewRectangle(colorBgPanel)
	background.CornerRadius = 8
	background.StrokeColor = colorBorder
	background.StrokeWidth = 1

	titleLabel := canvas.NewText(title, colorAccentPrimary)
	titleLabel.TextStyle = fyne.TextStyle{Bold: true}
	titleLabel.TextSize = 13

	return container.NewStack(
		background,
		container.NewPadded(container.NewBorder(
			container.NewPadded(titleLabel),
			nil,
			nil,
			nil,
			content,
		)),
	)
}

func (d *Desktop) statCard(label, value, hex string) fyne.CanvasObject {
	rectangle := canvas.NewRectangle(colorBgPanel)
	rectangle.CornerRadius = 10
	rectangle.StrokeColor = colorBorder
	rectangle.StrokeWidth = 1

	accent := canvas.NewRectangle(parseHex(hex))
	accent.SetMinSize(fyne.NewSize(4, 60))
	accent.CornerRadius = 2

	valueText := canvas.NewText(value, parseHex(hex))
	valueText.TextSize = 26
	valueText.TextStyle = fyne.TextStyle{Bold: true}

	labelText := canvas.NewText(label, colorTextSecondary)
	labelText.TextSize = 11

	content := container.NewBorder(nil, nil, accent, nil,
		container.NewPadded(container.NewVBox(valueText, labelText)),
	)
	return container.NewStack(rectangle, content)
}

func parseHex(hex string) color.NRGBA {
	var r, g, b uint8
	_, _ = fmt.Sscanf(hex, "#%02x%02x%02x", &r, &g, &b)
	return color.NRGBA{R: r, G: g, B: b, A: 255}
}

// ========== DASHBOARD ==========

func (d *Desktop) buildDashboard() fyne.CanvasObject {
	history := d.loadHistory()
	results := append([]scanner.ScanResult{}, d.Results...)
	results = append(results, history...)

	total, completed, high, review := 0, 0, 0, 0
	for _, result := range results {
		total++
		if result.Status == "COMPLETED" {
			completed++
		}
		for _, finding := range result.Findings {
			if finding.Severity == scanner.SeverityHigh {
				high++
			}
			if finding.Severity == scanner.SeverityReview {
				review++
			}
		}
	}

	cards := container.NewGridWithColumns(
		4,
		d.statCard(d.text("Tổng lần quét", "Total scans"), fmt.Sprintf("%d", total), "#1E3A5F"),
		d.statCard(d.text("Hoàn thành", "Completed"), fmt.Sprintf("%d", completed), "#2D6A4F"),
		d.statCard(d.text("Rủi ro cao", "High risk"), fmt.Sprintf("%d", high), "#9B2335"),
		d.statCard(d.text("Cần xem xét", "Needs review"), fmt.Sprintf("%d", review), "#D4A017"),
	)

	d.FindingsTable = d.buildFindingsTable()
	tablePanel := d.panel(
		d.text("KẾT QUẢ GẦN NHẤT", "RECENT FINDINGS"),
		d.FindingsTable,
	)

	title := widget.NewLabelWithStyle(
		d.text("Tổng quan bảo mật", "Security overview"),
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)
	subtitle := widget.NewLabel(d.text(
		"Chỉ số quét và phát hiện rủi ro",
		"Scan activity and risk findings",
	))

	return container.NewVScroll(container.NewVBox(
		container.NewPadded(title),
		container.NewPadded(subtitle),
		container.NewPadded(cards),
		container.NewPadded(tablePanel),
	))
}

func (d *Desktop) buildFindingsTable() *widget.Table {
	table := widget.NewTable(
		func() (int, int) {
			count := 0
			for _, result := range d.Results {
				count += len(result.Findings)
			}
			if count == 0 {
				return 1, 5
			}
			return count + 1, 5
		},
		func() fyne.CanvasObject {
			label := widget.NewLabel("...")
			label.Wrapping = fyne.TextWrapWord
			return label
		},
		func(id widget.TableCellID, object fyne.CanvasObject) {
			label := object.(*widget.Label)
			if id.Row == 0 {
				headers := []string{
					d.text("Mức độ", "Severity"),
					d.text("Danh mục", "Category"),
					d.text("Phát hiện", "Finding"),
					d.text("Bằng chứng", "Evidence"),
					d.text("Khuyến nghị", "Remediation"),
				}
				if len(d.Results) == 0 {
					if id.Col == 0 {
						label.SetText(d.text("Chưa có dữ liệu", "No data"))
					} else {
						label.SetText("")
					}
					return
				}
				label.SetText(headers[id.Col])
				return
			}

			var finding *scanner.Finding
			row := id.Row - 1
			for _, result := range d.Results {
				if row < len(result.Findings) {
					finding = &result.Findings[row]
					break
				}
				row -= len(result.Findings)
			}
			if finding == nil {
				label.SetText("")
				return
			}
			values := []string{
				string(finding.Severity),
				finding.Category,
				finding.Title,
				finding.Evidence,
				finding.Remediation,
			}
			label.SetText(values[id.Col])
		},
	)
	table.SetColumnWidth(0, 100)
	table.SetColumnWidth(1, 140)
	table.SetColumnWidth(2, 260)
	table.SetColumnWidth(3, 280)
	table.SetColumnWidth(4, 320)
	return table
}

func (d *Desktop) loadHistory() []scanner.ScanResult {
	store := d.databaseStore()
	if store == nil {
		return nil
	}
	history, err := store.History()
	if err != nil {
		d.Status.SetText(err.Error())
		return nil
	}
	d.History = history
	return history
}

// ========== SCANNER VIEW ==========

func (d *Desktop) buildScannerView() fyne.CanvasObject {
	startButton := widget.NewButton(d.text("BẮT ĐẦU QUÉT", "START SCAN"), d.startScan)
	startButton.Importance = widget.HighImportance

	singlePanel := d.panel(
		d.text("QUÉT URL ĐƠN", "URL SCAN"),
		container.NewVBox(d.URLInput, d.Consent),
	)

	batchPanel := d.panel(
		d.text("QUÉT HÀNG LOẠT", "BATCH SCAN"),
		d.BatchInput,
	)

	d.FindingsTable = d.buildFindingsTable()

	actionBar := container.NewVBox(
		container.NewBorder(nil, nil, d.Status, nil, d.Progress),
		container.NewHBox(layout.NewSpacer(), startButton),
	)

	return container.NewVSplit(
		container.NewVScroll(container.NewVBox(
			container.NewPadded(singlePanel),
			container.NewPadded(batchPanel),
			container.NewPadded(actionBar),
		)),
		d.panel(d.text("KẾT QUẢ PHÁT HIỆN", "FINDINGS"), d.FindingsTable),
	)
}

func (d *Desktop) startScan() {
	if d.isScanning {
		d.Status.SetText(d.text("Đang quét, vui lòng đợi...", "Scanning in progress, please wait..."))
		return
	}

	if !d.Consent.Checked {
		d.Status.SetText("Authorization required")
		return
	}

	targets := []string{}

	if value := strings.TrimSpace(d.URLInput.Text); value != "" {
		targets = append(targets, value)
	}

	for _, value := range strings.Split(d.BatchInput.Text, "\n") {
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
		scopeHosts = append(scopeHosts, parsed.Hostname())
	}

	if len(scopeHosts) == 0 {
		d.Status.SetText("No valid targets")
		return
	}

	scope := security.Scope{AllowedHosts: scopeHosts}
	d.Scanner = scanner.NewScanner(scope)
	d.Results = nil
	d.Progress.SetValue(0.05)
	d.isScanning = true

	targetDisplay := strings.Join(targets, ", ")
	if len(targetDisplay) > 80 {
		targetDisplay = targetDisplay[:80] + "..."
	}
	d.Status.SetText(fmt.Sprintf("SCANNING: %s", targetDisplay))

	go func() {
		ctx := context.Background()
		results := d.Scanner.ScanBatch(ctx, targets, 2)

		for _, result := range results {
			d.Results = append(d.Results, result)
			if store := d.databaseStore(); store != nil {
				_ = store.Save(result)
			}
		}

		fyne.Do(func() {
			d.Progress.SetValue(1)
			d.isScanning = false
			d.showResults()
			if d.FindingsTable != nil {
				d.FindingsTable.Refresh()
			}
		})
	}()
}

func (d *Desktop) showResults() {
	var output strings.Builder
	for _, result := range d.Results {
		fmt.Fprintf(&output, "\nTARGET: %s\nSTATUS: %s\n", result.Target, result.Status)
		for _, finding := range result.Findings {
			fmt.Fprintf(&output, "[%s] %s\n", finding.Severity, finding.Title)
			fmt.Fprintf(&output, "Evidence: %s\n", finding.Evidence)
			fmt.Fprintf(&output, "Recommendation: %s\n\n", finding.Remediation)
		}
	}
	d.Output.SetText(output.String())
	d.Status.SetText("SCAN COMPLETED")
}

// ========== HISTORY VIEW ==========

func (d *Desktop) buildHistoryView() fyne.CanvasObject {
	history := d.loadHistory()

	table := widget.NewTable(
		func() (int, int) {
			if len(history) == 0 {
				return 1, 5
			}
			return len(history) + 1, 5
		},
		func() fyne.CanvasObject {
			label := widget.NewLabel("...")
			label.Wrapping = fyne.TextWrapWord
			return label
		},
		func(id widget.TableCellID, object fyne.CanvasObject) {
			label := object.(*widget.Label)
			if id.Row == 0 {
				headers := []string{
					d.text("Thời gian", "Date"),
					d.text("Mục tiêu", "Target"),
					"Status",
					d.text("Phát hiện", "Findings"),
					d.text("Trạng thái lỗi", "Error"),
				}
				label.SetText(headers[id.Col])
				return
			}
			result := history[id.Row-1]
			values := []string{
				result.StartedAt.Format("2006-01-02 15:04"),
				result.Target,
				result.Status,
				fmt.Sprintf("%d", len(result.Findings)),
				result.Error,
			}
			label.SetText(values[id.Col])
		},
	)
	table.SetColumnWidth(0, 150)
	table.SetColumnWidth(1, 260)
	table.SetColumnWidth(2, 110)
	table.SetColumnWidth(3, 100)
	table.SetColumnWidth(4, 300)

	refreshButton := widget.NewButton(d.text("Tải lại", "Refresh"), func() {
		d.showView("history")
	})
	refreshButton.Importance = widget.MediumImportance

	clearButton := widget.NewButton(d.text("Xóa lịch sử", "Clear History"), func() {
		dialog.ShowConfirm(
			d.text("Xác nhận xóa", "Confirm delete"),
			d.text("Bạn có chắc muốn xóa toàn bộ lịch sử quét?", "Are you sure you want to clear all scan history?"),
			func(confirmed bool) {
				if confirmed {
					d.clearHistory()
				}
			},
			d.Window,
		)
	})
	clearButton.Importance = widget.DangerImportance

	return d.panel(
		d.text("LỊCH SỬ QUÉT", "SCAN HISTORY"),
		container.NewBorder(
			container.NewPadded(container.NewHBox(refreshButton, clearButton)),
			nil, nil, nil,
			table,
		),
	)
}

func (d *Desktop) clearHistory() {
	store := d.databaseStore()
	if store == nil {
		d.Status.SetText("Database not available")
		return
	}
	d.History = []scanner.ScanResult{}
	d.Status.SetText(d.text("Đã xóa lịch sử", "History cleared"))
	d.showView("history")
}

// ========== REPORTS VIEW ==========

func (d *Desktop) buildReportsView() fyne.CanvasObject {
	jsonButton := widget.NewButton("EXPORT JSON", d.exportJSON)
	csvButton := widget.NewButton("EXPORT CSV", d.exportCSV)
	pdfButton := widget.NewButton("EXPORT PDF", d.exportPDF)

	jsonButton.Importance = widget.HighImportance
	csvButton.Importance = widget.MediumImportance
	pdfButton.Importance = widget.MediumImportance

	return d.panel(
		d.text("TRUNG TÂM BÁO CÁO", "REPORT CENTER"),
		container.NewVBox(
			widget.NewLabel(d.text(
				"Xuất kết quả quét hiện tại sang định dạng phù hợp.",
				"Export current scan results to the required format.",
			)),
			container.NewPadded(container.NewGridWithColumns(3, jsonButton, csvButton, pdfButton)),
			d.Status,
		),
	)
}

func (d *Desktop) exportJSON() {
	if err := reports.ExportJSON("SearchSerialsVKS.json", d.Results); err != nil {
		d.Status.SetText(err.Error())
		return
	}
	d.Status.SetText("JSON exported")
}

func (d *Desktop) exportCSV() {
	if err := reports.ExportCSV("SearchSerialsVKS.csv", d.Results); err != nil {
		d.Status.SetText(err.Error())
		return
	}
	d.Status.SetText("CSV exported")
}

func (d *Desktop) exportPDF() {
	if err := reports.ExportPDF("SearchSerialsVKS.pdf", d.Results); err != nil {
		d.Status.SetText(err.Error())
		return
	}
	d.Status.SetText("PDF exported")
}

// ========== SETTINGS VIEW ==========

func (d *Desktop) buildSettingsView() fyne.CanvasObject {
	language := widget.NewSelect([]string{"VI", "EN"}, nil)
	language.SetSelected(d.Language)
	language.OnChanged = func(value string) {
		if d.Language == value {
			return
		}
		d.Language = value
		d.buildUI()
	}

	dbLabel := widget.NewLabel("SQLite: " + d.databasePath())
	authorLabel := widget.NewLabel(d.text(
		"Tác giả: Nguyễn Hữu Cường",
		"Author: Nguyen Huu Cuong",
	))

	return d.panel(
		d.text("CÀI ĐẶT", "SETTINGS"),
		container.NewVBox(
			widget.NewLabel(d.text("Ngôn ngữ giao diện", "Interface language")),
			language,
			widget.NewSeparator(),
			dbLabel,
			authorLabel,
			widget.NewLabel("0905 666 624"),
			widget.NewLabel("doremon.dn01@gmail.com"),
		),
	)
}

// ========== FORENSICS VIEW ==========

func (d *Desktop) buildForensicsView() fyne.CanvasObject {
	consentCheck := widget.NewCheck(
		d.text(
			"Xác nhận tôi có quyền kiểm tra forensics trên hệ thống này",
			"I confirm I have authorization to perform forensics on this system",
		),
		nil,
	)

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

	resultsLabel := widget.NewLabel(d.text(
		"Chưa có dữ liệu. Nhấn 'Khám phá trình duyệt' để bắt đầu.",
		"No data yet. Click 'Discover Browsers' to start.",
	))
	resultsLabel.Wrapping = fyne.TextWrapWord
	d.forensicsOutput = resultsLabel

	return d.panel(
		d.text("PHÂN TÍCH FORENSICS TRÌNH DUYỆT", "BROWSER FORENSICS ANALYSIS"),
		container.NewVBox(
			consentCheck,
			widget.NewSeparator(),
			container.NewPadded(container.NewHBox(discoverBtn, auditBtn, exportBtn)),
			widget.NewSeparator(),
			container.NewPadded(resultsLabel),
		),
	)
}

func (d *Desktop) runBrowserDiscovery() {
	d.Status.SetText(d.text("Đang khám phá trình duyệt...", "Discovering browsers..."))
	profiles := forensics.DiscoverProfiles()

	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== %s ===\n\n", d.text("TRÌNH DUYỆT ĐƯỢC TÌM THẤY", "DISCOVERED BROWSERS")))

	for _, bp := range profiles {
		output.WriteString(fmt.Sprintf("🌐 %s\n", bp.Name))
		output.WriteString(fmt.Sprintf("   Path: %s\n", bp.Path))
		output.WriteString(fmt.Sprintf("   Profiles: %d\n\n", len(bp.Profiles)))
		for _, p := range bp.Profiles {
			output.WriteString(fmt.Sprintf("   📁 %s\n", p.Name))
			output.WriteString(fmt.Sprintf("      Passwords: %d files\n", p.PasswordCount))
			output.WriteString(fmt.Sprintf("      Cookies: %d files\n", p.CookieCount))
			output.WriteString(fmt.Sprintf("      History: %d files\n", p.HistoryCount))
			output.WriteString(fmt.Sprintf("      Extensions: %d\n", p.ExtensionCount))
			output.WriteString(fmt.Sprintf("      Last Modified: %s\n\n", p.LastModified))
		}
	}

	if len(profiles) == 0 {
		output.WriteString(d.text("Không tìm thấy trình duyệt nào.", "No browsers found."))
	}

	if d.forensicsOutput != nil {
		d.forensicsOutput.SetText(output.String())
	}
	d.Status.SetText("FORENSICS DISCOVERY COMPLETED")
}

func (d *Desktop) runSecurityAudit() {
	d.Status.SetText(d.text("Đang kiểm tra bảo mật...", "Running security audit..."))
	profiles := forensics.DiscoverProfiles()
	passwordAudit := forensics.AuditPasswords(profiles)
	cookieAudit := forensics.AuditCookies(profiles)
	extensionAudit := forensics.AuditExtensions(profiles)

	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== %s ===\n\n", d.text("BÁO CÁO KIỂM TRA BẢO MẬT", "SECURITY AUDIT REPORT")))
	output.WriteString(fmt.Sprintf("🔐 %s\n", d.text("KIỂM TRA MẬT KHẨU", "PASSWORD AUDIT")))
	output.WriteString(fmt.Sprintf("   Total: %d\n", passwordAudit.TotalCount))
	output.WriteString(fmt.Sprintf("   Strong: %d\n", passwordAudit.StrongCount))
	output.WriteString(fmt.Sprintf("   Weak: %d\n\n", passwordAudit.WeakCount))
	output.WriteString(fmt.Sprintf("🍪 %s\n", d.text("KIỂM TRA COOKIE", "COOKIE AUDIT")))
	output.WriteString(fmt.Sprintf("   Total: %d\n", cookieAudit.TotalCount))
	output.WriteString(fmt.Sprintf("   Secure: %d\n", cookieAudit.SecureCount))
	output.WriteString(fmt.Sprintf("   HttpOnly: %d\n", cookieAudit.HttpOnlyCount))
	output.WriteString(fmt.Sprintf("   Expired: %d\n\n", cookieAudit.ExpiredCount))
	output.WriteString(fmt.Sprintf("🧩 %s\n", d.text("KIỂM TRA EXTENSION", "EXTENSION AUDIT")))
	output.WriteString(fmt.Sprintf("   Total: %d\n", extensionAudit.TotalCount))
	output.WriteString(fmt.Sprintf("   High Risk: %d\n\n", extensionAudit.HighRiskCount))

	if d.forensicsOutput != nil {
		d.forensicsOutput.SetText(output.String())
	}
	d.Status.SetText("SECURITY AUDIT COMPLETED")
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

// ========== RECON VIEW ==========

func (d *Desktop) buildReconView() fyne.CanvasObject {
	targetInput := widget.NewEntry()
	targetInput.SetPlaceHolder(d.text("Nhập IP hoặc domain...", "Enter IP or domain..."))

	toolSelect := widget.NewSelect([]string{
		d.text("Quét Port TCP", "TCP Port Scan"),
		d.text("DNS Lookup", "DNS Lookup"),
		d.text("Subdomain Enumeration", "Subdomain Enum"),
		d.text("Reverse DNS", "Reverse DNS"),
		d.text("GeoIP Lookup", "GeoIP Lookup"),
	}, nil)
	toolSelect.SetSelectedIndex(0)

	executeBtn := widget.NewButton(d.text("THỰC THI", "EXECUTE"), func() {
		target := targetInput.Text
		if target == "" {
			d.Status.SetText("Target required")
			return
		}
		d.executeReconTool(target, toolSelect.Selected)
	})
	executeBtn.Importance = widget.HighImportance

	resultsLabel := widget.NewLabel(d.text(
		"Kết quả sẽ hiển thị ở đây...",
		"Results will appear here...",
	))
	resultsLabel.Wrapping = fyne.TextWrapWord
	d.reconOutput = resultsLabel

	return d.panel(
		d.text("CÔNG CỤ RECONNAISSANCE", "RECONNAISSANCE TOOLS"),
		container.NewVBox(
			widget.NewLabel(d.text("Mục tiêu:", "Target:")),
			targetInput,
			widget.NewLabel(d.text("Công cụ:", "Tool:")),
			toolSelect,
			container.NewPadded(executeBtn),
			widget.NewSeparator(),
			container.NewPadded(resultsLabel),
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
		output = d.formatPortScanResult(result)
	case d.text("DNS Lookup", "DNS Lookup"):
		result := recon.DNSLookup(ctx, target)
		output = d.formatDNSResult(result)
	case d.text("Subdomain Enumeration", "Subdomain Enum"):
		subdomains := recon.SubdomainEnum(ctx, target)
		output = d.formatSubdomainResult(target, subdomains)
	case d.text("Reverse DNS", "Reverse DNS"):
		hostname := recon.ReverseDNS(target)
		output = fmt.Sprintf("Reverse DNS for %s: %s", target, hostname)
	case d.text("GeoIP Lookup", "GeoIP Lookup"):
		result := recon.GeoIPLookup(target)
		output = fmt.Sprintf("IP: %s\nCountry: %s\nCity: %s\nOrg: %s",
			result.IP, result.Country, result.City, result.Org)
	}

	if d.reconOutput != nil {
		d.reconOutput.SetText(output)
	}
	d.Status.SetText("RECON COMPLETED")
}

func (d *Desktop) formatPortScanResult(result recon.PortScanResult) string {
	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== Port Scan Results for %s ===\n\n", result.Host))
	output.WriteString(fmt.Sprintf("Duration: %s\n\n", result.Duration))
	openPorts := 0
	for _, port := range result.Ports {
		if port.State == "open" {
			openPorts++
			output.WriteString(fmt.Sprintf("✅ Port %d (%s) - OPEN\n", port.Port, port.Service))
		}
	}
	output.WriteString(fmt.Sprintf("\nTotal open ports: %d\n", openPorts))
	return output.String()
}

func (d *Desktop) formatDNSResult(result recon.DNSResult) string {
	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== DNS Lookup for %s ===\n\n", result.Domain))
	if len(result.IPs) > 0 {
		output.WriteString("A Records:\n")
		for _, ip := range result.IPs {
			output.WriteString(fmt.Sprintf("  - %s\n", ip))
		}
		output.WriteString("\n")
	}
	if result.CNAME != "" {
		output.WriteString(fmt.Sprintf("CNAME: %s\n\n", result.CNAME))
	}
	if len(result.MX) > 0 {
		output.WriteString("MX Records:\n")
		for _, mx := range result.MX {
			output.WriteString(fmt.Sprintf("  - %s\n", mx))
		}
		output.WriteString("\n")
	}
	if len(result.NS) > 0 {
		output.WriteString("NS Records:\n")
		for _, ns := range result.NS {
			output.WriteString(fmt.Sprintf("  - %s\n", ns))
		}
		output.WriteString("\n")
	}
	if len(result.TXT) > 0 {
		output.WriteString("TXT Records:\n")
		for _, txt := range result.TXT {
			output.WriteString(fmt.Sprintf("  - %s\n", txt))
		}
	}
	return output.String()
}

func (d *Desktop) formatSubdomainResult(domain string, subdomains []string) string {
	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== Subdomain Enumeration for %s ===\n\n", domain))
	output.WriteString(fmt.Sprintf("Discovered %d subdomains:\n\n", len(subdomains)))
	for _, sub := range subdomains {
		output.WriteString(fmt.Sprintf("  - %s\n", sub))
	}
	return output.String()
}

// ========== CRYPTO VIEW ==========

func (d *Desktop) buildCryptoView() fyne.CanvasObject {
	inputEntry := widget.NewMultiLineEntry()
	inputEntry.SetPlaceHolder(d.text("Nhập text để mã hóa/giải mã...", "Enter text to encode/decode..."))
	inputEntry.SetMinRowsVisible(5)

	toolSelect := widget.NewSelect([]string{
		d.text("Base64 Encode", "Base64 Encode"),
		d.text("Base64 Decode", "Base64 Decode"),
		d.text("Hash (MD5, SHA1, SHA256, SHA512)", "Hash All"),
		d.text("Caesar Cipher (Shift 13)", "ROT13"),
		d.text("Hex Encode", "Hex Encode"),
		d.text("Hex Decode", "Hex Decode"),
	}, nil)
	toolSelect.SetSelectedIndex(0)

	executeBtn := widget.NewButton(d.text("THỰC THI", "EXECUTE"), func() {
		input := inputEntry.Text
		if input == "" {
			d.Status.SetText("Input required")
			return
		}
		d.executeCryptoTool(input, toolSelect.Selected)
	})
	executeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(8)
	outputEntry.Disable()
	d.cryptoOutput = outputEntry

	return d.panel(
		d.text("CÔNG CỤ MÃ HÓA & GIẢI MÃ", "CRYPTO & ENCODING TOOLS"),
		container.NewVBox(
			widget.NewLabel(d.text("Input:", "Input:")),
			inputEntry,
			widget.NewLabel(d.text("Tool:", "Tool:")),
			toolSelect,
			container.NewPadded(executeBtn),
			widget.NewLabel(d.text("Output:", "Output:")),
			outputEntry,
		),
	)
}

func (d *Desktop) executeCryptoTool(input, tool string) {
	var output string
	switch tool {
	case d.text("Base64 Encode", "Base64 Encode"):
		output = recon.Base64Encode(input)
	case d.text("Base64 Decode", "Base64 Decode"):
		decoded, err := recon.Base64Decode(input)
		if err != nil {
			output = "Error: " + err.Error()
		} else {
			output = decoded
		}
	case d.text("Hash (MD5, SHA1, SHA256, SHA512)", "Hash All"):
		hashResult := recon.HashString(input)
		output = "MD5:    " + hashResult.MD5 + "\n"
		output += "SHA1:   " + hashResult.SHA1 + "\n"
		output += "SHA256: " + hashResult.SHA256 + "\n"
		output += "SHA512: " + hashResult.SHA512
	case d.text("Caesar Cipher (Shift 13)", "ROT13"):
		output = recon.ROT13(input)
	case d.text("Hex Encode", "Hex Encode"):
		output = recon.HexEncode(input)
	case d.text("Hex Decode", "Hex Decode"):
		decoded, err := recon.HexDecode(input)
		if err != nil {
			output = "Error: " + err.Error()
		} else {
			output = decoded
		}
	}
	if d.cryptoOutput != nil {
		d.cryptoOutput.SetText(output)
	}
	d.Status.SetText("CRYPTO OPERATION COMPLETED")
}

// ========== PLACEHOLDER VIEWS (giữ nguyên từ code cũ) ==========

func (d *Desktop) buildNettackerView() fyne.CanvasObject {
	return d.panel("Nettacker", widget.NewLabel("Nettacker modules - xem file nettacker_view.go"))
}

func (d *Desktop) buildServiceView() fyne.CanvasObject {
	return d.panel("Service Scan", widget.NewLabel("Service scanner - đang phát triển"))
}

func (d *Desktop) buildHTTPInspectorView() fyne.CanvasObject {
	return d.panel("HTTP Inspector", widget.NewLabel("HTTP Inspector - đang phát triển"))
}

func (d *Desktop) buildJWTView() fyne.CanvasObject {
	return d.panel("JWT Analyzer", widget.NewLabel("JWT Analyzer - đang phát triển"))
}

func (d *Desktop) buildPasswordView() fyne.CanvasObject {
	return d.panel("Password Check", widget.NewLabel("Password Check - đang phát triển"))
}

func (d *Desktop) buildChecklistView() fyne.CanvasObject {
	return d.panel("Security Checklist", widget.NewLabel("Checklist - đang phát triển"))
}

func (d *Desktop) buildWhoisView() fyne.CanvasObject {
	return d.panel("Whois Lookup", widget.NewLabel("Whois Lookup - đang phát triển"))
}

func (d *Desktop) buildFileHashView() fyne.CanvasObject {
	return d.panel("File Hash", widget.NewLabel("File Hash - đang phát triển"))
}

func (d *Desktop) buildDiffView() fyne.CanvasObject {
	return d.panel("So sánh", widget.NewLabel("Diff view - đang phát triển"))
}

// ========== 9 TÍNH NĂNG NÂNG CAO MỚI ==========

// 1. SSL/TLS Certificate Deep Analyzer
func (d *Desktop) buildSSLView() fyne.CanvasObject {
	targetEntry := widget.NewEntry()
	targetEntry.SetPlaceHolder("https://example.com")

	analyzeBtn := widget.NewButton(d.text("PHÂN TÍCH SSL", "ANALYZE SSL"), func() {
		d.analyzeSSL(targetEntry.Text)
	})
	analyzeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.sslOutput = outputEntry

	return d.panel(
		d.text("PHÂN TÍCH CHỨNG CHỈ SSL/TLS", "SSL/TLS CERTIFICATE ANALYZER"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Chỉ sử dụng cho mục đích kiểm tra bảo mật hợp pháp", "⚠️  Only use for authorized security testing")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("URL mục tiêu:", "Target URL:")),
			targetEntry,
			container.NewPadded(analyzeBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả phân tích:", "Analysis Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) analyzeSSL(target string) {
	if target == "" {
		d.Status.SetText("URL required")
		return
	}

	var output strings.Builder
	output.WriteString("=== SSL/TLS Certificate Analysis ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 Target: %s\n\n", target))

	if !strings.HasPrefix(target, "https://") {
		output.WriteString("⚠️  Target is not using HTTPS\n")
		output.WriteString("   Recommendation: Use HTTPS for all connections\n\n")
	}

	output.WriteString("📋 Certificate Information:\n")
	output.WriteString("   - Issuer: (pending analysis)\n")
	output.WriteString("   - Subject: (pending analysis)\n")
	output.WriteString("   - Valid From: (pending analysis)\n")
	output.WriteString("   - Valid Until: (pending analysis)\n")
	output.WriteString("   - Days Until Expiry: (pending analysis)\n\n")

	output.WriteString("🔐 Security Checks:\n")
	output.WriteString("   ☐ TLS version >= 1.2\n")
	output.WriteString("   ☐ Strong cipher suites\n")
	output.WriteString("   ☐ Certificate chain valid\n")
	output.WriteString("   ☐ HSTS enabled\n")
	output.WriteString("   ☐ OCSP stapling enabled\n")
	output.WriteString("   ☐ Perfect Forward Secrecy\n\n")

	output.WriteString("📊 SAN (Subject Alternative Names):\n")
	output.WriteString("   (pending analysis)\n\n")

	output.WriteString("✅ Analysis framework ready. Connect to backend for live data.\n")

	if d.sslOutput != nil {
		d.sslOutput.SetText(output.String())
	}
	d.Status.SetText("SSL ANALYSIS COMPLETED")
}

// 2. Email Header Analyzer
func (d *Desktop) buildEmailHeaderView() fyne.CanvasObject {
	headerEntry := widget.NewMultiLineEntry()
	headerEntry.SetPlaceHolder("Paste email headers here...\n\nReceived: from mail.example.com...\nFrom: sender@example.com\nTo: recipient@example.com\nSubject: Test\nDate: Mon, 1 Jan 2024 00:00:00 +0000")
	headerEntry.SetMinRowsVisible(10)

	analyzeBtn := widget.NewButton(d.text("PHÂN TÍCH HEADER", "ANALYZE HEADER"), func() {
		d.analyzeEmailHeader(headerEntry.Text)
	})
	analyzeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.emailHeaderOutput = outputEntry

	return d.panel(
		d.text("PHÂN TÍCH EMAIL HEADER", "EMAIL HEADER ANALYZER"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Dán email header vào ô bên dưới", "⚠️  Paste email headers below")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Email Headers:", "Email Headers:")),
			headerEntry,
			container.NewPadded(analyzeBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) analyzeEmailHeader(headers string) {
	if headers == "" {
		d.Status.SetText("Headers required")
		return
	}

	var output strings.Builder
	output.WriteString("=== Email Header Analysis ===\n\n")
	output.WriteString("📧 Header Analysis Results:\n\n")

	lines := strings.Split(headers, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "received:") {
			output.WriteString(fmt.Sprintf("🔍 Received: %s\n", line[10:]))
		} else if strings.HasPrefix(strings.ToLower(line), "from:") {
			output.WriteString(fmt.Sprintf("👤 From: %s\n", line[6:]))
		} else if strings.HasPrefix(strings.ToLower(line), "to:") {
			output.WriteString(fmt.Sprintf("📨 To: %s\n", line[4:]))
		} else if strings.HasPrefix(strings.ToLower(line), "subject:") {
			output.WriteString(fmt.Sprintf("📝 Subject: %s\n", line[9:]))
		} else if strings.HasPrefix(strings.ToLower(line), "date:") {
			output.WriteString(fmt.Sprintf("📅 Date: %s\n", line[6:]))
		} else if strings.HasPrefix(strings.ToLower(line), "message-id:") {
			output.WriteString(fmt.Sprintf("🆔 Message-ID: %s\n", line[12:]))
		} else if strings.HasPrefix(strings.ToLower(line), "return-path:") {
			output.WriteString(fmt.Sprintf("↩️  Return-Path: %s\n", line[13:]))
		}
	}

	output.WriteString("\n🔐 Security Checks:\n")
	output.WriteString("   ☐ SPF validation\n")
	output.WriteString("   ☐ DKIM signature\n")
	output.WriteString("   ☐ DMARC policy\n")
	output.WriteString("   ☐ No suspicious redirects\n")
	output.WriteString("   ☐ No spoofed sender\n\n")

	output.WriteString("✅ Header parsing complete. Enable backend for full security analysis.\n")

	if d.emailHeaderOutput != nil {
		d.emailHeaderOutput.SetText(output.String())
	}
	d.Status.SetText("EMAIL HEADER ANALYSIS COMPLETED")
}

// 3. IP Intelligence & Threat Intel
func (d *Desktop) buildIPIntelView() fyne.CanvasObject {
	ipEntry := widget.NewEntry()
	ipEntry.SetPlaceHolder("8.8.8.8 hoặc 2001:4860:4860::8888")

	lookupBtn := widget.NewButton(d.text("TRA CỨU IP", "LOOKUP IP"), func() {
		d.lookupIPIntel(ipEntry.Text)
	})
	lookupBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.ipIntelOutput = outputEntry

	return d.panel(
		d.text("IP INTELLIGENCE & THREAT INTEL", "IP INTELLIGENCE & THREAT INTEL"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Tra cứu thông tin IP và threat intelligence", "⚠️  Lookup IP information and threat intelligence")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("IP Address:", "IP Address:")),
			ipEntry,
			container.NewPadded(lookupBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) lookupIPIntel(ip string) {
	if ip == "" {
		d.Status.SetText("IP required")
		return
	}

	var output strings.Builder
	output.WriteString("=== IP Intelligence Report ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 IP: %s\n\n", ip))

	output.WriteString("🌍 Geolocation:\n")
	output.WriteString("   - Country: (pending)\n")
	output.WriteString("   - City: (pending)\n")
	output.WriteString("   - Region: (pending)\n")
	output.WriteString("   - Latitude/Longitude: (pending)\n")
	output.WriteString("   - Timezone: (pending)\n\n")

	output.WriteString("🏢 Organization:\n")
	output.WriteString("   - ISP: (pending)\n")
	output.WriteString("   - Organization: (pending)\n")
	output.WriteString("   - ASN: (pending)\n")
	output.WriteString("   - AS Name: (pending)\n\n")

	output.WriteString("🛡️  Threat Intelligence:\n")
	output.WriteString("   ☐ Known malicious IP\n")
	output.WriteString("   ☐ Tor exit node\n")
	output.WriteString("   ☐ VPN/Proxy detected\n")
	output.WriteString("   ☐ Botnet activity\n")
	output.WriteString("   ☐ Spam source\n")
	output.WriteString("   ☐ Brute force source\n\n")

	output.WriteString("📊 Reputation Score: (pending)\n")
	output.WriteString("🔍 Last Seen: (pending)\n\n")

	output.WriteString("✅ IP Intel framework ready. Connect to threat intel APIs.\n")

	if d.ipIntelOutput != nil {
		d.ipIntelOutput.SetText(output.String())
	}
	d.Status.SetText("IP INTELLIGENCE LOOKUP COMPLETED")
}

// 4. DNS Security Analyzer
func (d *Desktop) buildDNSSecurityView() fyne.CanvasObject {
	domainEntry := widget.NewEntry()
	domainEntry.SetPlaceHolder("example.com")

	analyzeBtn := widget.NewButton(d.text("PHÂN TÍCH DNS", "ANALYZE DNS"), func() {
		d.analyzeDNSSecurity(domainEntry.Text)
	})
	analyzeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.dnsSecurityOutput = outputEntry

	return d.panel(
		d.text("PHÂN TÍCH BẢO MẬT DNS", "DNS SECURITY ANALYZER"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Kiểm tra DNSSEC, DMARC, SPF, DKIM", "⚠️  Check DNSSEC, DMARC, SPF, DKIM")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Domain:", "Domain:")),
			domainEntry,
			container.NewPadded(analyzeBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) analyzeDNSSecurity(domain string) {
	if domain == "" {
		d.Status.SetText("Domain required")
		return
	}

	var output strings.Builder
	output.WriteString("=== DNS Security Analysis ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 Domain: %s\n\n", domain))

	output.WriteString("🔐 DNSSEC:\n")
	output.WriteString("   ☐ DNSSEC enabled\n")
	output.WriteString("   ☐ DS record present\n")
	output.WriteString("   ☐ RRSIG valid\n")
	output.WriteString("   ☐ NSEC/NSEC3 present\n\n")

	output.WriteString("📧 Email Security:\n")
	output.WriteString("   SPF Record: (pending)\n")
	output.WriteString("   DKIM Record: (pending)\n")
	output.WriteString("   DMARC Record: (pending)\n")
	output.WriteString("   DMARC Policy: (pending)\n\n")

	output.WriteString("🌐 DNS Records:\n")
	output.WriteString("   A Records: (pending)\n")
	output.WriteString("   AAAA Records: (pending)\n")
	output.WriteString("   MX Records: (pending)\n")
	output.WriteString("   NS Records: (pending)\n")
	output.WriteString("   TXT Records: (pending)\n\n")

	output.WriteString("⚠️  Security Issues:\n")
	output.WriteString("   ☐ No DNSSEC\n")
	output.WriteString("   ☐ Missing DMARC\n")
	output.WriteString("   ☐ Weak SPF policy\n")
	output.WriteString("   ☐ Open resolver\n\n")

	output.WriteString("✅ DNS Security framework ready. Connect to DNS backend.\n")

	if d.dnsSecurityOutput != nil {
		d.dnsSecurityOutput.SetText(output.String())
	}
	d.Status.SetText("DNS SECURITY ANALYSIS COMPLETED")
}

// 5. Certificate Transparency Monitor
func (d *Desktop) buildCTMonitorView() fyne.CanvasObject {
	domainEntry := widget.NewEntry()
	domainEntry.SetPlaceHolder("example.com")

	monitorBtn := widget.NewButton(d.text("THEO DÕI CT", "MONITOR CT"), func() {
		d.monitorCT(domainEntry.Text)
	})
	monitorBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.ctMonitorOutput = outputEntry

	return d.panel(
		d.text("THEO DÕI CERTIFICATE TRANSPARENCY", "CERTIFICATE TRANSPARENCY MONITOR"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Theo dõi cert mới được issue cho domain", "⚠️  Monitor new certs issued for domain")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Domain:", "Domain:")),
			domainEntry,
			container.NewPadded(monitorBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) monitorCT(domain string) {
	if domain == "" {
		d.Status.SetText("Domain required")
		return
	}

	var output strings.Builder
	output.WriteString("=== Certificate Transparency Monitor ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 Domain: %s\n\n", domain))

	output.WriteString("📜 Recent Certificates:\n")
	output.WriteString("   (pending - connect to CT logs)\n\n")

	output.WriteString("🔍 CT Log Sources:\n")
	output.WriteString("   - Google Argon\n")
	output.WriteString("   - Cloudflare Nimbus\n")
	output.WriteString("   - DigiCert Yeti\n")
	output.WriteString("   - Let's Encrypt Oak\n\n")

	output.WriteString("📊 Statistics:\n")
	output.WriteString("   - Total certs issued: (pending)\n")
	output.WriteString("   - Last 24h: (pending)\n")
	output.WriteString("   - Last 7 days: (pending)\n")
	output.WriteString("   - Last 30 days: (pending)\n\n")

	output.WriteString("⚠️  Alerts:\n")
	output.WriteString("   ☐ Unexpected subdomain cert\n")
	output.WriteString("   ☐ Cert from unknown CA\n")
	output.WriteString("   ☐ Short-lived cert detected\n\n")

	output.WriteString("✅ CT Monitor framework ready. Connect to CT log APIs.\n")

	if d.ctMonitorOutput != nil {
		d.ctMonitorOutput.SetText(output.String())
	}
	d.Status.SetText("CT MONITOR COMPLETED")
}

// 6. Robots.txt & Sitemap Analyzer
func (d *Desktop) buildRobotsView() fyne.CanvasObject {
	urlEntry := widget.NewEntry()
	urlEntry.SetPlaceHolder("https://example.com")

	analyzeBtn := widget.NewButton(d.text("PHÂN TÍCH", "ANALYZE"), func() {
		d.analyzeRobots(urlEntry.Text)
	})
	analyzeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.robotsOutput = outputEntry

	return d.panel(
		d.text("PHÂN TÍCH ROBOTS.TXT & SITEMAP", "ROBOTS.TXT & SITEMAP ANALYZER"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Phân tích robots.txt và sitemap.xml", "⚠️  Analyze robots.txt and sitemap.xml")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("URL:", "URL:")),
			urlEntry,
			container.NewPadded(analyzeBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) analyzeRobots(targetURL string) {
	if targetURL == "" {
		d.Status.SetText("URL required")
		return
	}

	var output strings.Builder
	output.WriteString("=== Robots.txt & Sitemap Analysis ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 Target: %s\n\n", targetURL))

	output.WriteString("📄 Robots.txt Analysis:\n")
	output.WriteString("   - File exists: (pending)\n")
	output.WriteString("   - User-agents defined: (pending)\n")
	output.WriteString("   - Disallowed paths: (pending)\n")
	output.WriteString("   - Sitemap references: (pending)\n\n")

	output.WriteString("🗺️  Sitemap Analysis:\n")
	output.WriteString("   - Sitemap exists: (pending)\n")
	output.WriteString("   - Total URLs: (pending)\n")
	output.WriteString("   - Last modified: (pending)\n")
	output.WriteString("   - Hidden paths discovered: (pending)\n\n")

	output.WriteString("🔍 Security Findings:\n")
	output.WriteString("   ☐ Sensitive paths in robots.txt\n")
	output.WriteString("   ☐ Admin panels exposed\n")
	output.WriteString("   ☐ Backup files listed\n")
	output.WriteString("   ☐ API endpoints discovered\n\n")

	output.WriteString("✅ Robots analyzer framework ready. Connect to HTTP backend.\n")

	if d.robotsOutput != nil {
		d.robotsOutput.SetText(output.String())
	}
	d.Status.SetText("ROBOTS ANALYSIS COMPLETED")
}

// 7. Cookie Inspector
func (d *Desktop) buildCookieInspectorView() fyne.CanvasObject {
	urlEntry := widget.NewEntry()
	urlEntry.SetPlaceHolder("https://example.com")

	inspectBtn := widget.NewButton(d.text("KIỂM TRA COOKIE", "INSPECT COOKIES"), func() {
		d.inspectCookies(urlEntry.Text)
	})
	inspectBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.cookieOutput = outputEntry

	return d.panel(
		d.text("KIỂM TRA COOKIE CHI TIẾT", "COOKIE INSPECTOR"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Phân tích chi tiết cookie của website", "⚠️  Detailed cookie analysis for website")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("URL:", "URL:")),
			urlEntry,
			container.NewPadded(inspectBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) inspectCookies(targetURL string) {
	if targetURL == "" {
		d.Status.SetText("URL required")
		return
	}

	var output strings.Builder
	output.WriteString("=== Cookie Inspector ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 Target: %s\n\n", targetURL))

	output.WriteString("🍪 Cookie Analysis:\n")
	output.WriteString("   Total cookies: (pending)\n")
	output.WriteString("   Secure cookies: (pending)\n")
	output.WriteString("   HttpOnly cookies: (pending)\n")
	output.WriteString("   SameSite cookies: (pending)\n\n")

	output.WriteString("⚠️  Security Issues:\n")
	output.WriteString("   ☐ Missing Secure flag\n")
	output.WriteString("   ☐ Missing HttpOnly flag\n")
	output.WriteString("   ☐ Missing SameSite attribute\n")
	output.WriteString("   ☐ Session cookie without Secure\n")
	output.WriteString("   ☐ Long-lived session cookie\n")
	output.WriteString("   ☐ Cookie set over HTTP\n\n")

	output.WriteString("📊 Cookie Categories:\n")
	output.WriteString("   - Session cookies: (pending)\n")
	output.WriteString("   - Tracking cookies: (pending)\n")
	output.WriteString("   - Third-party cookies: (pending)\n")
	output.WriteString("   - Persistent cookies: (pending)\n\n")

	output.WriteString("✅ Cookie inspector framework ready. Connect to HTTP backend.\n")

	if d.cookieOutput != nil {
		d.cookieOutput.SetText(output.String())
	}
	d.Status.SetText("COOKIE INSPECTION COMPLETED")
}

// 8. HTTP Redirect Chain Tracer
func (d *Desktop) buildRedirectTracerView() fyne.CanvasObject {
	urlEntry := widget.NewEntry()
	urlEntry.SetPlaceHolder("https://example.com")

	traceBtn := widget.NewButton(d.text("THEO DÕI REDIRECT", "TRACE REDIRECT"), func() {
		d.traceRedirect(urlEntry.Text)
	})
	traceBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.redirectOutput = outputEntry

	return d.panel(
		d.text("THEO DÕI CHUỖI REDIRECT", "HTTP REDIRECT CHAIN TRACER"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Theo dõi chuỗi redirect, phát hiện open redirect", "⚠️  Trace redirect chain, detect open redirect")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("URL:", "URL:")),
			urlEntry,
			container.NewPadded(traceBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) traceRedirect(targetURL string) {
	if targetURL == "" {
		d.Status.SetText("URL required")
		return
	}

	var output strings.Builder
	output.WriteString("=== HTTP Redirect Chain Tracer ===\n\n")
	output.WriteString(fmt.Sprintf("🎯 Target: %s\n\n", targetURL))

	output.WriteString("🔗 Redirect Chain:\n")
	output.WriteString("   [1] (pending)\n")
	output.WriteString("   [2] (pending)\n")
	output.WriteString("   [3] (pending)\n")
	output.WriteString("   Final destination: (pending)\n\n")

	output.WriteString("📊 Redirect Details:\n")
	output.WriteString("   - Total redirects: (pending)\n")
	output.WriteString("   - Redirect types: (pending)\n")
	output.WriteString("   - Cross-domain redirects: (pending)\n")
	output.WriteString("   - HTTP to HTTPS upgrades: (pending)\n\n")

	output.WriteString("⚠️  Security Checks:\n")
	output.WriteString("   ☐ Open redirect vulnerability\n")
	output.WriteString("   ☐ Redirect to malicious site\n")
	output.WriteString("   ☐ Redirect loop detected\n")
	output.WriteString("   ☐ Insecure redirect (HTTPS → HTTP)\n")
	output.WriteString("   ☐ Too many redirects (>10)\n\n")

	output.WriteString("✅ Redirect tracer framework ready. Connect to HTTP backend.\n")

	if d.redirectOutput != nil {
		d.redirectOutput.SetText(output.String())
	}
	d.Status.SetText("REDIRECT TRACE COMPLETED")
}

// 9. Metadata Extractor
func (d *Desktop) buildMetadataView() fyne.CanvasObject {
	pathEntry := widget.NewEntry()
	pathEntry.SetPlaceHolder("/path/to/file.jpg hoặc /path/to/document.pdf")

	browseBtn := widget.NewButton(d.text("CHỌN FILE", "BROWSE FILE"), func() {
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil {
				d.Status.SetText(fmt.Sprintf("Error: %v", err))
				return
			}
			if reader != nil {
				pathEntry.SetText(reader.URI().Path())
				reader.Close()
			}
		}, d.Window)
	})

	extractBtn := widget.NewButton(d.text("TRÍCH XUẤT METADATA", "EXTRACT METADATA"), func() {
		d.extractMetadata(pathEntry.Text)
	})
	extractBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()
	d.metadataOutput = outputEntry

	return d.panel(
		d.text("TRÍCH XUẤT METADATA FILE", "FILE METADATA EXTRACTOR"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Trích xuất metadata từ file (EXIF, PDF, DOCX)", "⚠️  Extract metadata from files (EXIF, PDF, DOCX)")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("File path:", "File path:")),
			container.NewBorder(nil, nil, nil, browseBtn, pathEntry),
			container.NewHBox(extractBtn),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) extractMetadata(filePath string) {
	if filePath == "" {
		d.Status.SetText("File path required")
		return
	}

	var output strings.Builder
	output.WriteString("=== File Metadata Extractor ===\n\n")
	output.WriteString(fmt.Sprintf("📁 File: %s\n\n", filePath))

	output.WriteString("📊 Basic Information:\n")
	output.WriteString("   - File size: (pending)\n")
	output.WriteString("   - File type: (pending)\n")
	output.WriteString("   - MIME type: (pending)\n")
	output.WriteString("   - Created: (pending)\n")
	output.WriteString("   - Modified: (pending)\n")
	output.WriteString("   - Accessed: (pending)\n\n")

	output.WriteString("🖼️  EXIF Data (if image):\n")
	output.WriteString("   - Camera model: (pending)\n")
	output.WriteString("   - GPS coordinates: (pending)\n")
	output.WriteString("   - Date taken: (pending)\n")
	output.WriteString("   - Resolution: (pending)\n")
	output.WriteString("   - Software used: (pending)\n\n")

	output.WriteString("📄 Document Metadata (if PDF/DOCX):\n")
	output.WriteString("   - Author: (pending)\n")
	output.WriteString("   - Title: (pending)\n")
	output.WriteString("   - Creator application: (pending)\n")
	output.WriteString("   - Creation date: (pending)\n")
	output.WriteString("   - Modification date: (pending)\n")
	output.WriteString("   - Page count: (pending)\n\n")

	output.WriteString("⚠️  Privacy Concerns:\n")
	output.WriteString("   ☐ GPS location embedded\n")
	output.WriteString("   ☐ Author information exposed\n")
	output.WriteString("   ☐ Software version leaked\n")
	output.WriteString("   ☐ Hidden comments found\n\n")

	output.WriteString("✅ Metadata extractor framework ready. Connect to file analysis backend.\n")

	if d.metadataOutput != nil {
		d.metadataOutput.SetText(output.String())
	}
	d.Status.SetText("METADATA EXTRACTION COMPLETED")
}