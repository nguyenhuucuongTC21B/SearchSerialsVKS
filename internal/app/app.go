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

	activeView string
	storeMu    sync.RWMutex
	store      *database.Store
	dbPath     string
	isScanning bool
}

func New() (*Desktop, error) {
	a := app.NewWithID("com.searchserialsvks.desktop")
	a.Settings().SetTheme(theme.DarkTheme())

	d := &Desktop{
		App:      a,
		Window:   a.NewWindow("SearchSerialsVKS V2.0 PRO"),
		Language: "VI",
		Results:  []scanner.ScanResult{},
	}

	d.Window.Resize(fyne.NewSize(1400, 850))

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
		d.Status.SetText("READY")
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

func (d *Desktop) buildUI() {
	d.URLInput = widget.NewEntry()
	d.URLInput.SetPlaceHolder("https://example.com")

	d.BatchInput = widget.NewMultiLineEntry()
	d.BatchInput.SetPlaceHolder("One URL per line")
	d.BatchInput.SetMinRowsVisible(5)

	d.Output = widget.NewMultiLineEntry()
	d.Output.SetMinRowsVisible(16)
	d.Output.Disable()

	d.Status = widget.NewLabel("READY")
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

// ========== SIDEBAR MỚI: PHÂN NHÓM KHOA HỌC ==========

func (d *Desktop) buildSidebar(language *widget.Select) fyne.CanvasObject {
	// Header
	title := canvas.NewText("SEARCHSERIALS", color.NRGBA{R: 79, G: 213, B: 255, A: 255})
	title.TextSize = 16
	title.TextStyle = fyne.TextStyle{Bold: true}

	subtitle := canvas.NewText("VKS / SECURITY", color.NRGBA{R: 130, G: 150, B: 170, A: 255})
	subtitle.TextSize = 10

	header := container.NewVBox(title, subtitle)
	separator := canvas.NewRectangle(color.NRGBA{R: 60, G: 70, B: 85, A: 255})
	separator.SetMinSize(fyne.NewSize(0, 2))

	var items []fyne.CanvasObject
	items = append(items, header, separator)

	// Nhóm 1: TỔNG QUAN
	items = append(items, d.buildGroupHeader("📊 TỔNG QUAN", "OVERVIEW"))
	items = append(items, d.buildNavButton("◆", "Dashboard", "dashboard"))
	items = append(items, d.buildNavButton("▤", "Báo cáo", "reports"))

	// Nhóm 2: QUÉT & PHÂN TÍCH
	items = append(items, d.buildGroupHeader("🔍 QUÉT & PHÂN TÍCH", "SCAN & ANALYZE"))
	items = append(items, d.buildNavButton("⌖", "Web Scanner", "scanner"))
	items = append(items, d.buildNavButton("⚔️", "Nettacker", "nettacker"))
	items = append(items, d.buildNavButton("🔌", "Service Scan", "service"))

	// Nhóm 3: BẢO MẬT & COMPLIANCE
	items = append(items, d.buildGroupHeader("🛡️ BẢO MẬT", "SECURITY"))
	items = append(items, d.buildNavButton("🌐", "HTTP Inspector", "httpinspector"))
	items = append(items, d.buildNavButton("🎫", "JWT Analyzer", "jwt"))
	items = append(items, d.buildNavButton("🔑", "Password Check", "password"))
	items = append(items, d.buildNavButton("✅", "Checklist", "checklist"))

	// Nhóm 4: FORENSICS & RECON
	items = append(items, d.buildGroupHeader("🔬 FORENSICS & RECON", "FORENSICS & RECON"))
	items = append(items, d.buildNavButton("🔍", "Browser Forensics", "forensics"))
	items = append(items, d.buildNavButton("📡", "Network Recon", "recon"))
	items = append(items, d.buildNavButton("🔎", "Whois Lookup", "whois"))
	items = append(items, d.buildNavButton("📄", "File Hash", "filehash"))

	// Nhóm 5: CÔNG CỤ & CÀI ĐẶT
	items = append(items, d.buildGroupHeader("⚙️ CÔNG CỤ", "TOOLS & SETTINGS"))
	items = append(items, d.buildNavButton("🔐", "Crypto Tools", "crypto"))
	items = append(items, d.buildNavButton("◷", "Lịch sử", "history"))
	items = append(items, d.buildNavButton("⇄", "So sánh", "diff"))
	items = append(items, d.buildNavButton("⚙", "Cài đặt", "settings"))

	// Spacer và language selector
	items = append(items, layout.NewSpacer())
	items = append(items, separator)
	items = append(items, container.NewHBox(widget.NewLabel("LANG"), language))

	return container.NewVBox(items...)
}

// Helper: Tạo header cho nhóm
func (d *Desktop) buildGroupHeader(vi, en string) fyne.CanvasObject {
	label := canvas.NewText(d.text(vi, en), color.NRGBA{R: 100, G: 120, B: 140, A: 255})
	label.TextSize = 11
	label.TextStyle = fyne.TextStyle{Bold: true}
	return container.NewPadded(label)
}

// Helper: Tạo nút navigation
func (d *Desktop) buildNavButton(icon, label, viewKey string) fyne.CanvasObject {
	button := widget.NewButton(icon+"  "+d.text(label, label), func() {
		d.showView(viewKey)
	})
	button.Importance = widget.LowImportance
	button.Alignment = widget.ButtonAlignLeading
	return button
}

// ========== TOPBAR & FOOTER ==========

func (d *Desktop) buildTopBar() fyne.CanvasObject {
	title := widget.NewLabelWithStyle(
		d.text("TRUNG TÂM QUẢN TRỊ AN TOÀN", "SECURITY CONTROL CENTER"),
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)
	status := container.NewHBox(
		canvas.NewText("●", color.NRGBA{R: 55, G: 214, B: 139, A: 255}),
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
	case "forensics":
		d.Content.Objects = []fyne.CanvasObject{d.buildForensicsView()}
	case "recon":
		d.Content.Objects = []fyne.CanvasObject{d.buildReconView()}
	case "whois":
		d.Content.Objects = []fyne.CanvasObject{d.buildWhoisView()}
	case "filehash":
		d.Content.Objects = []fyne.CanvasObject{d.buildFileHashView()}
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
		d.statCard(d.text("Tổng lần quét", "Total scans"), fmt.Sprintf("%d", total), "#4FD5FF"),
		d.statCard(d.text("Hoàn thành", "Completed"), fmt.Sprintf("%d", completed), "#55D68B"),
		d.statCard(d.text("Rủi ro cao", "High risk"), fmt.Sprintf("%d", high), "#FF5F6D"),
		d.statCard(d.text("Cần xem xét", "Needs review"), fmt.Sprintf("%d", review), "#FFB74D"),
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
		title,
		subtitle,
		cards,
		tablePanel,
	))
}

func (d *Desktop) statCard(label, value, hex string) fyne.CanvasObject {
	rectangle := canvas.NewRectangle(color.NRGBA{R: 22, G: 31, B: 44, A: 255})
	rectangle.CornerRadius = 10

	accent := canvas.NewRectangle(parseHex(hex))
	accent.SetMinSize(fyne.NewSize(5, 70))

	valueText := canvas.NewText(value, parseHex(hex))
	valueText.TextSize = 28
	valueText.TextStyle = fyne.TextStyle{Bold: true}

	labelText := canvas.NewText(label, color.NRGBA{R: 170, G: 184, B: 198, A: 255})

	content := container.NewBorder(nil, nil, accent, nil, container.NewVBox(valueText, labelText))
	return container.NewStack(rectangle, container.NewPadded(content))
}

func parseHex(hex string) color.NRGBA {
	var r, g, b uint8
	_, _ = fmt.Sscanf(hex, "#%02x%02x%02x", &r, &g, &b)
	return color.NRGBA{R: r, G: g, B: b, A: 255}
}

func (d *Desktop) panel(title string, content fyne.CanvasObject) fyne.CanvasObject {
	background := canvas.NewRectangle(color.NRGBA{R: 18, G: 27, B: 39, A: 255})
	background.CornerRadius = 10

	titleLabel := canvas.NewText(title, color.NRGBA{R: 210, G: 225, B: 238, A: 255})
	titleLabel.TextStyle = fyne.TextStyle{Bold: true}

	return container.NewStack(
		background,
		container.NewPadded(container.NewBorder(
			titleLabel,
			nil,
			nil,
			nil,
			content,
		)),
	)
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
		container.NewVScroll(container.NewVBox(singlePanel, batchPanel, actionBar)),
		d.panel(d.text("KẾT QUẢ PHÁT HIỆN", "FINDINGS"), d.FindingsTable),
	)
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
			container.NewHBox(refreshButton, clearButton),
			nil,
			nil,
			nil,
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

	reportsPanel := d.panel(
		d.text("TRUNG TÂM BÁO CÁO", "REPORT CENTER"),
		container.NewVBox(
			widget.NewLabel(d.text(
				"Xuất kết quả quét hiện tại sang định dạng phù hợp.",
				"Export current scan results to the required format.",
			)),
			container.NewGridWithColumns(3, jsonButton, csvButton, pdfButton),
			d.Status,
		),
	)

	return container.NewVScroll(reportsPanel)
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

// ========== SCAN LOGIC ==========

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

	scope := security.Scope{
		AllowedHosts: scopeHosts,
	}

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

// ========== SERVICE VIEW (NEW) ==========

func (d *Desktop) buildServiceView() fyne.CanvasObject {
	targetEntry := widget.NewEntry()
	targetEntry.SetPlaceHolder(d.text("Nhập IP hoặc domain...", "Enter IP or domain..."))

	portEntry := widget.NewEntry()
	portEntry.SetText("21,22,25,80,443,445,3306,3389,5432,6379,8080,27017")
	portEntry.SetPlaceHolder("Ports (comma-separated)")

	workersEntry := widget.NewEntry()
	workersEntry.SetText("10")

	timeoutEntry := widget.NewEntry()
	timeoutEntry.SetText("5")

	executeBtn := widget.NewButton(d.text("QUÉT SERVICE", "SCAN SERVICES"), func() {
		d.executeServiceScan(targetEntry.Text, portEntry.Text, workersEntry.Text, timeoutEntry.Text)
	})
	executeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()

	return d.panel(
		d.text("QUÉT SERVICE CHUYÊN SÂU", "SERVICE-SPECIFIC SCANNER"),
		container.NewVBox(
			widget.NewLabel(d.text("Target:", "Target:")),
			targetEntry,
			container.NewGridWithColumns(3,
				container.NewVBox(
					widget.NewLabel(d.text("Ports:", "Ports:")),
					portEntry,
				),
				container.NewVBox(
					widget.NewLabel(d.text("Workers:", "Workers:")),
					workersEntry,
				),
				container.NewVBox(
					widget.NewLabel(d.text("Timeout:", "Timeout:")),
					timeoutEntry,
				),
			),
			executeBtn,
			widget.NewSeparator(),
			widget.NewLabel(d.text("Results:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) executeServiceScan(target, ports, workers, timeout string) {
	// Implementation would call nettacker.ScanServices
	d.Status.SetText("Service scan not yet implemented")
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
			container.NewHBox(discoverBtn, auditBtn, exportBtn),
			widget.NewSeparator(),
			resultsLabel,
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

		tool := toolSelect.Selected
		d.executeReconTool(target, tool)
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

		tool := toolSelect.Selected
		d.executeCryptoTool(input, tool)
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
			executeBtn,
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