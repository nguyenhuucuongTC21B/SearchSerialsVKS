package app

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (d *Desktop) buildHTTPInspectorView() fyne.CanvasObject {
	urlEntry := widget.NewEntry()
	urlEntry.SetPlaceHolder("https://example.com/api/test")

	methodSelect := widget.NewSelect(
		[]string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"},
		nil,
	)
	methodSelect.SetSelected("GET")

	headersEntry := widget.NewMultiLineEntry()
	headersEntry.SetPlaceHolder("Content-Type: application/json\nAuthorization: Bearer token")
	headersEntry.SetMinRowsVisible(4)

	bodyEntry := widget.NewMultiLineEntry()
	bodyEntry.SetPlaceHolder(`{"key": "value"}`)
	bodyEntry.SetMinRowsVisible(4)

	timeoutEntry := widget.NewEntry()
	timeoutEntry.SetText("10")
	timeoutEntry.SetPlaceHolder("Timeout (seconds)")

	sendBtn := widget.NewButton(d.text("GỬI REQUEST", "SEND REQUEST"), func() {
		d.executeHTTPRequest(
			urlEntry.Text,
			methodSelect.Selected,
			headersEntry.Text,
			bodyEntry.Text,
			timeoutEntry.Text,
		)
	})
	sendBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()

	return d.panel(
		d.text("KIỂM TRA HTTP REQUEST", "HTTP REQUEST INSPECTOR"),
		container.NewVBox(
			widget.NewLabel(d.text("URL:", "URL:")),
			urlEntry,
			container.NewGridWithColumns(2,
				container.NewVBox(
					widget.NewLabel(d.text("Method:", "Method:")),
					methodSelect,
				),
				container.NewVBox(
					widget.NewLabel(d.text("Timeout (s):", "Timeout (s):")),
					timeoutEntry,
				),
			),
			widget.NewLabel(d.text("Headers (mỗi dòng 1 header):", "Headers (one per line):")),
			headersEntry,
			widget.NewLabel(d.text("Body (cho POST/PUT/PATCH):", "Body (for POST/PUT/PATCH):")),
			bodyEntry,
			sendBtn,
			widget.NewSeparator(),
			widget.NewLabel(d.text("Response:", "Response:")),
			outputEntry,
		),
	)
}

func (d *Desktop) executeHTTPRequest(urlStr, method, headersStr, bodyStr, timeoutStr string) {
	if urlStr == "" {
		d.Status.SetText("URL required")
		return
	}

	timeoutSec := 10
	if timeoutStr != "" {
		fmt.Sscanf(timeoutStr, "%d", &timeoutSec)
	}

	client := &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
	}

	req, err := http.NewRequest(method, urlStr, strings.NewReader(bodyStr))
	if err != nil {
		d.showHTTPInspectorError(fmt.Sprintf("Request error: %v", err))
		return
	}

	// Parse headers
	for _, line := range strings.Split(headersStr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	duration := time.Since(start)

	if err != nil {
		d.showHTTPInspectorError(fmt.Sprintf("Connection error: %v", err))
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))

	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== HTTP %s %s ===\n\n", method, urlStr))
	output.WriteString(fmt.Sprintf("⏱️  Duration: %v\n", duration))
	output.WriteString(fmt.Sprintf("📊 Status: %d %s\n\n", resp.StatusCode, resp.Status))

	output.WriteString("--- Response Headers ---\n")
	for key, values := range resp.Header {
		for _, v := range values {
			output.WriteString(fmt.Sprintf("%s: %s\n", key, v))
		}
	}

	output.WriteString(fmt.Sprintf("\n--- Response Body (%d bytes) ---\n", len(respBody)))
	output.WriteString(string(respBody))

	d.showHTTPInspectorOutput(output.String())
}

func (d *Desktop) showHTTPInspectorOutput(text string) {
	if d.httpInspectorOutput != nil {
		d.httpInspectorOutput.SetText(text)
	}
	d.Status.SetText("HTTP REQUEST COMPLETED")
}

func (d *Desktop) showHTTPInspectorError(text string) {
	if d.httpInspectorOutput != nil {
		d.httpInspectorOutput.SetText("❌ " + text)
	}
	d.Status.SetText("HTTP REQUEST FAILED")
}