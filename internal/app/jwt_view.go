package app

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (d *Desktop) buildJWTView() fyne.CanvasObject {
	tokenEntry := widget.NewMultiLineEntry()
	tokenEntry.SetPlaceHolder("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
	tokenEntry.SetMinRowsVisible(5)

	decodeBtn := widget.NewButton(d.text("GIẢI MÃ JWT", "DECODE JWT"), func() {
		d.decodeJWT(tokenEntry.Text)
	})
	decodeBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()

	return d.panel(
		d.text("PHÂN TÍCH JWT TOKEN", "JWT TOKEN ANALYZER"),
		container.NewVBox(
			widget.NewLabel(d.text("JWT Token:", "JWT Token:")),
			tokenEntry,
			decodeBtn,
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Result:")),
			outputEntry,
		),
	)
}

func (d *Desktop) decodeJWT(token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		d.showJWTError("Token is empty")
		return
	}

	// Remove "Bearer " prefix if present
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		token = strings.TrimSpace(token[7:])
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		d.showJWTError(fmt.Sprintf("Invalid JWT format: expected 3 parts, got %d", len(parts)))
		return
	}

	var output strings.Builder
	output.WriteString("=== JWT Token Analysis ===\n\n")

	// Decode header
	headerJSON, err := decodeJWTSegment(parts[0])
	if err != nil {
		d.showJWTError(fmt.Sprintf("Header decode error: %v", err))
		return
	}
	output.WriteString("📋 HEADER:\n")
	output.WriteString(formatJSON(headerJSON))
	output.WriteString("\n\n")

	// Decode payload
	payloadJSON, err := decodeJWTSegment(parts[1])
	if err != nil {
		d.showJWTError(fmt.Sprintf("Payload decode error: %v", err))
		return
	}
	output.WriteString("📦 PAYLOAD:\n")
	output.WriteString(formatJSON(payloadJSON))
	output.WriteString("\n\n")

	// Signature info
	output.WriteString("🔐 SIGNATURE:\n")
	output.WriteString(fmt.Sprintf("Algorithm: Check header above\n"))
	output.WriteString(fmt.Sprintf("Signature (base64url): %s\n", parts[2][:min(50, len(parts[2]))]))
	if len(parts[2]) > 50 {
		output.WriteString("... (truncated)\n")
	}
	output.WriteString("\n")

	// Security warnings
	output.WriteString("⚠️  SECURITY NOTES:\n")
	var headerMap map[string]interface{}
	json.Unmarshal([]byte(headerJSON), &headerMap)
	if alg, ok := headerMap["alg"].(string); ok {
		if alg == "none" {
			output.WriteString("  🔴 CRITICAL: Algorithm is 'none' - token can be forged!\n")
		} else if alg == "HS256" {
			output.WriteString("  🟡 WARNING: HS256 uses symmetric key - ensure key is strong\n")
		}
	}

	var payloadMap map[string]interface{}
	json.Unmarshal([]byte(payloadJSON), &payloadMap)
	if exp, ok := payloadMap["exp"].(float64); ok {
		output.WriteString(fmt.Sprintf("  📅 Expiration timestamp: %.0f\n", exp))
	}
	if iat, ok := payloadMap["iat"].(float64); ok {
		output.WriteString(fmt.Sprintf("  📅 Issued at timestamp: %.0f\n", iat))
	}

	d.showJWTOutput(output.String())
}

func decodeJWTSegment(segment string) (string, error) {
	// Add padding if needed
	switch len(segment) % 4 {
	case 2:
		segment += "=="
	case 3:
		segment += "="
	}

	// Replace URL-safe characters
	segment = strings.ReplaceAll(segment, "-", "+")
	segment = strings.ReplaceAll(segment, "_", "/")

	decoded, err := base64.StdEncoding.DecodeString(segment)
	if err != nil {
		return "", err
	}

	// Pretty print JSON
	var obj interface{}
	if err := json.Unmarshal(decoded, &obj); err != nil {
		return string(decoded), nil
	}

	pretty, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return string(decoded), nil
	}

	return string(pretty), nil
}

func formatJSON(jsonStr string) string {
	lines := strings.Split(jsonStr, "\n")
	var result strings.Builder
	for _, line := range lines {
		result.WriteString("  " + line + "\n")
	}
	return result.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (d *Desktop) showJWTOutput(text string) {
	if d.jwtOutput != nil {
		d.jwtOutput.SetText(text)
	}
	d.Status.SetText("JWT DECODED")
}

func (d *Desktop) showJWTError(text string) {
	if d.jwtOutput != nil {
		d.jwtOutput.SetText("❌ " + text)
	}
	d.Status.SetText("JWT DECODE FAILED")
}