package app

import (
	"fmt"
	"math"
	"strings"
	"unicode"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (d *Desktop) buildPasswordView() fyne.CanvasObject {
	passwordEntry := widget.NewPasswordEntry()
	passwordEntry.SetPlaceHolder(d.text("Nhập password để kiểm tra...", "Enter password to check..."))

	checkBtn := widget.NewButton(d.text("KIỂM TRA ĐỘ MẠNH", "CHECK STRENGTH"), func() {
		d.checkPasswordStrength(passwordEntry.Text)
	})
	checkBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(12)
	outputEntry.Disable()

	return d.panel(
		d.text("KIỂM TRA ĐỘ MẠNH MẬT KHẨU", "PASSWORD STRENGTH CHECKER"),
		container.NewVBox(
			widget.NewLabel(d.text("⚠️  Password chỉ được kiểm tra local, không gửi đi đâu.", "⚠️  Password is checked locally only, never sent anywhere.")),
			widget.NewSeparator(),
			widget.NewLabel(d.text("Password:", "Password:")),
			passwordEntry,
			checkBtn,
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Result:")),
			outputEntry,
		),
	)
}

func (d *Desktop) checkPasswordStrength(password string) {
	if password == "" {
		d.showPasswordError("Password is empty")
		return
	}

	var output strings.Builder
	output.WriteString("=== Password Strength Analysis ===\n\n")

	// Length check
	length := len(password)
	output.WriteString(fmt.Sprintf("📏 Length: %d characters\n", length))

	// Character variety
	hasLower, hasUpper, hasDigit, hasSpecial := false, false, false, false
	for _, ch := range password {
		switch {
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsDigit(ch):
			hasDigit = true
		case unicode.IsPunct(ch) || unicode.IsSymbol(ch):
			hasSpecial = true
		}
	}

	variety := 0
	if hasLower {
		variety++
		output.WriteString("  ✅ Contains lowercase letters\n")
	}
	if hasUpper {
		variety++
		output.WriteString("  ✅ Contains uppercase letters\n")
	}
	if hasDigit {
		variety++
		output.WriteString("  ✅ Contains digits\n")
	}
	if hasSpecial {
		variety++
		output.WriteString("  ✅ Contains special characters\n")
	}
	output.WriteString("\n")

	// Entropy calculation
	charsetSize := 0
	if hasLower {
		charsetSize += 26
	}
	if hasUpper {
		charsetSize += 26
	}
	if hasDigit {
		charsetSize += 10
	}
	if hasSpecial {
		charsetSize += 32
	}
	if charsetSize == 0 {
		charsetSize = 26
	}

	entropy := float64(length) * math.Log2(float64(charsetSize))
	output.WriteString(fmt.Sprintf("🔢 Entropy: %.2f bits\n", entropy))

	// Crack time estimation (assuming 10 billion guesses/sec)
	guessesPerSec := 10e9
	totalCombinations := math.Pow(float64(charsetSize), float64(length))
	secondsToCrack := totalCombinations / guessesPerSec / 2 // average case

	output.WriteString(fmt.Sprintf("⏱️  Estimated crack time (10B guesses/sec): %s\n\n", formatDuration(secondsToCrack)))

	// Common patterns check
	output.WriteString("🔍 Pattern Analysis:\n")
	if containsCommonPattern(password) {
		output.WriteString("  🔴 Contains common patterns (123, abc, qwerty, etc.)\n")
	}
	if isRepetitive(password) {
		output.WriteString("  🔴 Contains repetitive characters\n")
	}
	if isSequential(password) {
		output.WriteString("  🔴 Contains sequential characters\n")
	}
	output.WriteString("\n")

	// Overall strength
	strength := calculateStrength(length, variety, entropy)
	output.WriteString(fmt.Sprintf("💪 Overall Strength: %s\n", strength))

	d.showPasswordOutput(output.String())
}

func containsCommonPattern(password string) bool {
	lower := strings.ToLower(password)
	commonPatterns := []string{
		"123", "abc", "qwerty", "password", "admin", "letmein",
		"welcome", "monkey", "dragon", "master", "login",
	}
	for _, p := range commonPatterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func isRepetitive(password string) bool {
	for i := 1; i < len(password); i++ {
		if password[i] == password[i-1] && password[i] == password[(i+1)%len(password)] {
			return true
		}
	}
	return false
}

func isSequential(password string) bool {
	for i := 2; i < len(password); i++ {
		if password[i]-password[i-1] == 1 && password[i-1]-password[i-2] == 1 {
			return true
		}
	}
	return false
}

func calculateStrength(length, variety int, entropy float64) string {
	score := 0
	if length >= 8 {
		score++
	}
	if length >= 12 {
		score++
	}
	if length >= 16 {
		score++
	}
	if variety >= 3 {
		score++
	}
	if variety == 4 {
		score++
	}
	if entropy >= 60 {
		score++
	}

	switch {
	case score >= 6:
		return "🟢 VERY STRONG"
	case score >= 4:
		return "🟢 STRONG"
	case score >= 3:
		return "🟡 MODERATE"
	case score >= 2:
		return "🟠 WEAK"
	default:
		return "🔴 VERY WEAK"
	}
}

func formatDuration(seconds float64) string {
	if seconds < 1 {
		return "instant"
	}
	if seconds < 60 {
		return fmt.Sprintf("%.1f seconds", seconds)
	}
	minutes := seconds / 60
	if minutes < 60 {
		return fmt.Sprintf("%.1f minutes", minutes)
	}
	hours := minutes / 60
	if hours < 24 {
		return fmt.Sprintf("%.1f hours", hours)
	}
	days := hours / 24
	if days < 365 {
		return fmt.Sprintf("%.1f days", days)
	}
	years := days / 365
	if years < 1e6 {
		return fmt.Sprintf("%.1f years", years)
	}
	if years < 1e9 {
		return fmt.Sprintf("%.1f thousand years", years/1e3)
	}
	if years < 1e12 {
		return fmt.Sprintf("%.1f million years", years/1e6)
	}
	return fmt.Sprintf("%.1f billion years", years/1e9)
}

func (d *Desktop) showPasswordOutput(text string) {
	if d.passwordOutput != nil {
		d.passwordOutput.SetText(text)
	}
	d.Status.SetText("PASSWORD CHECK COMPLETED")
}

func (d *Desktop) showPasswordError(text string) {
	if d.passwordOutput != nil {
		d.passwordOutput.SetText("❌ " + text)
	}
	d.Status.SetText("PASSWORD CHECK FAILED")
}