package app

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

func (d *Desktop) buildFileHashView() fyne.CanvasObject {
	pathEntry := widget.NewEntry()
	pathEntry.SetPlaceHolder(d.text("Đường dẫn file hoặc kéo thả file...", "File path or drag & drop..."))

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

	compareEntry := widget.NewEntry()
	compareEntry.SetPlaceHolder(d.text("Hash để so sánh (optional)...", "Hash to compare (optional)..."))

	calcBtn := widget.NewButton(d.text("TÍNH HASH", "CALCULATE HASH"), func() {
		d.calculateFileHash(pathEntry.Text, compareEntry.Text)
	})
	calcBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(12)
	outputEntry.Disable()

	return d.panel(
		d.text("TÍNH HASH FILE", "FILE HASH CALCULATOR"),
		container.NewVBox(
			widget.NewLabel(d.text("File path:", "File path:")),
			container.NewBorder(nil, nil, nil, browseBtn, pathEntry),
			widget.NewLabel(d.text("Compare with hash (optional):", "Compare with hash (optional):")),
			compareEntry,
			calcBtn,
			widget.NewSeparator(),
			widget.NewLabel(d.text("Results:", "Results:")),
			outputEntry,
		),
	)
}

func (d *Desktop) calculateFileHash(filePath, compareHash string) {
	if filePath == "" {
		d.showFileHashError("File path is required")
		return
	}

	file, err := os.Open(filePath)
	if err != nil {
		d.showFileHashError(fmt.Sprintf("Cannot open file: %v", err))
		return
	}
	defer file.Close()

	// Get file info
	info, err := file.Stat()
	if err != nil {
		d.showFileHashError(fmt.Sprintf("Cannot stat file: %v", err))
		return
	}

	md5Hash := md5.New()
	sha1Hash := sha1.New()
	sha256Hash := sha256.New()
	sha512Hash := sha512.New()

	writer := io.MultiWriter(md5Hash, sha1Hash, sha256Hash, sha512Hash)

	if _, err := io.Copy(writer, file); err != nil {
		d.showFileHashError(fmt.Sprintf("Error reading file: %v", err))
		return
	}

	var output strings.Builder
	output.WriteString("=== File Hash Results ===\n\n")
	output.WriteString(fmt.Sprintf("📁 File: %s\n", filePath))
	output.WriteString(fmt.Sprintf("📊 Size: %d bytes (%.2f KB)\n\n", info.Size(), float64(info.Size())/1024))

	md5Result := hex.EncodeToString(md5Hash.Sum(nil))
	sha1Result := hex.EncodeToString(sha1Hash.Sum(nil))
	sha256Result := hex.EncodeToString(sha256Hash.Sum(nil))
	sha512Result := hex.EncodeToString(sha512Hash.Sum(nil))

	output.WriteString(fmt.Sprintf("MD5:    %s\n", md5Result))
	output.WriteString(fmt.Sprintf("SHA1:   %s\n", sha1Result))
	output.WriteString(fmt.Sprintf("SHA256: %s\n", sha256Result))
	output.WriteString(fmt.Sprintf("SHA512: %s\n\n", sha512Result))

	// Comparison
	if compareHash != "" {
		compareHash = strings.TrimSpace(compareHash)
		output.WriteString("🔍 Comparison:\n")
		matched := false
		switch len(compareHash) {
		case 32:
			matched = strings.EqualFold(compareHash, md5Result)
			output.WriteString(fmt.Sprintf("  Comparing with MD5: %v\n", matched))
		case 40:
			matched = strings.EqualFold(compareHash, sha1Result)
			output.WriteString(fmt.Sprintf("  Comparing with SHA1: %v\n", matched))
		case 64:
			matched = strings.EqualFold(compareHash, sha256Result)
			output.WriteString(fmt.Sprintf("  Comparing with SHA256: %v\n", matched))
		case 128:
			matched = strings.EqualFold(compareHash, sha512Result)
			output.WriteString(fmt.Sprintf("  Comparing with SHA512: %v\n", matched))
		default:
			output.WriteString("  Unknown hash length, comparing with all:\n")
			matched = strings.EqualFold(compareHash, md5Result) ||
				strings.EqualFold(compareHash, sha1Result) ||
				strings.EqualFold(compareHash, sha256Result) ||
				strings.EqualFold(compareHash, sha512Result)
		}
		if matched {
			output.WriteString("\n  ✅ HASH MATCHES - File integrity verified!\n")
		} else {
			output.WriteString("\n  🔴 HASH MISMATCH - File may be tampered!\n")
		}
	}

	d.showFileHashOutput(output.String())
}

func (d *Desktop) showFileHashOutput(text string) {
	if d.fileHashOutput != nil {
		d.fileHashOutput.SetText(text)
	}
	d.Status.SetText("HASH CALCULATED")
}

func (d *Desktop) showFileHashError(text string) {
	if d.fileHashOutput != nil {
		d.fileHashOutput.SetText("❌ " + text)
	}
	d.Status.SetText("HASH CALCULATION FAILED")
}