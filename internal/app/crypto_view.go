package app

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/recon"
)

func (d *Desktop) buildCryptoView() fyne.CanvasObject {
	// Input
	inputEntry := widget.NewMultiLineEntry()
	inputEntry.SetPlaceHolder(d.text("Nhập text để mã hóa/giải mã...", "Enter text to encode/decode..."))
	inputEntry.SetMinRowsVisible(5)

	// Tool selection
	toolSelect := widget.NewSelect([]string{
		d.text("Base64 Encode", "Base64 Encode"),
		d.text("Base64 Decode", "Base64 Decode"),
		d.text("Hash (MD5, SHA1, SHA256, SHA512)", "Hash All"),
		d.text("Caesar Cipher (Shift 13)", "ROT13"),
		d.text("Hex Encode", "Hex Encode"),
		d.text("Hex Decode", "Hex Decode"),
	}, nil)
	toolSelect.SetSelectedIndex(0)

	// Execute button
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

	// Output
	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(8)
	outputEntry.Disable()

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

	d.Output.SetText(output)
	d.Status.SetText("CRYPTO OPERATION COMPLETED")
}