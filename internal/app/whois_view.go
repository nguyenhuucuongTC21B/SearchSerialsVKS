package app

import (
	"fmt"
	"net"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (d *Desktop) buildWhoisView() fyne.CanvasObject {
	domainEntry := widget.NewEntry()
	domainEntry.SetPlaceHolder(d.text("Nhập domain hoặc IP...", "Enter domain or IP..."))

	lookupBtn := widget.NewButton(d.text("TRA CỨU WHOIS", "LOOKUP WHOIS"), func() {
		d.performWhoisLookup(domainEntry.Text)
	})
	lookupBtn.Importance = widget.HighImportance

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetMinRowsVisible(15)
	outputEntry.Disable()

	return d.panel(
		d.text("TRA CỨU WHOIS & DNS", "WHOIS & DNS LOOKUP"),
		container.NewVBox(
			widget.NewLabel(d.text("Domain/IP:", "Domain/IP:")),
			domainEntry,
			lookupBtn,
			widget.NewSeparator(),
			widget.NewLabel(d.text("Kết quả:", "Result:")),
			outputEntry,
		),
	)
}

func (d *Desktop) performWhoisLookup(target string) {
	if target == "" {
		d.showWhoisError("Target is required")
		return
	}

	target = strings.TrimSpace(target)

	var output strings.Builder
	output.WriteString(fmt.Sprintf("=== Whois & DNS Lookup: %s ===\n\n", target))

	// DNS Lookup
	output.WriteString("🌐 DNS RESOLUTION:\n")
	ips, err := net.LookupHost(target)
	if err != nil {
		output.WriteString(fmt.Sprintf("  ❌ DNS lookup failed: %v\n", err))
	} else {
		for _, ip := range ips {
			output.WriteString(fmt.Sprintf("  IP: %s\n", ip))
		}
	}
	output.WriteString("\n")

	// Reverse DNS
	if len(ips) > 0 {
		output.WriteString("🔄 REVERSE DNS:\n")
		for _, ip := range ips {
			names, err := net.LookupAddr(ip)
			if err == nil && len(names) > 0 {
				output.WriteString(fmt.Sprintf("  %s → %s\n", ip, names[0]))
			}
		}
		output.WriteString("\n")
	}

	// MX Records
	output.WriteString("📧 MX RECORDS:\n")
	mxs, err := net.LookupMX(target)
	if err != nil {
		output.WriteString(fmt.Sprintf("  ❌ MX lookup failed: %v\n", err))
	} else if len(mxs) == 0 {
		output.WriteString("  No MX records found\n")
	} else {
		for _, mx := range mxs {
			output.WriteString(fmt.Sprintf("  %s (priority: %d)\n", mx.Host, mx.Pref))
		}
	}
	output.WriteString("\n")

	// NS Records
	output.WriteString("🖥️  NS RECORDS:\n")
	nss, err := net.LookupNS(target)
	if err != nil {
		output.WriteString(fmt.Sprintf("  ❌ NS lookup failed: %v\n", err))
	} else if len(nss) == 0 {
		output.WriteString("  No NS records found\n")
	} else {
		for _, ns := range nss {
			output.WriteString(fmt.Sprintf("  %s\n", ns.Host))
		}
	}
	output.WriteString("\n")

	// TXT Records
	output.WriteString("📝 TXT RECORDS:\n")
	txts, err := net.LookupTXT(target)
	if err != nil {
		output.WriteString(fmt.Sprintf("  ❌ TXT lookup failed: %v\n", err))
	} else if len(txts) == 0 {
		output.WriteString("  No TXT records found\n")
	} else {
		for _, txt := range txts {
			output.WriteString(fmt.Sprintf("  %s\n", txt))
		}
	}
	output.WriteString("\n")

	// CNAME
	output.WriteString("🔗 CNAME:\n")
	cname, err := net.LookupCNAME(target)
	if err != nil {
		output.WriteString(fmt.Sprintf("  ❌ CNAME lookup failed: %v\n", err))
	} else if cname == "" {
		output.WriteString("  No CNAME record\n")
	} else {
		output.WriteString(fmt.Sprintf("  %s\n", cname))
	}
	output.WriteString("\n")

	// WHOIS via TCP (simplified)
	output.WriteString("📋 WHOIS SERVER QUERY:\n")
	whoisInfo := queryWhoisServer(target)
	output.WriteString(whoisInfo)

	d.showWhoisOutput(output.String())
}

func queryWhoisServer(domain string) string {
	// Try common whois servers
	whoisServers := []string{
		"whois.verisign-grs.com",
		"whois.pir.org",
		"whois.nic.vn",
		"whois.iana.org",
	}

	for _, server := range whoisServers {
		conn, err := net.DialTimeout("tcp", server+":43", 5*time.Second)
		if err != nil {
			continue
		}

		fmt.Fprintf(conn, "%s\r\n", domain)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))

		var result strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				result.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		conn.Close()

		if result.Len() > 0 {
			return result.String()
		}
	}

	return "  ⚠️  Could not connect to any WHOIS server\n"
}

func (d *Desktop) showWhoisOutput(text string) {
	if d.whoisOutput != nil {
		d.whoisOutput.SetText(text)
	}
	d.Status.SetText("WHOIS LOOKUP COMPLETED")
}

func (d *Desktop) showWhoisError(text string) {
	if d.whoisOutput != nil {
		d.whoisOutput.SetText("❌ " + text)
	}
	d.Status.SetText("WHOIS LOOKUP FAILED")
}