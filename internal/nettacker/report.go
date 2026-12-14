package nettacker

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// ReportConfig holds configuration for report generation
type ReportConfig struct {
	Title    string
	Format   string // "json", "csv", "html", "txt"
	Output   string
	Results  interface{}
}

// GenerateReport creates a report in the specified format
func GenerateReport(config ReportConfig) error {
	switch strings.ToLower(config.Format) {
	case "json":
		return generateJSONReport(config)
	case "csv":
		return generateCSVReport(config)
	case "html":
		return generateHTMLReport(config)
	case "txt":
		return generateTXTReport(config)
	default:
		return fmt.Errorf("unsupported format: %s", config.Format)
	}
}

func generateJSONReport(config ReportConfig) error {
	data, err := json.MarshalIndent(config.Results, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(config.Output, data, 0644)
}

func generateCSVReport(config ReportConfig) error {
	file, err := os.Create(config.Output)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write header
	writer.Write([]string{"Type", "Target", "Finding", "Severity", "Details"})

	// Write data based on result type
	switch v := config.Results.(type) {
	case []PortScanResult:
		for _, result := range v {
			for _, port := range result.OpenPorts {
				writer.Write([]string{
					"Port Scan",
					result.Host,
					fmt.Sprintf("%d/%s", port.Port, port.Service),
					"INFO",
					fmt.Sprintf("State: %s", port.State),
				})
			}
		}
	case []ServiceCheckResult:
		for _, result := range v {
			for _, check := range result.Checks {
				writer.Write([]string{
					"Service Check",
					fmt.Sprintf("%s:%d", result.Host, result.Port),
					check.Title,
					check.Severity,
					check.Details,
				})
			}
		}
	case []VulnerabilityResult:
		for _, result := range v {
			for _, vuln := range result.Vulnerabilities {
				writer.Write([]string{
					"Vulnerability",
					result.Target,
					vuln.Title,
					vuln.Severity,
					vuln.Details,
				})
			}
		}
	}

	return nil
}

func generateHTMLReport(config ReportConfig) error {
	html := buildHTMLReport(config)
	return os.WriteFile(config.Output, []byte(html), 0644)
}

func buildHTMLReport(config ReportConfig) string {
	var sb strings.Builder

	sb.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
	sb.WriteString("<meta charset='UTF-8'>\n")
	sb.WriteString("<title>" + config.Title + "</title>\n")
	sb.WriteString("<style>\n")
	sb.WriteString("body { font-family: Arial, sans-serif; margin: 20px; background: #1a1a1a; color: #fff; }\n")
	sb.WriteString("h1 { color: #4FD5FF; }\n")
	sb.WriteString("h2 { color: #55D68B; }\n")
	sb.WriteString(".finding { background: #2a2a2a; padding: 10px; margin: 10px 0; border-left: 4px solid #4FD5FF; }\n")
	sb.WriteString(".high { border-left-color: #FF5F6D; }\n")
	sb.WriteString(".medium { border-left-color: #FFB74D; }\n")
	sb.WriteString(".low { border-left-color: #55D68B; }\n")
	sb.WriteString("table { width: 100%; border-collapse: collapse; margin: 20px 0; }\n")
	sb.WriteString("th, td { border: 1px solid #444; padding: 8px; text-align: left; }\n")
	sb.WriteString("th { background: #333; }\n")
	sb.WriteString("</style>\n")
	sb.WriteString("</head>\n<body>\n")

	sb.WriteString("<h1>" + config.Title + "</h1>\n")
	sb.WriteString("<p>Generated: " + time.Now().Format("2006-01-02 15:04:05") + "</p>\n")

	// Add content based on result type
	switch v := config.Results.(type) {
	case []PortScanResult:
		sb.WriteString("<h2>Port Scan Results</h2>\n")
		sb.WriteString("<table><tr><th>Host</th><th>Port</th><th>Service</th><th>State</th></tr>\n")
		for _, result := range v {
			for _, port := range result.OpenPorts {
				sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>\n",
					result.Host, port.Port, port.Service, port.State))
			}
		}
		sb.WriteString("</table>\n")

	case []ServiceCheckResult:
		sb.WriteString("<h2>Service Check Results</h2>\n")
		for _, result := range v {
			sb.WriteString(fmt.Sprintf("<h3>%s:%d (%s)</h3>\n", result.Host, result.Port, result.Service))
			for _, check := range result.Checks {
				sb.WriteString(fmt.Sprintf("<div class='finding %s'><strong>%s</strong><br>%s</div>\n",
					strings.ToLower(check.Severity), check.Title, check.Details))
			}
		}

	case []VulnerabilityResult:
		sb.WriteString("<h2>Vulnerability Results</h2>\n")
		for _, result := range v {
			sb.WriteString(fmt.Sprintf("<h3>%s</h3>\n", result.Target))
			for _, vuln := range result.Vulnerabilities {
				sb.WriteString(fmt.Sprintf("<div class='finding %s'><strong>[%s] %s</strong><br>%s</div>\n",
					strings.ToLower(vuln.Severity), vuln.Severity, vuln.Title, vuln.Details))
			}
		}
	}

	sb.WriteString("</body>\n</html>\n")
	return sb.String()
}

func generateTXTReport(config ReportConfig) error {
	var sb strings.Builder

	sb.WriteString("=== " + config.Title + " ===\n")
	sb.WriteString("Generated: " + time.Now().Format("2006-01-02 15:04:05") + "\n\n")

	switch v := config.Results.(type) {
	case []PortScanResult:
		for _, result := range v {
			sb.WriteString(fmt.Sprintf("Host: %s\n", result.Host))
			sb.WriteString(fmt.Sprintf("OS: %s\n", result.OS))
			sb.WriteString("Open Ports:\n")
			for _, port := range result.OpenPorts {
				sb.WriteString(fmt.Sprintf("  - %d/%s (%s)\n", port.Port, port.Service, port.State))
			}
			sb.WriteString("\n")
		}

	case []ServiceCheckResult:
		for _, result := range v {
			sb.WriteString(fmt.Sprintf("Service: %s:%d (%s)\n", result.Host, result.Port, result.Service))
			for _, check := range result.Checks {
				sb.WriteString(fmt.Sprintf("  [%s] %s: %s\n", check.Severity, check.Title, check.Details))
			}
			sb.WriteString("\n")
		}

	case []VulnerabilityResult:
		for _, result := range v {
			sb.WriteString(fmt.Sprintf("Target: %s\n", result.Target))
			for _, vuln := range result.Vulnerabilities {
				sb.WriteString(fmt.Sprintf("  [%s] %s: %s\n", vuln.Severity, vuln.Title, vuln.Details))
			}
			sb.WriteString("\n")
		}
	}

	return os.WriteFile(config.Output, []byte(sb.String()), 0644)
}