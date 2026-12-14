package nettacker

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// ScanHistory stores historical scan data for drift detection
type ScanHistory struct {
	ID        string      `json:"id"`
	Timestamp time.Time   `json:"timestamp"`
	ScanType  string      `json:"scan_type"`
	Target    string      `json:"target"`
	Data      interface{} `json:"data"`
}

// DriftResult contains differences between scans
type DriftResult struct {
	PreviousScan string      `json:"previous_scan"`
	CurrentScan  string      `json:"current_scan"`
	NewHosts     []string    `json:"new_hosts"`
	RemovedHosts []string    `json:"removed_hosts"`
	NewPorts     []string    `json:"new_ports"`
	ClosedPorts  []string    `json:"closed_ports"`
	NewVulns     []string    `json:"new_vulnerabilities"`
	FixedVulns   []string    `json:"fixed_vulnerabilities"`
}

// SaveScanHistory saves scan results to history file
func SaveScanHistory(historyFile string, history ScanHistory) error {
	// Load existing history
	histories, err := LoadScanHistory(historyFile)
	if err != nil {
		histories = []ScanHistory{}
	}

	// Add new entry
	histories = append(histories, history)

	// Keep only last 100 entries
	if len(histories) > 100 {
		histories = histories[len(histories)-100:]
	}

	// Save
	data, err := json.MarshalIndent(histories, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(historyFile, data, 0644)
}

// LoadScanHistory loads scan history from file
func LoadScanHistory(historyFile string) ([]ScanHistory, error) {
	data, err := os.ReadFile(historyFile)
	if err != nil {
		if os.IsNotExist(err) {
			return []ScanHistory{}, nil
		}
		return nil, err
	}

	var histories []ScanHistory
	err = json.Unmarshal(data, &histories)
	return histories, err
}

// DetectDrift compares two scans and returns differences
func DetectDrift(prev, current interface{}) DriftResult {
	result := DriftResult{}

	// Compare port scan results
	if prevPorts, ok := prev.([]PortScanResult); ok {
		if currPorts, ok := current.([]PortScanResult); ok {
			result = comparePortScans(prevPorts, currPorts)
		}
	}

	return result
}

func comparePortScans(prev, current []PortScanResult) DriftResult {
	result := DriftResult{}

	prevHosts := make(map[string]bool)
	currHosts := make(map[string]bool)
	prevPorts := make(map[string]map[int]bool)
	currPorts := make(map[string]map[int]bool)

	// Build maps for previous scan
	for _, r := range prev {
		prevHosts[r.Host] = true
		prevPorts[r.Host] = make(map[int]bool)
		for _, p := range r.OpenPorts {
			prevPorts[r.Host][p.Port] = true
		}
	}

	// Build maps for current scan
	for _, r := range current {
		currHosts[r.Host] = true
		currPorts[r.Host] = make(map[int]bool)
		for _, p := range r.OpenPorts {
			currPorts[r.Host][p.Port] = true
		}
	}

	// Find new hosts
	for host := range currHosts {
		if !prevHosts[host] {
			result.NewHosts = append(result.NewHosts, host)
		}
	}

	// Find removed hosts
	for host := range prevHosts {
		if !currHosts[host] {
			result.RemovedHosts = append(result.RemovedHosts, host)
		}
	}

	// Find new and closed ports
	for host, ports := range currPorts {
		if prevHostPorts, ok := prevPorts[host]; ok {
			for port := range ports {
				if !prevHostPorts[port] {
					result.NewPorts = append(result.NewPorts, fmt.Sprintf("%s:%d", host, port))
				}
			}
			for port := range prevHostPorts {
				if !ports[port] {
					result.ClosedPorts = append(result.ClosedPorts, fmt.Sprintf("%s:%d", host, port))
				}
			}
		}
	}

	return result
}

// FormatDriftResult formats drift detection results for display
func FormatDriftResult(result DriftResult) string {
	var output string

	output += "=== Drift Detection Results ===\n\n"

	if len(result.NewHosts) > 0 {
		output += fmt.Sprintf("🆕 New Hosts (%d):\n", len(result.NewHosts))
		for _, h := range result.NewHosts {
			output += fmt.Sprintf("  + %s\n", h)
		}
		output += "\n"
	}

	if len(result.RemovedHosts) > 0 {
		output += fmt.Sprintf("❌ Removed Hosts (%d):\n", len(result.RemovedHosts))
		for _, h := range result.RemovedHosts {
			output += fmt.Sprintf("  - %s\n", h)
		}
		output += "\n"
	}

	if len(result.NewPorts) > 0 {
		output += fmt.Sprintf("🔓 New Open Ports (%d):\n", len(result.NewPorts))
		for _, p := range result.NewPorts {
			output += fmt.Sprintf("  + %s\n", p)
		}
		output += "\n"
	}

	if len(result.ClosedPorts) > 0 {
		output += fmt.Sprintf("🔒 Closed Ports (%d):\n", len(result.ClosedPorts))
		for _, p := range result.ClosedPorts {
			output += fmt.Sprintf("  - %s\n", p)
		}
		output += "\n"
	}

	if len(result.NewHosts) == 0 && len(result.RemovedHosts) == 0 &&
		len(result.NewPorts) == 0 && len(result.ClosedPorts) == 0 {
		output += "✅ No changes detected\n"
	}

	return output
}