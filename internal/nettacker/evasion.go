package nettacker

import (
	"math/rand"
	"time"
)

// EvasionConfig holds configuration for evasion techniques
type EvasionConfig struct {
	DelayMin       int // Minimum delay in milliseconds
	DelayMax       int // Maximum delay in milliseconds
	RandomUA       bool
	UseProxy       bool
	ProxyList      []string
	FragmentPackets bool
}

// DefaultUserAgents contains common user agent strings
var DefaultUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/120.0.0.0",
	"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
}

// GetRandomUserAgent returns a random user agent string
func GetRandomUserAgent() string {
	rand.Seed(time.Now().UnixNano())
	return DefaultUserAgents[rand.Intn(len(DefaultUserAgents))]
}

// GetRandomDelay returns a random delay duration
func GetRandomDelay(config EvasionConfig) time.Duration {
	if config.DelayMin == 0 && config.DelayMax == 0 {
		return 0
	}

	rand.Seed(time.Now().UnixNano())
	delay := rand.Intn(config.DelayMax-config.DelayMin+1) + config.DelayMin
	return time.Duration(delay) * time.Millisecond
}

// GetRandomProxy returns a random proxy from the list
func GetRandomProxy(config EvasionConfig) string {
	if len(config.ProxyList) == 0 {
		return ""
	}

	rand.Seed(time.Now().UnixNano())
	return config.ProxyList[rand.Intn(len(config.ProxyList))]
}

// ApplyEvasion applies evasion techniques before making a request
func ApplyEvasion(config EvasionConfig) {
	// Apply random delay
	if delay := GetRandomDelay(config); delay > 0 {
		time.Sleep(delay)
	}
}

// EvasionReport contains information about evasion techniques used
type EvasionReport struct {
	Techniques []string `json:"techniques"`
	DelayUsed  bool     `json:"delay_used"`
	ProxyUsed  bool     `json:"proxy_used"`
	UARotated  bool     `json:"ua_rotated"`
}

// GetEvasionReport returns a report of evasion techniques
func GetEvasionReport(config EvasionConfig) EvasionReport {
	report := EvasionReport{}

	if config.DelayMin > 0 || config.DelayMax > 0 {
		report.Techniques = append(report.Techniques, "Random Delay")
		report.DelayUsed = true
	}

	if config.RandomUA {
		report.Techniques = append(report.Techniques, "User-Agent Rotation")
		report.UARotated = true
	}

	if config.UseProxy && len(config.ProxyList) > 0 {
		report.Techniques = append(report.Techniques, "Proxy Rotation")
		report.ProxyUsed = true
	}

	if config.FragmentPackets {
		report.Techniques = append(report.Techniques, "Packet Fragmentation")
	}

	return report
}

// FormatEvasionReport formats evasion report for display
func FormatEvasionReport(report EvasionReport) string {
	if len(report.Techniques) == 0 {
		return "No evasion techniques configured"
	}

	output := "=== Evasion Techniques ===\n\n"
	output += "Active Techniques:\n"
	for _, tech := range report.Techniques {
		output += "  ✅ " + tech + "\n"
	}

	return output
}