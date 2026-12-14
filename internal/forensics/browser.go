package forensics

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// BrowserProfile represents a discovered browser profile
type BrowserProfile struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Profiles []Profile `json:"profiles"`
}

type Profile struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	PasswordCount int    `json:"password_count"`
	CookieCount   int    `json:"cookie_count"`
	HistoryCount  int    `json:"history_count"`
	ExtensionCount int   `json:"extension_count"`
	LastModified  string `json:"last_modified"`
}

// PasswordAudit represents password security analysis
type PasswordAudit struct {
	TotalCount    int      `json:"total_count"`
	WeakCount     int      `json:"weak_count"`
	StrongCount   int      `json:"strong_count"`
	WeakPasswords []string `json:"weak_passwords,omitempty"`
}

// CookieAudit represents cookie security analysis
type CookieAudit struct {
	TotalCount    int            `json:"total_count"`
	SecureCount   int            `json:"secure_count"`
	HttpOnlyCount int            `json:"httponly_count"`
	ExpiredCount  int            `json:"expired_count"`
	Cookies       []CookieInfo   `json:"cookies,omitempty"`
}

type CookieInfo struct {
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"httponly"`
	SameSite string `json:"samesite"`
	Expiry   string `json:"expiry"`
}

// ExtensionAudit represents extension risk analysis
type ExtensionAudit struct {
	TotalCount    int              `json:"total_count"`
	HighRiskCount int              `json:"high_risk_count"`
	Extensions    []ExtensionInfo  `json:"extensions,omitempty"`
}

type ExtensionInfo struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	RiskLevel   string   `json:"risk_level"` // low, medium, high
}

// BrowserForensicsResult contains all forensics data
type BrowserForensicsResult struct {
	Timestamp       string           `json:"timestamp"`
	OS              string           `json:"os"`
	Profiles        []BrowserProfile `json:"profiles"`
	PasswordAudit   PasswordAudit    `json:"password_audit"`
	CookieAudit     CookieAudit      `json:"cookie_audit"`
	ExtensionAudit  ExtensionAudit   `json:"extension_audit"`
}

// Common browser paths by OS
var browserPaths = map[string]map[string]string{
	"windows": {
		"Chrome":  filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "User Data"),
		"Edge":    filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Edge", "User Data"),
		"Firefox": filepath.Join(os.Getenv("APPDATA"), "Mozilla", "Firefox", "Profiles"),
	},
	"darwin": {
		"Chrome":  filepath.Join(os.Getenv("HOME"), "Library", "Application Support", "Google", "Chrome"),
		"Edge":    filepath.Join(os.Getenv("HOME"), "Library", "Application Support", "Microsoft Edge"),
		"Firefox": filepath.Join(os.Getenv("HOME"), "Library", "Application Support", "Firefox", "Profiles"),
	},
	"linux": {
		"Chrome":  filepath.Join(os.Getenv("HOME"), ".config", "google-chrome"),
		"Edge":    filepath.Join(os.Getenv("HOME"), ".config", "microsoft-edge"),
		"Firefox": filepath.Join(os.Getenv("HOME"), ".mozilla", "firefox"),
	},
}

// DiscoverProfiles finds all browser profiles on the system
func DiscoverProfiles() []BrowserProfile {
	osType := runtime.GOOS
	paths, ok := browserPaths[osType]
	if !ok {
		return nil
	}

	var profiles []BrowserProfile

	for browser, basePath := range paths {
		if _, err := os.Stat(basePath); os.IsNotExist(err) {
			continue
		}

		bp := BrowserProfile{
			Name: browser,
			Path: basePath,
		}

		// Look for profile directories
		entries, err := os.ReadDir(basePath)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if entry.IsDir() && isProfileDir(entry.Name()) {
				profilePath := filepath.Join(basePath, entry.Name())
				profile := analyzeProfile(entry.Name(), profilePath)
				bp.Profiles = append(bp.Profiles, profile)
			}
		}

		if len(bp.Profiles) > 0 {
			profiles = append(profiles, bp)
		}
	}

	return profiles
}

func isProfileDir(name string) bool {
	// Common profile directory names
	commonProfiles := []string{"Default", "Profile 1", "Profile 2", "Profile 3"}
	for _, p := range commonProfiles {
		if name == p {
			return true
		}
	}
	// Firefox uses random profile names
	if strings.HasPrefix(name, "Profile") || len(name) > 8 {
		return true
	}
	return false
}

func analyzeProfile(name, path string) Profile {
	profile := Profile{
		Name:         name,
		Path:         path,
		LastModified: getFileTime(path),
	}

	// Count passwords (Login Data file for Chromium, logins.json for Firefox)
	profile.PasswordCount = countFiles(path, "Login Data", "logins.json")

	// Count cookies
	profile.CookieCount = countFiles(path, "Cookies", "cookies.sqlite")

	// Count history
	profile.HistoryCount = countFiles(path, "History", "places.sqlite")

	// Count extensions
	profile.ExtensionCount = countExtensionDirs(path)

	return profile
}

func countFiles(path string, filenames ...string) int {
	count := 0
	for _, filename := range filenames {
		fullPath := filepath.Join(path, filename)
		if _, err := os.Stat(fullPath); err == nil {
			count++
		}
	}
	return count
}

func countExtensionDirs(path string) int {
	extensionsPath := filepath.Join(path, "Extensions")
	entries, err := os.ReadDir(extensionsPath)
	if err != nil {
		return 0
	}
	return len(entries)
}

func getFileTime(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "unknown"
	}
	return info.ModTime().Format("2006-01-02 15:04:05")
}

// AuditPasswords analyzes password security (without decrypting)
func AuditPasswords(profiles []BrowserProfile) PasswordAudit {
	audit := PasswordAudit{}

	for _, bp := range profiles {
		for _, profile := range bp.Profiles {
			audit.TotalCount += profile.PasswordCount
		}
	}

	// Simulated weak password detection (in real implementation, would check against common passwords list)
	// This is a placeholder - actual implementation would require decryption
	audit.WeakCount = 0
	audit.StrongCount = audit.TotalCount

	return audit
}

// AuditCookies analyzes cookie security flags
func AuditCookies(profiles []BrowserProfile) CookieAudit {
	audit := CookieAudit{}

	for _, bp := range profiles {
		for _, profile := range bp.Profiles {
			audit.TotalCount += profile.CookieCount
		}
	}

	// Placeholder - actual implementation would parse cookie files
	audit.SecureCount = 0
	audit.HttpOnlyCount = 0
	audit.ExpiredCount = 0

	return audit
}

// AuditExtensions analyzes extension permissions and risks
func AuditExtensions(profiles []BrowserProfile) ExtensionAudit {
	audit := ExtensionAudit{}

	for _, bp := range profiles {
		for _, profile := range bp.Profiles {
			audit.TotalCount += profile.ExtensionCount
		}
	}

	return audit
}

// GenerateForensicsReport creates a complete forensics report
func GenerateForensicsReport() BrowserForensicsResult {
	profiles := DiscoverProfiles()

	return BrowserForensicsResult{
		Timestamp:      time.Now().Format("2006-01-02 15:04:05"),
		OS:             runtime.GOOS,
		Profiles:       profiles,
		PasswordAudit:  AuditPasswords(profiles),
		CookieAudit:    AuditCookies(profiles),
		ExtensionAudit: AuditExtensions(profiles),
	}
}

// ExportReport exports forensics report to JSON
func ExportReport(report BrowserForensicsResult, outputPath string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(outputPath, data, 0600)
}

// HashFile generates SHA256 hash of a file for integrity verification
func HashFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	hash := sha256.Sum256(data)
	return fmt.Sprintf("%x", hash), nil
}