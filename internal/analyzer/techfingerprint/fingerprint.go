package techfingerprint

import (
	"net/http"
	"regexp"
	"strings"
)

type Technology struct {
	Name    string `json:"name"`
	Type    string `json:"type"` // framework, cms, server, language, cdn
	Version string `json:"version,omitempty"`
}

type FingerprintResult struct {
	Technologies []Technology `json:"technologies"`
}

var headerPatterns = map[string]struct {
	Pattern *regexp.Regexp
	Type    string
}{
	"X-Powered-By": {regexp.MustCompile(`(?i)(PHP|ASP\.NET|Express|Next\.JS|Nuxt\.JS)`), "language"},
	"Server":       {regexp.MustCompile(`(?i)(Apache|Nginx|IIS|LiteSpeed|Cloudflare)`), "server"},
}

var bodyPatterns = map[string]struct {
	Pattern *regexp.Regexp
	Type    string
	Name    string
}{
	"WordPress": {regexp.MustCompile(`(?i)(wp-content|wp-includes|wordpress)`), "cms", "WordPress"},
	"Drupal":    {regexp.MustCompile(`(?i)(drupal\.settings|sites/default)`), "cms", "Drupal"},
	"Joomla":    {regexp.MustCompile(`(?i)(Joomla!|/media/jui)`), "cms", "Joomla"},
	"Laravel":   {regexp.MustCompile(`(?i)(laravel_session|XSRF-TOKEN)`), "framework", "Laravel"},
	"Django":    {regexp.MustCompile(`(?i)(csrftoken|__csrf_magic)`), "framework", "Django"},
	"React":     {regexp.MustCompile(`(?i)(data-reactroot|react-dom)`), "framework", "React"},
	"Vue.js":    {regexp.MustCompile(`(?i)(vue\.js|v-bind|v-model)`), "framework", "Vue.js"},
	"Angular":   {regexp.MustCompile(`(?i)(ng-version|angular\.js)`), "framework", "Angular"},
	"Bootstrap": {regexp.MustCompile(`(?i)(bootstrap\.min\.css|bootstrap\.min\.js)`), "framework", "Bootstrap"},
	"jQuery":    {regexp.MustCompile(`(?i)(jquery-[0-9.]+\.min\.js)`), "framework", "jQuery"},
}

func Analyze(resp *http.Response, body []byte) FingerprintResult {
	result := FingerprintResult{
		Technologies: []Technology{},
	}

	seen := make(map[string]bool)

	// Analyze headers
	for header, pattern := range headerPatterns {
		if value := resp.Header.Get(header); value != "" {
			if match := pattern.Pattern.FindString(value); match != "" {
				key := header + ":" + match
				if !seen[key] {
					result.Technologies = append(result.Technologies, Technology{
						Name: match,
						Type: pattern.Type,
					})
					seen[key] = true
				}
			}
		}
	}

	// Analyze cookies
	for _, cookie := range resp.Cookies() {
		if strings.Contains(cookie.Name, "PHPSESSID") {
			addUnique(&result, seen, "PHP", "language", "")
		}
		if strings.Contains(cookie.Name, "JSESSIONID") {
			addUnique(&result, seen, "Java", "language", "")
		}
		if strings.Contains(cookie.Name, "ASP.NET_SessionId") {
			addUnique(&result, seen, "ASP.NET", "language", "")
		}
	}

	// Analyze body
	bodyStr := string(body)
	for name, pattern := range bodyPatterns {
		if pattern.Pattern.MatchString(bodyStr) {
			addUnique(&result, seen, name, pattern.Type, "")
		}
	}

	return result
}

func addUnique(result *FingerprintResult, seen map[string]bool, name, techType, version string) {
	if !seen[name] {
		result.Technologies = append(result.Technologies, Technology{
			Name:    name,
			Type:    techType,
			Version: version,
		})
		seen[name] = true
	}
}