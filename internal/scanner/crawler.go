
package scanner

import (
	"net/url"
	"strings"
)

func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)

	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	if u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}

	if u.Hostname() == "" {
		return ""
	}

	u.Fragment = ""

	return u.String()
}

func UniqueTargets(targets []string) []string {
	seen := make(map[string]bool)
	var output []string

	for _, target := range targets {
		normalized := NormalizeURL(target)

		if normalized == "" || seen[normalized] {
			continue
		}

		seen[normalized] = true
		output = append(output, normalized)
	}

	return output
}
