package nettacker

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
)

// SubdomainConfig holds configuration for subdomain enumeration
type SubdomainConfig struct {
	Domain   string
	Wordlist []string
	Workers  int
	Timeout  int
}

// SubdomainResult contains discovered subdomains
type SubdomainResult struct {
	Domain      string   `json:"domain"`
	Subdomains  []string `json:"subdomains"`
	TotalFound  int      `json:"total_found"`
}

// SubdomainEnumeration performs subdomain discovery
func SubdomainEnumeration(ctx context.Context, config SubdomainConfig) SubdomainResult {
	result := SubdomainResult{
		Domain: config.Domain,
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, config.Workers)

	for _, word := range config.Wordlist {
		select {
		case <-ctx.Done():
			return result
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(w string) {
			defer wg.Done()
			defer func() { <-sem }()

			subdomain := fmt.Sprintf("%s.%s", w, config.Domain)
			if isDomainAlive(subdomain) {
				mu.Lock()
				result.Subdomains = append(result.Subdomains, subdomain)
				mu.Unlock()
			}
		}(word)
	}

	wg.Wait()
	result.TotalFound = len(result.Subdomains)

	return result
}

func isDomainAlive(domain string) bool {
	_, err := net.LookupHost(domain)
	return err == nil
}

// DefaultSubdomainWordlist returns common subdomain prefixes
func DefaultSubdomainWordlist() []string {
	return []string{
		"www", "mail", "ftp", "localhost", "webmail", "smtp", "pop",
		"ns1", "ns2", "dns", "dns1", "dns2", "mx", "mx1", "mx2",
		"admin", "api", "app", "dev", "staging", "test", "beta",
		"portal", "shop", "store", "blog", "news", "forum",
		"cdn", "static", "media", "images", "img", "assets",
		"auth", "login", "sso", "oauth", "account", "my",
		"dashboard", "panel", "console", "manage", "manager",
		"db", "database", "mysql", "postgres", "mongo",
		"redis", "cache", "memcached",
		"git", "github", "gitlab", "bitbucket",
		"jenkins", "ci", "cd", "build",
		"monitoring", "grafana", "prometheus", "kibana",
		"vpn", "proxy", "bastion", "jump",
		"internal", "external", "public", "private",
		"prod", "production", "live",
		"qa", "uat", "preprod",
		"backup", "archive", "old",
		"new", "v2", "v3", "api2",
		"ws", "websocket", "wss",
		"graphql", "gql",
		"docs", "documentation", "help", "support",
		"status", "health", "ping",
		"metrics", "stats", "analytics",
	}
}

// PermutationScan generates subdomain permutations
func PermutationScan(ctx context.Context, domain string, baseSubdomains []string) []string {
	var results []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	permutations := []string{"", "-", "."}
	years := []string{"2020", "2021", "2022", "2023", "2024", "2025", "2026"}

	sem := make(chan struct{}, 10)

	for _, base := range baseSubdomains {
		for _, perm := range permutations {
			for _, suffix := range years {
				wg.Add(1)
				sem <- struct{}{}

				go func(b, p, s string) {
					defer wg.Done()
					defer func() { <-sem }()

					var candidate string
					if p == "" {
						candidate = fmt.Sprintf("%s%s", b, s)
					} else {
						candidate = fmt.Sprintf("%s%s%s", b, p, s)
					}

					fullDomain := fmt.Sprintf("%s.%s", candidate, domain)
					if isDomainAlive(fullDomain) {
						mu.Lock()
						results = append(results, fullDomain)
						mu.Unlock()
					}
				}(base, perm, suffix)
			}
		}
	}

	wg.Wait()
	return results
}

// ExtractSubdomainsFromText extracts subdomains from text (for dorking results)
func ExtractSubdomainsFromText(text, domain string) []string {
	var subdomains []string
	seen := make(map[string]bool)

	lines := strings.Split(text, "\n")
	for _, line := range lines {
		words := strings.Fields(line)
		for _, word := range words {
			word = strings.TrimSpace(word)
			if strings.HasSuffix(word, domain) && strings.Contains(word, ".") {
				if !seen[word] {
					subdomains = append(subdomains, word)
					seen[word] = true
				}
			}
		}
	}

	return subdomains
}