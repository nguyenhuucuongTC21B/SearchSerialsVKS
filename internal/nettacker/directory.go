package nettacker

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DirectoryConfig holds configuration for directory discovery
type DirectoryConfig struct {
	URL      string
	Wordlist []string
	Workers  int
	Timeout  time.Duration
	Extensions []string
}

// DirectoryResult contains discovered directories/files
type DirectoryResult struct {
	URL       string         `json:"url"`
	Found     []FoundPath    `json:"found"`
	TotalTested int         `json:"total_tested"`
	Duration  string        `json:"duration"`
}

// FoundPath represents a discovered path
type FoundPath struct {
	Path        string `json:"path"`
	StatusCode  int    `json:"status_code"`
	Size        int    `json:"size"`
	ContentType string `json:"content_type"`
}

// DirectoryDiscovery performs directory/file brute-forcing
func DirectoryDiscovery(ctx context.Context, config DirectoryConfig) DirectoryResult {
	result := DirectoryResult{
		URL: config.URL,
	}

	start := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, config.Workers)
	client := &http.Client{
		Timeout: config.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, word := range config.Wordlist {
		select {
		case <-ctx.Done():
			result.Duration = time.Since(start).String()
			return result
		default:
		}

		// Try with extensions
		paths := []string{word}
		if len(config.Extensions) > 0 {
			for _, ext := range config.Extensions {
				paths = append(paths, word+"."+ext)
			}
		}

		for _, path := range paths {
			wg.Add(1)
			sem <- struct{}{}

			go func(p string) {
				defer wg.Done()
				defer func() { <-sem }()

				fullURL := fmt.Sprintf("%s/%s", strings.TrimRight(config.URL, "/"), p)
				found := checkPath(ctx, client, fullURL)
				if found != nil {
					mu.Lock()
					result.Found = append(result.Found, *found)
					mu.Unlock()
				}
			}(path)
		}

		result.TotalTested++
	}

	wg.Wait()
	result.Duration = time.Since(start).String()

	return result
}

func checkPath(ctx context.Context, client *http.Client, url string) *FoundPath {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil
	}

	req.Header.Set("User-Agent", "SearchSerialsVKS/2.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// Only return interesting status codes
	if resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302 ||
		resp.StatusCode == 403 || resp.StatusCode == 405 {
		return &FoundPath{
			Path:        url,
			StatusCode:  resp.StatusCode,
			Size:        int(resp.ContentLength),
			ContentType: resp.Header.Get("Content-Type"),
		}
	}

	return nil
}

// DefaultDirectoryWordlist returns common directory/file names
func DefaultDirectoryWordlist() []string {
	return []string{
		"admin", "administrator", "login", "signin", "signup",
		"dashboard", "panel", "console", "manage", "manager",
		"api", "v1", "v2", "graphql", "swagger", "docs",
		"backup", "backups", "db", "database", "sql",
		"config", "configuration", "settings", "env", ".env",
		"test", "testing", "dev", "development", "staging",
		"old", "archive", "legacy", "temp", "tmp",
		"upload", "uploads", "download", "downloads",
		"images", "img", "static", "assets", "css", "js",
		"robots.txt", "sitemap.xml", "favicon.ico",
		".git", ".svn", ".hg", ".bzr",
		"wp-admin", "wp-login", "wp-content", "wp-includes",
		"phpmyadmin", "pma", "mysql", "adminer",
		"server-status", "server-info", "phpinfo",
		"debug", "trace", "health", "status", "ping",
		"jenkins", "gitlab", "github", "bitbucket",
		"docker", "kubernetes", "k8s",
		"monitoring", "grafana", "prometheus", "kibana",
		"elasticsearch", "redis", "memcached",
		"mail", "smtp", "webmail", "owa",
		"ftp", "ssh", "vpn", "proxy",
	}
}

// DefaultExtensions returns common file extensions to check
func DefaultExtensions() []string {
	return []string{
		"php", "asp", "aspx", "jsp", "html", "htm",
		"txt", "log", "bak", "old", "orig",
		"zip", "tar", "gz", "rar", "7z",
		"sql", "db", "sqlite",
		"json", "xml", "yaml", "yml",
		"conf", "cfg", "ini",
	}
}