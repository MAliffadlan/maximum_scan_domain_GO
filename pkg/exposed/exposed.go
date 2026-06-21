package exposed

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Result struct {
	Findings      []Finding      `json:"found"`
	TotalChecked  int            `json:"total_checked"`
	ScanSummary   map[string]int `json:"scan_summary"`
	Error         string         `json:"error,omitempty"`
}

type Finding struct {
	Path             string `json:"path"`
	URL              string `json:"url"`
	StatusCode       int    `json:"status_code"`
	Severity         string `json:"severity"`
	Description      string `json:"description"`
}

var sensitivePaths = []struct {
	Path        string
	Severity    string
	Description string
}{
	{"/.git/HEAD", "high", "Git repository exposed"},
	{"/.env", "critical", "Environment variables"},
	{"/.env.backup", "critical", "Env backup"},
	{"/wp-config.php", "high", "WordPress config"},
	{"/wp-config.php.bak", "high", "WP config backup"},
	{"/backup/", "medium", "Backup directory"},
	{"/backup.zip", "medium", "Backup archive"},
	{"/backup.tar.gz", "medium", "Backup archive"},
	{"/phpinfo.php", "medium", "PHP info leak"},
	{"/info.php", "medium", "PHP info"},
	{"/server-status", "medium", "Apache server status"},
	{"/web.config", "medium", "ASP.NET config"},
	{"/.DS_Store", "low", "macOS metadata"},
	{"/.svn/entries", "high", "SVN exposed"},
	{"/docker-compose.yml", "high", "Docker config"},
	{"/Dockerfile", "medium", "Docker build file"},
	{"/crossdomain.xml", "low", "Flash crossdomain"},
	{"/sitemap.xml", "info", "Sitemap"},
	{"/robots.txt", "info", "Robots"},
	{"/composer.json", "medium", "PHP deps"},
	{"/package.json", "medium", "Node.js deps"},
	{"/credentials.yml", "critical", "Credentials file"},
	{"/admin/", "medium", "Admin panel"},
	{"/wp-admin/", "medium", "WordPress admin"},
	{"/phpmyadmin/", "high", "phpMyAdmin"},
	{"/.htaccess", "medium", "Apache config"},
	{"/config.php", "high", "Config file"},
	{"/api/v1/", "low", "API endpoint"},
	{"/graphql", "info", "GraphQL endpoint"},
}

func Run(ctx context.Context, domain string) (*Result, error) {
	result := &Result{
		ScanSummary: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
	}

	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.Split(domain, "/")[0]

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, sp := range sensitivePaths {
		for _, scheme := range []string{"https", "http"} {
			wg.Add(1)
			sem <- struct{}{}
			go func(path, sev, desc, scheme string) {
				defer wg.Done()
				defer func() { <-sem }()
				url := fmt.Sprintf("%s://%s%s", scheme, domain, path)

				req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
				req.Header.Set("User-Agent", "DomainProbe/2.0")
				resp, err := client.Do(req)
				if err != nil {
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()

				if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 403 || resp.StatusCode == 401 || resp.StatusCode == 301 || resp.StatusCode == 302 {
					mu.Lock()
					result.Findings = append(result.Findings, Finding{
						Path: path, URL: url, StatusCode: resp.StatusCode,
						Severity: sev, Description: desc,
					})
					result.ScanSummary[sev]++
					mu.Unlock()
				}
			}(sp.Path, sp.Severity, sp.Description, scheme)
		}
	}
	wg.Wait()
	result.TotalChecked = len(sensitivePaths) * 2

	// Sort by severity
	order := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sortFindings(result.Findings, order)

	return result, nil
}

func sortFindings(f []Finding, order map[string]int) {
	for i := 0; i < len(f); i++ {
		for j := i + 1; j < len(f); j++ {
			if order[f[i].Severity] > order[f[j].Severity] {
				f[i], f[j] = f[j], f[i]
			}
		}
	}
}
