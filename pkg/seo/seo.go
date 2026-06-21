package seo

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Result holds SEO analysis
type Result struct {
	RobotsTxt      RobotsTxt       `json:"robots_txt"`
	Sitemap        Sitemap         `json:"sitemap"`
	Meta           map[string]string `json:"meta"`
	Title          string          `json:"title"`
	Error          string          `json:"error,omitempty"`
}

type RobotsTxt struct {
	Exists     bool     `json:"exists"`
	Disallowed []string `json:"disallowed"`
	Content    string   `json:"content,omitempty"`
}

type Sitemap struct {
	Exists   bool   `json:"exists"`
	URLCount int    `json:"url_count"`
	Content  string `json:"content,omitempty"`
}

// Run performs SEO analysis
func Run(ctx context.Context, domain string) (*Result, error) {
	result := &Result{
		Meta: make(map[string]string),
	}

	client := &http.Client{Timeout: 10 * time.Second}
	baseURL := fmt.Sprintf("https://%s", domain)

	// Fetch robots.txt
	robotsURL := fmt.Sprintf("%s/robots.txt", baseURL)
	robotsResp, err := client.Get(robotsURL)
	if err == nil && robotsResp.StatusCode == 200 {
		defer robotsResp.Body.Close()
		buf := make([]byte, 10000)
		n, _ := robotsResp.Body.Read(buf)
		content := string(buf[:n])
		result.RobotsTxt.Exists = true
		result.RobotsTxt.Content = content

		// Extract Disallow paths
		re := regexp.MustCompile(`(?m)^Disallow:\s*(.+)$`)
		for _, match := range re.FindAllStringSubmatch(content, -1) {
			path := strings.TrimSpace(match[1])
			if path != "" {
				result.RobotsTxt.Disallowed = append(result.RobotsTxt.Disallowed, path)
			}
		}
	}

	// Fetch sitemap.xml
	sitemapURL := fmt.Sprintf("%s/sitemap.xml", baseURL)
	sitemapResp, err := client.Get(sitemapURL)
	if err == nil && sitemapResp.StatusCode == 200 {
		defer sitemapResp.Body.Close()
		buf := make([]byte, 50000)
		n, _ := sitemapResp.Body.Read(buf)
		content := string(buf[:n])
		result.Sitemap.Exists = true
		result.Sitemap.Content = content

		// Count <url> tags
		result.Sitemap.URLCount = strings.Count(content, "<url>")
	}

	// Fetch homepage for meta tags
	homeResp, err := client.Get(baseURL)
	if err == nil && homeResp.StatusCode == 200 {
		defer homeResp.Body.Close()
		buf := make([]byte, 100000)
		n, _ := homeResp.Body.Read(buf)
		html := string(buf[:n])

		// Title
		titleRe := regexp.MustCompile(`<title[^>]*>([^<]+)</title>`)
		if match := titleRe.FindStringSubmatch(html); len(match) >= 2 {
			result.Title = strings.TrimSpace(match[1])
		}

		// Meta tags
		metaRe := regexp.MustCompile(`<meta\s+(?:name|property)=["']([^"']+)["']\s+content=["']([^"']*)["']`)
		for _, match := range metaRe.FindAllStringSubmatch(html, -1) {
			if len(match) >= 3 {
				name := strings.TrimSpace(match[1])
				content := strings.TrimSpace(match[2])
				if name != "" && content != "" {
					result.Meta[name] = content
				}
			}
		}
	}

	return result, nil
}
