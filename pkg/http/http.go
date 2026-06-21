package http

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mectov/domain-probe/pkg/techdetect"
)

// Result holds HTTP analysis
type Result struct {
	URL             string            `json:"url"`
	StatusCode      int               `json:"status_code"`
	FinalURL        string            `json:"final_url"`
	RedirectChain   []RedirectHop    `json:"redirect_chain"`
	Server          string            `json:"server"`
	Headers         map[string]string `json:"headers"`
	SecurityHeaders map[string]bool  `json:"security_headers"`
	MissingHeaders  []string          `json:"missing_headers"`
	CookieSummary   map[string]int    `json:"cookie_summary"`
	TechStack       []string                `json:"tech_stack"`
	TechDetectResults []techdetect.Finding `json:"tech_detect,omitempty"`
	Error           string            `json:"error,omitempty"`
}

type RedirectHop struct {
	URL    string `json:"url"`
	Status int    `json:"status_code"`
}

var securityHeaders = []string{
	"content-security-policy",
	"strict-transport-security",
	"x-frame-options",
	"x-content-type-options",
	"referrer-policy",
	"permissions-policy",
	"x-xss-protection",
}

// Run performs HTTP probe with tech detection
func Run(ctx context.Context, domain string) (*Result, error) {
	result := &Result{
		SecurityHeaders: make(map[string]bool),
	}
	var respBody string
	domain = cleanDomain(domain)

	schemes := []string{"https", "http"}
	var lastErr error
	var finalResp *http.Response
	var redirectChain []RedirectHop

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirectChain = append(redirectChain, RedirectHop{
				URL:    req.URL.String(),
				Status: req.Response.StatusCode,
			})
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	for _, scheme := range schemes {
		url := fmt.Sprintf("%s://%s", scheme, domain)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "DomainProbe/2.0")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("error on %s: %v", url, err)
			continue
		}
		respBodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		respBody = string(respBodyBytes)
		finalResp = resp
		break
	}

	if finalResp == nil {
		errMsg := "Could not connect"
		if lastErr != nil {
			errMsg = lastErr.Error()
		}
		result.Error = errMsg
		return result, nil
	}

	// Add final hop to redirect chain
	redirectChain = append(redirectChain, RedirectHop{
		URL:    finalResp.Request.URL.String(),
		Status: finalResp.StatusCode,
	})
	result.RedirectChain = redirectChain
	result.URL = finalResp.Request.URL.String()
	result.FinalURL = finalResp.Request.URL.String()
	result.StatusCode = finalResp.StatusCode

	// Headers
	headers := make(map[string]string)
	for k := range finalResp.Header {
		headers[strings.ToLower(k)] = finalResp.Header.Get(k)
	}
	result.Headers = headers
	result.Server = finalResp.Header.Get("Server")

	// Security headers
	var missing []string
	for _, h := range securityHeaders {
		val, ok := headers[h]
		result.SecurityHeaders[h] = ok
		if !ok || val == "" {
			missing = append(missing, h)
		}
	}
	result.MissingHeaders = missing

	// Cookie summary
	result.CookieSummary = analyzeCookies(finalResp.Cookies())

	// Tech stack
	result.TechStack = detectTech(headers, finalResp.Cookies())

	// Tech detection with signature engine
	if respBody != "" {
		tdResult := techdetect.Detect(finalResp.Request.URL.String(), headers, finalResp.Cookies(), respBody)
		if tdResult != nil && len(tdResult.Findings) > 0 {
			result.TechDetectResults = tdResult.Findings
		}
	}

	return result, nil
}

func cleanDomain(domain string) string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.Split(domain, "/")[0]
	domain = strings.Split(domain, ":")[0]
	return domain
}

func analyzeCookies(cookies []*http.Cookie) map[string]int {
	summary := map[string]int{
		"total":           len(cookies),
		"secure":          0,
		"httponly":        0,
		"samesite_strict": 0,
		"samesite_lax":    0,
		"samesite_none":   0,
		"session":         0,
	}

	for _, c := range cookies {
		if c.Secure {
			summary["secure"]++
		}
		if c.HttpOnly {
			summary["httponly"]++
		}
		switch c.SameSite {
		case http.SameSiteStrictMode:
			summary["samesite_strict"]++
		case http.SameSiteLaxMode:
			summary["samesite_lax"]++
		case http.SameSiteNoneMode:
			summary["samesite_none"]++
		}
		if c.MaxAge < 0 || (c.MaxAge == 0 && c.Expires.IsZero()) {
			summary["session"]++
		}
	}

	return summary
}

func detectTech(headers map[string]string, cookies []*http.Cookie) []string {
	var tech []string

	server := headers["server"]
	switch {
	case strings.Contains(server, "cloudflare"):
		tech = append(tech, "Cloudflare")
	case strings.Contains(server, "nginx"):
		tech = append(tech, "Nginx")
	case strings.Contains(server, "apache"):
		tech = append(tech, "Apache HTTP Server")
	case strings.Contains(server, "iis"):
		tech = append(tech, "Microsoft IIS")
	case strings.Contains(server, "LiteSpeed"):
		tech = append(tech, "LiteSpeed")
	}

	xpb := headers["x-powered-by"]
	switch {
	case strings.Contains(xpb, "PHP"):
		tech = append(tech, "PHP")
	case strings.Contains(xpb, "ASP.NET"):
		tech = append(tech, "ASP.NET")
	case strings.Contains(xpb, "Express"):
		tech = append(tech, "Express.js")
	}

	if _, ok := headers["cf-ray"]; ok {
		if !contains(tech, "Cloudflare") {
			tech = append(tech, "Cloudflare")
		}
	}

	xgen := headers["x-generator"]
	switch {
	case strings.Contains(xgen, "WordPress"):
		tech = append(tech, "WordPress")
	case strings.Contains(xgen, "Drupal"):
		tech = append(tech, "Drupal")
	case strings.Contains(xgen, "Joomla"):
		tech = append(tech, "Joomla")
	}

	for _, c := range cookies {
		name := strings.ToLower(c.Name)
		switch {
		case strings.Contains(name, "wordpress"):
			tech = append(tech, "WordPress")
		case name == "ci_session":
			tech = append(tech, "CodeIgniter")
		case name == "laravel_session":
			tech = append(tech, "Laravel")
		case strings.Contains(name, "drupal"):
			tech = append(tech, "Drupal")
		case strings.Contains(name, "phpsessid"):
			if !contains(tech, "PHP") {
				tech = append(tech, "PHP")
			}
		case strings.Contains(name, "csrf"):
			tech = append(tech, "Django")
		}
	}

	return unique(tech)
}

func contains(slice []string, s string) bool {
	for _, item := range slice {
		if item == s {
			return true
		}
	}
	return false
}

func unique(slice []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range slice {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}
