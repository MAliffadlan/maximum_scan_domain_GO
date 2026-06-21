package related

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Result struct {
	ReverseIPDomains []string `json:"reverse_ip_domains"`
	ReverseIPSource  string   `json:"reverse_ip_source"`
	Error            string   `json:"error,omitempty"`
}

func Run(ctx context.Context, domain, ip string, nameservers []string) (*Result, error) {
	result := &Result{}
	if ip == "" {
		result.Error = "no IP provided"
		return result, nil
	}

	// Try YouGetSignal
	domains := youGetSignal(ip)
	if len(domains) > 0 {
		result.ReverseIPDomains = domains
		result.ReverseIPSource = "yougetsignal"
		return result, nil
	}

	// Try HackerTarget
	domains = hackerTarget(ip)
	if len(domains) > 0 {
		result.ReverseIPDomains = domains
		result.ReverseIPSource = "hackertarget"
		return result, nil
	}

	result.Error = "Reverse IP lookup failed"
	return result, nil
}

func youGetSignal(ip string) []string {
	apiURL := "https://domains.yougetsignal.com/domains.php"
	data := url.Values{"remoteAddress": {ip}}
	client := &http.Client{Timeout: 10 * time.Second}

	resp, err := client.PostForm(apiURL, data)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var response struct {
		DomainList []string `json:"domainList"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil
	}

	var domains []string
	for _, d := range response.DomainList {
		d = strings.TrimSpace(strings.ToLower(d))
		if d != "" {
			domains = append(domains, d)
		}
	}
	return domains
}

func hackerTarget(ip string) []string {
	apiURL := fmt.Sprintf("https://api.hackertarget.com/reverseiplookup/?q=%s", ip)
	client := &http.Client{Timeout: 10 * time.Second}

	resp, err := client.Get(apiURL)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var domains []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "-") && !strings.Contains(line, " ") && strings.Contains(line, ".") {
			domains = append(domains, strings.ToLower(line))
		}
	}
	return domains
}
