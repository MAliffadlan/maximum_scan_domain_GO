package shodan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Result struct {
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	Tags      []string `json:"tags"`
	CPEs      []string `json:"cpes"`
	Vulns     []string `json:"vulns"`
	Error     string   `json:"error,omitempty"`
}

type shodanResponse struct {
	Ports     []int              `json:"ports"`
	Hostnames []string           `json:"hostnames"`
	Tags      []string           `json:"tags"`
	CPEs      []string           `json:"cpes"`
	Vulns     map[string]string `json:"vulns"`
}

func Run(ctx context.Context, ip string) (*Result, error) {
	result := &Result{}
	if ip == "" {
		result.Error = "no IP provided"
		return result, nil
	}

	client := &http.Client{Timeout: 10 * time.Second}
	url := fmt.Sprintf("https://internetdb.shodan.io/%s", ip)

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("User-Agent", "DomainProbe/2.0")

	resp, err := client.Do(req)
	if err != nil {
		result.Error = fmt.Sprintf("Shodan request failed: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var data shodanResponse
	if err := json.Unmarshal(body, &data); err != nil {
		result.Error = "Shodan returned invalid data"
		return result, nil
	}

	result.Ports = data.Ports
	result.Hostnames = data.Hostnames
	result.Tags = data.Tags
	result.CPEs = data.CPEs

	for vuln := range data.Vulns {
		result.Vulns = append(result.Vulns, vuln)
	}

	return result, nil
}

func (r *Result) FormatTags() string {
	var parts []string
	for _, t := range r.Tags {
		parts = append(parts, fmt.Sprintf("• %s", t))
	}
	return strings.Join(parts, ", ")
}
