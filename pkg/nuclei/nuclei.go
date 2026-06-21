package nuclei

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
)

type Finding struct {
	Template  string   `json:"template"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	URL       string   `json:"url"`
	Extracted []string `json:"extracted,omitempty"`
}

type Result struct {
	Findings []Finding `json:"findings"`
}

func Run(subdomains []string, concurrency int, severity string, techTags []string) *Result {
	result := &Result{}

	path, err := exec.LookPath("nuclei")
	if err != nil {
		return result
	}

	if len(subdomains) == 0 {
		return result
	}

	// Write subdomains to temp file
	tmpFile := "/tmp/probe-nuclei-input.txt"
	f, err := os.Create(tmpFile)
	if err != nil {
		return result
	}
	for _, sub := range subdomains {
		if !strings.HasPrefix(sub, "http") {
			f.WriteString("https://" + sub + "\n")
		} else {
			f.WriteString(sub + "\n")
		}
	}
	f.Close()
	defer os.Remove(tmpFile)

	// Build command
	args := []string{"-l", tmpFile, "-json", "-silent", "-c", "30", "-stats", "-j", "-severity", "high,critical"}
	for _, tag := range techTags {
		args = append(args, "-itags", tag)
	}

	cmd := exec.Command(path, args...)
	output, err := cmd.Output()
	if err != nil {
		return result
	}

	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		if line == "" {
			continue
		}
		var data struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
			MatchedAt  string   `json:"matched-at"`
			Extracted  []string `json:"extracted-results"`
			Type       string   `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &data); err != nil {
			continue
		}
		result.Findings = append(result.Findings, Finding{
			Template:  data.TemplateID,
			Name:      data.Info.Name,
			Severity:  data.Info.Severity,
			URL:       data.MatchedAt,
			Extracted: data.Extracted,
		})
	}

	return result
}
