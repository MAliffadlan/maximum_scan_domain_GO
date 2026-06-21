package wappalyzer

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
)

type Finding struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Version    string `json:"version,omitempty"`
	Confidence string `json:"confidence"`
}

type Result struct {
	Findings []Finding `json:"findings"`
}

func Run(urls []string) *Result {
	result := &Result{}

	path, err := exec.LookPath("webanalyze")
	if err != nil {
		return result
	}

	appsFile := os.ExpandEnv("$HOME/.local/bin/technologies.json")
	if !fileExists(appsFile) {
		return result
	}

	// Run webanalyze against first URL
	url := urls[0]
	if !strings.HasPrefix(url, "http") {
		url = "https://" + url
	}

	cmd := exec.Command(path, "-host", url, "-apps", appsFile, "-output", "json")
	output, err := cmd.Output()
	if err != nil {
		return result
	}

	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		if line == "" {
			continue
		}
		var data struct {
			Matches []struct {
				App        string   `json:"app"`
				Categories []string `json:"categories"`
				Version    string   `json:"version"`
			} `json:"matches"`
		}
		if err := json.Unmarshal([]byte(line), &data); err != nil {
			continue
		}
		for _, m := range data.Matches {
			for _, cat := range m.Categories {
				v := m.Version
				if v == "" {
					v = ""
				}
				result.Findings = append(result.Findings, Finding{
					Name: m.App, Category: cat,
					Version: v, Confidence: "certain",
				})
			}
		}
	}

	return result
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
