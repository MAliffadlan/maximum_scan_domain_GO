package techdetect

import (
	"net/http"
	"regexp"
	"strings"
)

// Signature represents a technology detection pattern
type Signature struct {
	Name       string
	Categories []string
	Implies    []string
	URL        []string
	Headers    map[string]string
	Cookies    map[string]string
	Meta       map[string]string
	HTML       []string
	Body       []string
	Version    []VersionRule
}

type VersionRule struct {
	Source  string // "header", "url", "body", "meta"
	Pattern string
	Group   int
}

// Finding holds a detected technology
type Finding struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Version    string `json:"version,omitempty"`
	Confidence string `json:"confidence"`
}

// Result holds all detected technologies
type Result struct {
	Findings []Finding `json:"findings"`
}

// Detect runs signature-based tech detection
func Detect(url string, headers map[string]string, cookies []*http.Cookie, body string) *Result {
	result := &Result{}

	for _, sig := range Signatures {
		score := 0
		maxScore := 0
		version := ""

		// URL patterns (weight 2)
		if len(sig.URL) > 0 {
			maxScore += 2
			if matchAny(url, sig.URL) {
				score += 2
				version = extractVersionFrom("url", url, sig.Version)
			}
		}

		// Header patterns (weight 3)
		if len(sig.Headers) > 0 {
			maxScore += 3
			if matchHeaders(headers, sig.Headers) {
				score += 3
				if v := extractVersionFrom("header", joinHeaders(headers), sig.Version); v != "" {
					version = v
				}
			}
		}

		// Cookie patterns (weight 2)
		if len(sig.Cookies) > 0 {
			maxScore += 2
			if matchCookies(cookies, sig.Cookies) {
				score += 2
			}
		}

		// Meta patterns (weight 3)
		if len(sig.Meta) > 0 {
			maxScore += 3
			if v := matchMeta(body, sig.Meta); v != "" {
				score += 3
				if version == "" {
					version = v
				}
			}
		}

		// HTML patterns (weight 2)
		if len(sig.HTML) > 0 {
			maxScore += 2
			if matchAny(body, sig.HTML) {
				score += 2
			}
		}

		// Body patterns (weight 2)
		if len(sig.Body) > 0 {
			maxScore += 2
			if matchAny(body, sig.Body) {
				score += 2
				if v := extractVersionFrom("body", body, sig.Version); v != "" && version == "" {
					version = v
				}
			}
		}

		if score <= 0 {
			continue
		}

		confidence := "possible"
		pct := (score * 100) / maxScore
		if pct >= 80 {
			confidence = "certain"
		} else if pct >= 50 {
			confidence = "probable"
		}

		for _, cat := range sig.Categories {
			result.Findings = append(result.Findings, Finding{
				Name:       sig.Name,
				Category:   cat,
				Version:    version,
				Confidence: confidence,
			})
		}

		// Implied technologies
		for _, implied := range sig.Implies {
			result.Findings = append(result.Findings, Finding{
				Name:       implied,
				Category:   "Implied",
				Confidence: "implied",
			})
		}
	}

	return result
}

func matchAny(text string, patterns []string) bool {
	for _, pat := range patterns {
		matched, err := regexp.MatchString(pat, text)
		if err == nil && matched {
			return true
		}
	}
	return false
}

func matchHeaders(headers map[string]string, patterns map[string]string) bool {
	for hname, hpat := range patterns {
		val, ok := headers[strings.ToLower(hname)]
		if !ok || val == "" {
			continue
		}
		if hpat == "." {
			return true
		}
		matched, err := regexp.MatchString(hpat, val)
		if err == nil && matched {
			return true
		}
	}
	return false
}

func matchCookies(cookies []*http.Cookie, patterns map[string]string) bool {
	for _, c := range cookies {
		cname := strings.ToLower(c.Name)
		for pname := range patterns {
			pnameLower := strings.ToLower(pname)
			if cname == pnameLower || strings.HasPrefix(cname, pnameLower) || strings.HasPrefix(pnameLower, cname) {
				return true
			}
		}
	}
	return false
}

func matchMeta(body string, patterns map[string]string) string {
	for mname, mpat := range patterns {
		re := regexp.MustCompile(`<meta\s[^>]*` + regexp.QuoteMeta(mname) + `[^>]*content=["']([^"']+)["']`)
		matches := re.FindStringSubmatch(body)
		if len(matches) >= 2 {
			val := matches[1]
			verRe, err := regexp.Compile(mpat)
			if err == nil {
				verMatch := verRe.FindStringSubmatch(val)
				if len(verMatch) >= 2 {
					return verMatch[1]
				}
			}
			return val
		}
	}
	return ""
}

func extractVersionFrom(source, text string, rules []VersionRule) string {
	for _, rule := range rules {
		if rule.Source != source {
			continue
		}
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			continue
		}
		matches := re.FindStringSubmatch(text)
		if len(matches) > rule.Group {
			return matches[rule.Group]
		}
	}
	return ""
}

func joinHeaders(headers map[string]string) string {
	var parts []string
	for k, v := range headers {
		parts = append(parts, k+":"+v)
	}
	return strings.Join(parts, "\n")
}
