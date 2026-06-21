package subdomains

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Result holds subdomain discoveries
type Result struct {
	Subdomains       []string `json:"subdomains"`
	Source           string   `json:"source"`
	Count            int      `json:"count"`
	WildcardDetected bool     `json:"wildcard_detected"`
	WildcardIPs      []string `json:"wildcard_ips"`
	Error            string   `json:"error,omitempty"`
}

var wordlist = []string{
	"www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
	"admin", "api", "dev", "staging", "test", "app", "blog", "shop",
	"secure", "vpn", "portal", "remote", "support", "status", "cdn",
	"cloud", "store", "billing", "beta", "demo", "forum", "help",
	"host", "imap", "login", "mobile", "mx", "m", "news", "server",
	"web", "cpanel", "whm", "autodiscover", "docs", "git", "jenkins",
	"ci", "build", "deploy", "monitor", "backup", "db", "mysql",
	"redis", "elastic", "search", "logs", "health", "ping", "gateway",
	"proxy", "firewall", "lb", "assets", "static", "media", "files",
	"download", "upload", "chat", "wiki", "calendar", "mail1", "mail2",
	"mx1", "mx2", "smtp1", "smtp2", "ns3", "ns4", "dns1", "dns2",
	"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
	"n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
	"access", "account", "accounts", "analytics", "archive", "auth",
	"beta", "billing", "board", "business", "career", "careers",
	"cart", "checkout", "client", "clients", "community", "config",
	"connect", "console", "contact", "control", "crm", "custom",
	"customer", "dashboard", "data", "default", "design", "desk",
	"directory", "dmarc", "dns", "downloads", "drive", "drupal",
	"ecommerce", "editor", "erp", "event", "events", "export",
	"extranet", "faq", "feedback", "file", "finance", "flash",
	"form", "forms", "forums", "free", "gate", "gov", "graphql",
	"group", "groups", "hadoop", "hardware", "home", "hq", "hr",
	"iis", "img", "index", "info", "install", "intranet", "invoice",
	"issues", "jabber", "java", "jira", "job", "jobs", "kafka",
	"knowledgebase", "lab", "labs", "ldap", "learning", "library",
	"linux", "live", "load", "local", "manager", "manual", "maven",
	"meet", "meeting", "member", "members", "memory", "menu",
	"message", "messenger", "migration", "mirror", "monitoring",
	"multi", "nagios", "net", "network", "newsletter", "noc",
	"notification", "ns0", "ns5", "ns6", "ns7", "ns8", "ns9",
	"ntp", "official", "online", "open", "oracle", "order",
	"partner", "partners", "payment", "payments", "pc", "pdf",
	"performance", "php", "phpmyadmin", "planning", "plugin",
	"pop3", "pr", "press", "printer", "private", "prod", "product",
	"production", "products", "profile", "profiles", "project",
	"projects", "promo", "protect", "protection", "proxy", "public",
	"publish", "qa", "queries", "query", "radius", "recover",
	"recovery", "redirect", "reference", "register", "registration",
	"release", "reports", "repos", "repository", "request", "research",
	"resource", "resources", "review", "reviews", "rss", "sale",
	"sales", "sandbox", "saas", "sap", "school", "screenshot",
	"screenshots", "script", "search", "secure", "security", "senior",
	"server", "service", "services", "setup", "sftp", "sign", "signin",
	"signup", "site", "sitemap", "sms", "snmp", "soap", "social",
	"soft", "software", "solution", "solutions", "spa", "space",
	"sql", "ssh", "ssl", "stage", "start", "static", "static1",
	"storage", "sub", "subdomain", "survey", "svn", "sync", "syslog",
	"tablet", "talk", "task", "team", "teams", "tech", "terminal",
	"test1", "testing", "time", "track", "tracking", "training",
	"trans", "transfer", "translate", "tv", "twitter", "uat",
	"update", "updates", "upgrade", "upload", "url", "usage",
	"user", "users", "validation", "video", "videos", "view",
	"virtual", "vision", "vmware", "vote", "vpn", "warehouse",
	"watch", "webapp", "webcam", "webcache", "webex", "webfonts",
	"webmail", "webmaster", "webmin", "webservice", "website",
	"websites", "websphere", "wifi", "win", "windows", "wireless",
	"wordpress", "work", "worker", "workflow", "works", "workshop",
	"wp", "wp-admin", "wpad", "wysiwyg", "xchange", "xml", "xmpp",
	"xmp", "yaml", "year", "youtube", "zen", "zend", "zero", "zip",
	"zone", "zoom",
}

func Run(ctx context.Context, domain string, bruteCount int) (*Result, error) {
	result := &Result{}
	domain = cleanDomain(domain)

	if domain == "" {
		result.Error = "empty domain"
		return result, nil
	}

	// Passive sources
	allSubs := make(map[string]bool)

	// crt.sh
	if subs := fetchCRTSH(domain); len(subs) > 0 {
		for _, s := range subs {
			allSubs[s] = true
		}
		result.Source = "crt.sh"
	}

	// AlienVault
	if subs := fetchAlienVault(domain); len(subs) > 0 {
		for _, s := range subs {
			allSubs[s] = true
		}
		result.Source = "crt.sh+alienvault"
	}

	// BufferOver
	if subs := fetchBufferOver(domain); len(subs) > 0 {
		for _, s := range subs {
			allSubs[s] = true
		}
		result.Source = "crt.sh+alienvault+bufferover"
	}

	// Subfinder (optional binary)
	if subs := fetchSubfinder(domain); len(subs) > 0 {
		for _, s := range subs {
			allSubs[s] = true
		}
		result.Source += "+subfinder"
	}

	// Brute-force
	if bruteCount > 0 {
		wildcardIPs := detectWildcard(domain)
		if len(wildcardIPs) > 0 {
			result.WildcardDetected = true
			result.WildcardIPs = wildcardIPs
		}

		limit := bruteCount
		if limit > len(wordlist) {
			limit = len(wordlist)
		}

		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 20)

		for i := 0; i < limit; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int) {
				defer wg.Done()
				defer func() { <-sem }()
				fqdn := wordlist[idx] + "." + domain

				if resolveSubdomain(fqdn, wildcardIPs) {
					mu.Lock()
					allSubs[fqdn] = true
					mu.Unlock()
				}
			}(i)
		}
		wg.Wait()

		if strings.Contains(result.Source, "crt.sh") {
			result.Source += "+brute"
		} else {
			result.Source = "brute"
		}
	}

	for s := range allSubs {
		result.Subdomains = append(result.Subdomains, s)
	}
	sortStrings(result.Subdomains)
	result.Count = len(result.Subdomains)

	return result, nil
}

func cleanDomain(domain string) string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.Split(domain, "/")[0]
	domain = strings.Split(domain, ":")[0]
	domain = strings.TrimSuffix(domain, ".")
	return domain
}

// ── Passive Sources ──────────────────────────────────

func fetchCRTSH(domain string) []string {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	body, err := httpGet(url, 15)
	if err != nil {
		return nil
	}

	var entries []map[string]interface{}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var results []string

	for _, entry := range entries {
		nv, ok := entry["name_value"].(string)
		if !ok {
			continue
		}
		for _, name := range strings.Split(nv, "\n") {
			name = strings.TrimSpace(strings.ToLower(name))
			name = strings.TrimLeft(name, "*.")
			name = strings.TrimLeft(name, ".")
			if name != "" && (name == domain || strings.HasSuffix(name, "."+domain)) {
				if !seen[name] {
					seen[name] = true
					results = append(results, name)
				}
			}
		}
	}
	return results
}

func fetchAlienVault(domain string) []string {
	url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", domain)
	body, err := httpGet(url, 15)
	if err != nil {
		return nil
	}

	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil
	}

	passiveDNS, ok := data["passive_dns"].([]interface{})
	if !ok {
		return nil
	}

	var results []string
	for _, entry := range passiveDNS {
		e, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		hostname, ok := e["hostname"].(string)
		if ok && hostname != "" {
			results = append(results, strings.ToLower(hostname))
		}
	}
	return results
}

func fetchBufferOver(domain string) []string {
	url := fmt.Sprintf("https://dns.bufferover.run/dns?q=.%s", domain)
	body, err := httpGet(url, 15)
	if err != nil {
		return nil
	}

	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var results []string

	for _, key := range []string{"FDNS_A", "RDNS"} {
		entries, ok := data[key].([]interface{})
		if !ok {
			continue
		}
		for _, entry := range entries {
			line, ok := entry.(string)
			if !ok {
				continue
			}
			parts := strings.Split(line, ",")
			if len(parts) >= 2 {
				host := strings.TrimSpace(parts[1])
				host = strings.TrimSuffix(host, ".")
				host = strings.ToLower(host)
				if strings.HasSuffix(host, "."+domain) && !seen[host] {
					seen[host] = true
					results = append(results, host)
				}
			}
		}
	}
	return results
}

func fetchSubfinder(domain string) []string {
	path, err := exec.LookPath("subfinder")
	if err != nil {
		return nil
	}

	cmd := exec.Command(path, "-d", domain, "-silent")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	var results []string
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(strings.ToLower(line))
		if line != "" && strings.HasSuffix(line, "."+domain) {
			results = append(results, line)
		}
	}
	return results
}

func httpGet(url string, timeout int) ([]byte, error) {
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DomainProbe/2.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// ── Wildcard Detection ───────────────────────────────

func detectWildcard(domain string) []string {
	var wg sync.WaitGroup
	var mu sync.Mutex
	ips := make(map[string]int)
	resolved := 0

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			randStr := randomString(10)
			fqdn := randStr + "." + domain

			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(fqdn), dns.TypeA)

			client := &dns.Client{Timeout: 3 * time.Second}
			r, _, err := client.Exchange(m, "1.1.1.1:53")
			if err != nil {
				return
			}
			if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
				return
			}

			mu.Lock()
			resolved++
			for _, ans := range r.Answer {
				if a, ok := ans.(*dns.A); ok {
					ips[a.A.String()]++
				}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if resolved < 3 {
		return nil
	}

	var result []string
	for ip := range ips {
		result = append(result, ip)
	}
	return result
}

// ── DNS Resolve ──────────────────────────────────────

func resolveSubdomain(fqdn string, wildcardIPs []string) bool {
	// Check if wildcard
	wildcardSet := make(map[string]bool)
	for _, ip := range wildcardIPs {
		wildcardSet[ip] = true
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), dns.TypeA)

	client := &dns.Client{Timeout: 2 * time.Second}
	r, _, err := client.Exchange(m, "1.1.1.1:53")
	if err != nil {
		return false
	}
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
		return false
	}

	// Check wildcard filter
	if len(wildcardSet) > 0 {
		for _, ans := range r.Answer {
			if a, ok := ans.(*dns.A); ok {
				if wildcardSet[a.A.String()] {
					return false
				}
			}
		}
	}

	return true
}

func randomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	result := make([]byte, n)
	for i := range result {
		idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		result[i] = letters[idx.Int64()]
	}
	return string(result)
}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[i] > s[j] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}
