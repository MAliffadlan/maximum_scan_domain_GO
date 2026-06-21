package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mectov/domain-probe/internal/config"
	"github.com/mectov/domain-probe/internal/output"
	"github.com/mectov/domain-probe/internal/session"
	"github.com/mectov/domain-probe/pkg/dns"
	"github.com/mectov/domain-probe/pkg/emailsec"
	"github.com/mectov/domain-probe/pkg/exposed"
	"github.com/mectov/domain-probe/pkg/geoip"
	"github.com/mectov/domain-probe/pkg/http"
	"github.com/mectov/domain-probe/pkg/nuclei"
	"github.com/mectov/domain-probe/pkg/ports"
	"github.com/mectov/domain-probe/pkg/related"
	"github.com/mectov/domain-probe/pkg/seo"
	"github.com/mectov/domain-probe/pkg/shodan"
	"github.com/mectov/domain-probe/pkg/ssl"
	"github.com/mectov/domain-probe/pkg/subdomains"
	"github.com/mectov/domain-probe/pkg/wappalyzer"
	"github.com/mectov/domain-probe/pkg/wayback"
	"github.com/mectov/domain-probe/pkg/whois"
)

var Version = "0.5.0"

func main() {
	cfg := config.ParseFlags()

	if !cfg.Quiet {
		output.PrintBanner(cfg.Domain)
		modeText := "Standard scan"
		if cfg.Full {
			modeText = "MAXIMUM SCAN — All modules + 500 subdomains"
		} else if cfg.Deep {
			modeText = "DEEP SCAN — All modules"
		}
		output.PrintSection(fmt.Sprintf("Probing... (%s)", modeText))
		fmt.Printf("  Running modules in parallel...\n\n")
	}

	session.Configure(cfg.Delay, cfg.RandomAgent, cfg.Proxy, cfg.ProxyFile)
	ip, ips := resolveDomain(cfg.Domain)
	cfg.ResolvedIP = ip
	cfg.AllIPs = ips

	if ip == "" && !cfg.Quiet {
		output.PrintWarning("Could not resolve domain")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Timeout)*time.Second)
	defer cancel()

	results := map[string]interface{}{
		"domain": cfg.Domain, "ip": ip, "all_ips": ips,
		"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"version": Version, "deep_scan": cfg.Deep,
	}

	start := time.Now()
	spinner := output.NewSpinner("Modules scanning...", cfg.Quiet)
	spinner.Start()

	var mu sync.Mutex
	var wg sync.WaitGroup
	runMod := func(key string, fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}

	runMod("whois", func() { r, _ := whois.Run(ctx, cfg.Domain); mu.Lock(); results["whois"] = r; mu.Unlock() })
	runMod("dns", func() { r, _ := dns.Run(ctx, cfg.Domain); mu.Lock(); results["dns"] = r; mu.Unlock() })
	runMod("geoip", func() { r, _ := geoip.Run(ctx, ip); mu.Lock(); results["geoip"] = r; mu.Unlock() })
	runMod("seo", func() { r, _ := seo.Run(ctx, cfg.Domain); mu.Lock(); results["seo"] = r; mu.Unlock() })
	runMod("http", func() { r, _ := http.Run(ctx, cfg.Domain); mu.Lock(); results["http"] = r; mu.Unlock() })
	runMod("ports", func() { r, _ := ports.Run(ctx, ip, cfg.Deep); mu.Lock(); results["ports"] = r; mu.Unlock() })
	runMod("subdomains", func() { r, _ := subdomains.Run(ctx, cfg.Domain, cfg.SubdomainCount); mu.Lock(); results["subdomains"] = r; mu.Unlock() })
	runMod("emailsec", func() { r, _ := emailsec.Run(ctx, cfg.Domain); mu.Lock(); results["email_security"] = r; mu.Unlock() })
	runMod("wayback", func() { r, _ := wayback.Run(ctx, cfg.Domain, 30); mu.Lock(); results["wayback"] = r; mu.Unlock() })
	runMod("related", func() { r, _ := related.Run(ctx, cfg.Domain, ip, nil); mu.Lock(); results["related"] = r; mu.Unlock() })
	runMod("exposed", func() { r, _ := exposed.Run(ctx, cfg.Domain); mu.Lock(); results["exposed"] = r; mu.Unlock() })
	runMod("shodan", func() { r, _ := shodan.Run(ctx, ip); mu.Lock(); results["shodan"] = r; mu.Unlock() })
	if ip != "" {
		runMod("ssl", func() { r, _ := ssl.Run(ctx, cfg.Domain, ip); mu.Lock(); results["ssl"] = r; mu.Unlock() })
	}
	wg.Wait()

	// Wappalyzer
	if h, ok := results["http"].(*http.Result); ok && h != nil && h.Error == "" {
		results["wappalyzer"] = wappalyzer.Run([]string{cfg.Domain})
	}
	// Nuclei
	if cfg.RunNuclei {
		if s, ok := results["subdomains"].(*subdomains.Result); ok && s != nil && len(s.Subdomains) > 0 {
			results["nuclei"] = nuclei.Run(s.Subdomains, 30, "high,critical", nil)
		}
	}

	spinner.Stop()
	elapsed := time.Since(start)
	results["elapsed_seconds"] = fmt.Sprintf("%.0f", elapsed.Seconds())

	if !cfg.Quiet {
		displayAll(results, cfg, ip)
	}
	if cfg.OutputFile != "" {
		output.ExportJSON(results, cfg.OutputFile)
	}
}

func displayAll(r map[string]interface{}, cfg *config.Config, ip string) {
	output.PrintSection("Network Summary")
	mode := "Standard"
	if cfg.Deep {
		mode = "DEEP"
	}
	output.PrintKeyValue(map[string]string{
		"Primary IP": ifOr(ip != "", ip, "-"), "All IPs": joinStr(cfg.AllIPs, ", "),
		"Elapsed": fmt.Sprintf("%ss", r["elapsed_seconds"]), "Mode": mode,
	})

	sections := []struct {
		title string
		fn    func(map[string]interface{}) (string, bool)
	}{
		{"WHOIS Lookup", getWhois},
		{"DNS Records", getDNS},
		{"Email Security", getEmailSec},
		{"SSL/TLS Certificate", getSSL},
		{"HTTP Analysis", getHTTP},
		{"IP Geolocation", getGeoIP},
		{"External Intel (Shodan)", getShodan},
		{"Port Scan", getPorts},
		{"Exposed Paths", getExposed},
		{"Subdomain Enumeration", getSubdomains},
		{"Wayback Machine", getWayback},
		{"Related Domains", getRelated},
		{"SEO Analysis", getSEO},
		{"Wappalyzer", getWappalyzer},
		{"Nuclei", getNuclei},
	}

	for _, s := range sections {
		text, show := s.fn(r)
		if !show {
			continue
		}
		if text == "error" {
			continue
		}
		if text != "" {
			fmt.Println(text)
		}
	}

	output.PrintSuccess(fmt.Sprintf("Probe complete — %ss", r["elapsed_seconds"]))
}

// Simple section getters returning display text
func getWhois(r map[string]interface{}) (string, bool) {
	w, ok := r["whois"].(*whois.Result)
	if !ok || w == nil {
		return "", false
	}
	output.PrintSection("WHOIS Lookup")
	if w.Error != "" {
		output.PrintWarning("WHOIS: " + w.Error)
		return "", true
	}
	if w.Owner.Name == "" && w.Owner.Organization == "" {
		output.PrintWarning("No owner info (may be GDPR redacted)")
	}
	output.PrintKeyValue(map[string]string{
		"Registrar": w.Registrar, "Created": w.Created,
		"Expires": w.Expires, "Updated": w.Updated,
	})
	return "", true
}

func getDNS(r map[string]interface{}) (string, bool) {
	d, ok := r["dns"].(*dns.Result)
	if !ok || d == nil {
		return "", false
	}
	output.PrintSection("DNS Records")
	if d.Error != "" {
		output.PrintWarning("DNS: " + d.Error)
		return "", true
	}
	if len(d.A) > 0 {
		output.PrintTable("A Records", []string{"Value"}, toRows(d.A))
	}
	if len(d.MX) > 0 {
		output.PrintTable("MX Records", []string{"Value"}, toRows(d.MX))
	}
	if len(d.NS) > 0 {
		output.PrintTable("NS Records", []string{"Value"}, toRows(d.NS))
	}
	if len(d.TXT) > 0 {
		output.PrintTable("TXT Records", []string{"Value"}, toRows(d.TXT))
	}
	if d.AXFRAttempted {
		rows := make([][]string, len(d.AXFRRecords))
		for i, a := range d.AXFRRecords {
			status := "DENIED"
			if a.Status == "open" {
				status = "OPEN"
			}
			rows[i] = []string{a.Nameserver, status}
		}
		if len(rows) > 0 {
			output.PrintTable("AXFR (Zone Transfer)", []string{"Nameserver", "Status"}, rows)
		}
		if d.AXFROpen {
			output.PrintWarning("AXFR SUCCEEDED — zone transfer OPEN")
		} else {
			output.PrintSuccess("AXFR blocked (secure)")
		}
	}
	return "", true
}

func getEmailSec(r map[string]interface{}) (string, bool) {
	e, ok := r["email_security"].(*emailsec.Result)
	if !ok || e == nil {
		return "", false
	}
	output.PrintSection("Email Security (SPF / DKIM / DMARC)")
	output.PrintKeyValue(map[string]string{
		"SPF": fmtBool(e.SPF.Present), "DMARC": fmtBool(e.DMARC.Present),
		"DKIM": fmt.Sprintf("%s %d selectors", fmtBool(e.DKIM.Present), e.DKIM.KeysFound),
	})
	return "", true
}

func getSSL(r map[string]interface{}) (string, bool) {
	s, ok := r["ssl"].(*ssl.Result)
	if !ok || s == nil {
		return "", false
	}
	output.PrintSection("SSL/TLS Certificate")
	if s.Error != "" {
		output.PrintWarning("SSL: " + s.Error)
		return "", true
	}
	output.PrintKeyValue(map[string]string{
		"Subject": s.Subject["commonName"], "Expires": s.ValidTo[:10],
		"Days Left": fmt.Sprintf("%d", s.DaysLeft), "TLS": s.TLSVersion,
	})
	if len(s.SANs) > 0 {
		output.PrintTable("SANs", []string{"SAN"}, toRows(s.SANs))
	}
	return "", true
}

func getHTTP(r map[string]interface{}) (string, bool) {
	h, ok := r["http"].(*http.Result)
	if !ok || h == nil {
		return "", false
	}
	output.PrintSection("HTTP Analysis")
	if h.Error != "" {
		output.PrintWarning("HTTP: " + h.Error)
		return "", true
	}
	output.PrintKeyValue(map[string]string{
		"URL": h.URL, "Status": fmt.Sprintf("%d", h.StatusCode), "Server": h.Server,
	})
	if len(h.TechDetectResults) > 0 {
		rows := make([][]string, 0, len(h.TechDetectResults))
		for _, f := range h.TechDetectResults {
			rows = append(rows, []string{f.Category, f.Name, f.Version, f.Confidence})
		}
		output.PrintTable("Technologies (Signature)", []string{"Category", "Name", "Version", "Conf"}, rows)
	}
	return "", true
}

func getGeoIP(r map[string]interface{}) (string, bool) {
	g, ok := r["geoip"].(*geoip.Result)
	if !ok || g == nil {
		return "", false
	}
	output.PrintSection("IP Geolocation")
	output.PrintKeyValue(map[string]string{
		"Country": g.Country, "City": g.City, "ISP": g.ISP, "AS": g.AS,
	})
	return "", true
}

func getShodan(r map[string]interface{}) (string, bool) {
	s, ok := r["shodan"].(*shodan.Result)
	if !ok || s == nil || s.Error != "" {
		return "", false
	}
	output.PrintSection("External Intel (Shodan)")
	if len(s.Ports) > 0 {
		ps := make([]string, len(s.Ports))
		for i, p := range s.Ports { ps[i] = fmt.Sprintf("%d", p) }
		output.PrintKeyValue(map[string]string{"Ports": strings.Join(ps, ", ")})
	}
	if len(s.Vulns) > 0 {
		output.PrintWarning("CVEs: " + strings.Join(s.Vulns, ", "))
	}
	return "", true
}

func getPorts(r map[string]interface{}) (string, bool) {
	p, ok := r["ports"].(*ports.Result)
	if !ok || p == nil {
		return "", false
	}
	output.PrintSection("Port Scan")
	if len(p.OpenPorts) == 0 {
		output.PrintKeyValue(map[string]string{"Open": "None"})
		return "", true
	}
	rows := make([][]string, len(p.OpenPorts))
	for i, port := range p.OpenPorts {
		ver := ifOr(port.Version != "", port.Version, "—")
		rows[i] = []string{fmt.Sprintf("%d", port.Port), port.Service, ver}
	}
	output.PrintTable("Open Ports", []string{"Port", "Service", "Version"}, rows)
	return "", true
}

func getExposed(r map[string]interface{}) (string, bool) {
	e, ok := r["exposed"].(*exposed.Result)
	if !ok || e == nil {
		return "", false
	}
	output.PrintSection("Exposed Paths")
	output.PrintKeyValue(map[string]string{
		"Checked": fmt.Sprintf("%d", e.TotalChecked),
		"Critical": fmt.Sprintf("%d", e.ScanSummary["critical"]),
		"High": fmt.Sprintf("%d", e.ScanSummary["high"]),
	})
	if len(e.Findings) > 0 {
		rows := make([][]string, len(e.Findings))
		for i, f := range e.Findings {
			rows[i] = []string{
				strings.ToUpper(f.Severity), f.Path,
				fmt.Sprintf("%d", f.StatusCode), f.Description,
			}
		}
		output.PrintTable("Paths", []string{"Sev", "Path", "Status", "Desc"}, rows)
	} else {
		output.PrintSuccess("No sensitive paths exposed")
	}
	return "", true
}

func getSubdomains(r map[string]interface{}) (string, bool) {
	s, ok := r["subdomains"].(*subdomains.Result)
	if !ok || s == nil {
		return "", false
	}
	output.PrintSection("Subdomain Enumeration")
	output.PrintKeyValue(map[string]string{
		"Count": fmt.Sprintf("%d", s.Count), "Source": s.Source,
	})
	if s.WildcardDetected {
		output.PrintWarning("Wildcard: " + strings.Join(s.WildcardIPs, ", "))
	}
	return "", true
}

func getWayback(r map[string]interface{}) (string, bool) {
	w, ok := r["wayback"].(*wayback.Result)
	if !ok || w == nil {
		return "", false
	}
	output.PrintSection("Wayback Machine")
	if w.Error != "" {
		output.PrintWarning(w.Error)
		return "", true
	}
	output.PrintKeyValue(map[string]string{
		"First": w.FirstSnapshot, "Last": w.LastSnapshot,
		"Snapshots": fmt.Sprintf("%d", len(w.Snapshots)),
	})
	return "", true
}

func getRelated(r map[string]interface{}) (string, bool) {
	rel, ok := r["related"].(*related.Result)
	if !ok || rel == nil || rel.Error != "" {
		return "", false
	}
	output.PrintSection("Related Domains")
	output.PrintKeyValue(map[string]string{
		"Same IP": fmt.Sprintf("%d domains", len(rel.ReverseIPDomains)),
	})
	return "", true
}

func getSEO(r map[string]interface{}) (string, bool) {
	s, ok := r["seo"].(*seo.Result)
	if !ok || s == nil {
		return "", false
	}
	output.PrintSection("SEO Analysis")
	if s.RobotsTxt.Exists {
		output.PrintKeyValue(map[string]string{"robots.txt": "Found"})
	}
	if s.Sitemap.Exists {
		output.PrintKeyValue(map[string]string{"Sitemap": fmt.Sprintf("Found (%d URLs)", s.Sitemap.URLCount)})
	}
	return "", true
}

func getWappalyzer(r map[string]interface{}) (string, bool) {
	w, ok := r["wappalyzer"].(*wappalyzer.Result)
	if !ok || w == nil || len(w.Findings) == 0 {
		return "", false
	}
	output.PrintSection("Wappalyzer Technologies")
	rows := make([][]string, len(w.Findings))
	for i, f := range w.Findings {
		rows[i] = []string{f.Category, f.Name, f.Version}
	}
	output.PrintTable("", []string{"Category", "Technology", "Version"}, rows)
	return "", true
}

func getNuclei(r map[string]interface{}) (string, bool) {
	n, ok := r["nuclei"].(*nuclei.Result)
	if !ok || n == nil || len(n.Findings) == 0 {
		return "", false
	}
	output.PrintSection("Nuclei Vulnerabilities")
	for _, f := range n.Findings {
		icon := "⚪"
		if f.Severity == "critical" { icon = "🔴" }
		if f.Severity == "high" { icon = "🟠" }
		output.PrintWarning(fmt.Sprintf("%s [%s] %s", icon, strings.ToUpper(f.Severity), f.Name))
		fmt.Printf("       %s\n", f.URL)
	}
	return "", true
}

func resolveDomain(domain string) (string, []string) {
	clean := domain
	clean = strings.TrimPrefix(clean, "https://")
	clean = strings.TrimPrefix(clean, "http://")
	clean = strings.Split(clean, "/")[0]
	clean = strings.Split(clean, ":")[0]

	ips, err := net.LookupIP(clean)
	if err != nil {
		return "", nil
	}
	var ipv4s, unique []string
	for _, ip := range ips {
		if ipv4 := ip.To4(); ipv4 != nil {
			ipv4s = append(ipv4s, ipv4.String())
		}
	}
	seen := make(map[string]bool)
	for _, ip := range ipv4s {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}
	if len(unique) == 0 {
		return "", nil
	}
	return unique[0], unique
}

func joinStr(elems []string, sep string) string {
	if len(elems) == 0 {
		return "(none)"
	}
	return strings.Join(elems, sep)
}

func ifOr(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}

func toRows(items []string) [][]string {
	rows := make([][]string, len(items))
	for i, item := range items {
		rows[i] = []string{item}
	}
	return rows
}

func fmtBool(b bool) string {
	if b {
		return "✅"
	}
	return "❌"
}

func init() {
	os.Setenv("WHOIS_DISABLE_COLOR", "1")
}
