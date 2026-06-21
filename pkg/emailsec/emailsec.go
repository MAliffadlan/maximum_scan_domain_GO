package emailsec

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Result struct {
	SPF   SPFResult   `json:"spf"`
	DMARC DMARCResult `json:"dmarc"`
	DKIM  DKIMResult  `json:"dkim"`
	BIMI  BIMIResult  `json:"bimi"`
	Error string      `json:"error,omitempty"`
}

type SPFResult struct {
	Present   bool     `json:"present"`
	Record    string   `json:"record,omitempty"`
	Qualifier string   `json:"qualifier,omitempty"`
	Includes  []string `json:"includes"`
	IP4       []string `json:"ip4"`
	Valid     bool     `json:"valid"`
}

type DMARCResult struct {
	Present  bool   `json:"present"`
	Record   string `json:"record,omitempty"`
	Policy   string `json:"policy,omitempty"`
	Valid    bool   `json:"valid"`
}

type DKIMResult struct {
	Present        bool     `json:"present"`
	SelectorsFound []string `json:"selectors_found"`
	KeysFound      int      `json:"keys_found"`
}

type BIMIResult struct {
	Present  bool   `json:"present"`
	LogoURL  string `json:"logo_url,omitempty"`
}

var dkimSelectors = []string{
	"google", "default", "mail", "selector1", "selector2",
	"dkim", "k1", "mandrill", "amazonses", "sendgrid",
	"mailgun", "sparkpost", "postmark",
}

func queryTXT(name string) []string {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	client := &dns.Client{Timeout: 5 * time.Second}
	r, _, err := client.Exchange(m, "1.1.1.1:53")
	if err != nil || r.Rcode != dns.RcodeSuccess {
		return nil
	}
	var results []string
	for _, ans := range r.Answer {
		if txt, ok := ans.(*dns.TXT); ok {
			results = append(results, strings.Join(txt.Txt, " "))
		}
	}
	return results
}

func Run(ctx context.Context, domain string) (*Result, error) {
	result := &Result{}

	// SPF
	records := queryTXT(domain)
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(rec), "v=spf1") {
			result.SPF.Present = true
			result.SPF.Record = rec
			parts := strings.Fields(rec)
			for _, p := range parts[1:] {
				p = strings.ToLower(p)
				switch {
				case p == "-all":
					result.SPF.Qualifier = "-all"
				case p == "~all":
					result.SPF.Qualifier = "~all"
				case p == "?all":
					result.SPF.Qualifier = "?all"
				case p == "+all" || p == "all":
					result.SPF.Qualifier = "+all"
				case strings.HasPrefix(p, "include:"):
					result.SPF.Includes = append(result.SPF.Includes, p[8:])
				case strings.HasPrefix(p, "ip4:"):
					result.SPF.IP4 = append(result.SPF.IP4, p[4:])
				}
			}
			result.SPF.Valid = len(parts) > 1
			break
		}
	}

	// DMARC
	records = queryTXT("_dmarc." + domain)
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(rec), "v=dmarc1") {
			result.DMARC.Present = true
			result.DMARC.Record = rec
			parts := strings.Split(rec, ";")
			for _, part := range parts {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "p=") {
					result.DMARC.Policy = part[2:]
				}
			}
			result.DMARC.Valid = true
			break
		}
	}

	// DKIM
	for _, sel := range dkimSelectors {
		records = queryTXT(sel + "._domainkey." + domain)
		for _, rec := range records {
			if strings.HasPrefix(strings.ToLower(rec), "v=dkim1") {
				result.DKIM.Present = true
				result.DKIM.SelectorsFound = append(result.DKIM.SelectorsFound, sel)
				result.DKIM.KeysFound++
				break
			}
		}
	}

	// BIMI
	records = queryTXT("default._bimi." + domain)
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(rec), "v=bimi1") {
			result.BIMI.Present = true
			for _, part := range strings.Split(rec, ";") {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "l=") {
					result.BIMI.LogoURL = part[2:]
				}
			}
			break
		}
	}

	return result, nil
}

func fmtBool(b bool) string {
	if b {
		return "✅"
	}
	return "❌"
}
