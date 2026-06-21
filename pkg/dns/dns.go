package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Result holds DNS query results
type Result struct {
	A      []string `json:"a"`
	AAAA   []string `json:"aaaa"`
	MX     []string `json:"mx"`
	NS     []string `json:"ns"`
	TXT    []string `json:"txt"`
	CNAME  []string `json:"cname"`
	SOA    []string `json:"soa"`
	CAA    []string `json:"caa"`
	SRV    []string `json:"srv"`
	AuthNS []string `json:"authoritative_nameservers"`

	AXFRAttempted bool          `json:"axfr_attempted"`
	AXFROpen      bool          `json:"axfr_success"`
	AXFRRecords   []AXFRResult `json:"axfr_records"`
	Error         string        `json:"error,omitempty"`
}

type AXFRResult struct {
	Nameserver string `json:"nameserver"`
	Status     string `json:"status"`
}

var recordTypes = []struct {
	Name string
	Type uint16
}{
	{"A", dns.TypeA},
	{"AAAA", dns.TypeAAAA},
	{"MX", dns.TypeMX},
	{"NS", dns.TypeNS},
	{"TXT", dns.TypeTXT},
	{"CNAME", dns.TypeCNAME},
	{"SOA", dns.TypeSOA},
	{"CAA", dns.TypeCAA},
	{"SRV", dns.TypeSRV},
}

// Run performs all DNS queries
func Run(ctx context.Context, domain string) (*Result, error) {
	result := &Result{}
	domain = cleanDomain(domain)

	if domain == "" {
		result.Error = "empty domain"
		return result, nil
	}

	client := &dns.Client{
		Timeout: 5 * time.Second,
	}

	// Use system resolver
	config, _ := dns.ClientConfigFromFile("/etc/resolv.conf")
	if config == nil {
		config = &dns.ClientConfig{
			Servers: []string{"1.1.1.1", "8.8.8.8"},
		}
	}

	// Query each record type
	for _, rt := range recordTypes {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(domain), rt.Type)

		for _, server := range config.Servers {
			addr := net.JoinHostPort(server, config.Port)
			r, _, err := client.ExchangeContext(ctx, m, addr)
			if err != nil {
				continue
			}

			if r.Rcode != dns.RcodeSuccess {
				continue
			}

			for _, ans := range r.Answer {
				switch rec := ans.(type) {
				case *dns.A:
					result.A = append(result.A, rec.A.String())
				case *dns.AAAA:
					result.AAAA = append(result.AAAA, rec.AAAA.String())
				case *dns.MX:
					result.MX = append(result.MX, fmt.Sprintf("%d %s", rec.Preference, rec.Mx))
				case *dns.NS:
					result.NS = append(result.NS, rec.Ns)
				case *dns.TXT:
					result.TXT = append(result.TXT, strings.Join(rec.Txt, " "))
				case *dns.CNAME:
					result.CNAME = append(result.CNAME, rec.Target)
				case *dns.SOA:
					result.SOA = append(result.SOA, fmt.Sprintf("%s %s %d %d %d %d %d",
						rec.Ns, rec.Mbox, rec.Serial, rec.Refresh, rec.Retry, rec.Expire, rec.Minttl))
				case *dns.CAA:
					result.CAA = append(result.CAA, fmt.Sprintf("%d %s %s", rec.Flag, rec.Tag, rec.Value))
				case *dns.SRV:
					result.SRV = append(result.SRV, fmt.Sprintf("%d %d %d %s", rec.Priority, rec.Weight, rec.Port, rec.Target))
				}
			}
			break // Successfully queried this type
		}
	}

	// Get authoritative nameservers
	authNS, _ := getAuthNS(domain, config)
	result.AuthNS = authNS

	// AXFR attempt
	result.AXFRAttempted = true
	for _, ns := range authNS {
		status := attemptAXFR(domain, ns)
		result.AXFRRecords = append(result.AXFRRecords, AXFRResult{
			Nameserver: ns,
			Status:     status,
		})
		if status == "open" {
			result.AXFROpen = true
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
	domain = strings.TrimSuffix(domain, ".")
	return domain
}

func getAuthNS(domain string, config *dns.ClientConfig) ([]string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeNS)

	client := &dns.Client{Timeout: 5 * time.Second}
	for _, server := range config.Servers {
		addr := net.JoinHostPort(server, config.Port)
		r, _, err := client.Exchange(m, addr)
		if err != nil {
			continue
		}
		if r.Rcode != dns.RcodeSuccess {
			continue
		}

		var nsList []string
		for _, ans := range r.Answer {
			if ns, ok := ans.(*dns.NS); ok {
				nsList = append(nsList, strings.TrimSuffix(ns.Ns, "."))
			}
		}
		if len(nsList) > 0 {
			return nsList, nil
		}
	}
	return nil, fmt.Errorf("no NS records found")
}

func attemptAXFR(domain, nameserver string) string {
	// Resolve nameserver IP
	nsIPs, err := net.LookupIP(nameserver)
	if err != nil || len(nsIPs) == 0 {
		return "error"
	}

	nsAddr := net.JoinHostPort(nsIPs[0].String(), "53")
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(domain))

	transfer := new(dns.Transfer)
	ch, err := transfer.In(m, nsAddr)
	if err != nil {
		return "denied"
	}

	// Try to read at least one record
	select {
	case envel, ok := <-ch:
		if !ok {
			return "denied"
		}
		if envel.Error != nil {
			return "denied"
		}
		if len(envel.RR) > 0 {
			return "open"
		}
		return "denied"
	case <-time.After(5 * time.Second):
		return "denied"
	}
}
