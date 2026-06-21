package whois

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/likexian/whois"
	whoisparser "github.com/likexian/whois-parser"
)

// Owner holds registrant information
type Owner struct {
	Name         string `json:"name,omitempty"`
	Organization string `json:"organization,omitempty"`
	Address      string `json:"address,omitempty"`
	City         string `json:"city,omitempty"`
	State        string `json:"state,omitempty"`
	PostalCode   string `json:"postal_code,omitempty"`
	Country      string `json:"country,omitempty"`
	Phone        string `json:"phone,omitempty"`
	Email        string `json:"email,omitempty"`
}

// Contact holds admin/tech contact information
type Contact struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Phone string `json:"phone,omitempty"`
}

// Result holds the WHOIS lookup result
type Result struct {
	Registrar    string   `json:"registrar"`
	Created      string   `json:"created"`
	Expires      string   `json:"expires"`
	Updated      string   `json:"updated"`
	Nameservers  []string `json:"nameservers"`
	Status       string   `json:"status"`
	Owner        Owner    `json:"owner"`
	AdminContact Contact  `json:"admin_contact"`
	TechContact  Contact  `json:"tech_contact"`
	RDAPSource   string   `json:"rdap_source"`
	Raw          string   `json:"raw,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// RDAPResponse represents the RDAP API response
type RDAPResponse struct {
	Entities []RDAPEntity   `json:"entities"`
	Events   []RDAPEvent    `json:"events"`
	Port43   string         `json:"port43"`
	VCard    []interface{}  `json:"vcardArray"`
}

type RDAPEntity struct {
	Roles []string    `json:"roles"`
	VCard []interface{} `json:"vcardArray"`
}

type RDAPEvent struct {
	EventAction string `json:"eventAction"`
	EventDate   string `json:"eventDate"`
}

// Run performs WHOIS + RDAP lookup
func Run(ctx context.Context, domain string) (*Result, error) {
	result := &Result{}

	// Clean domain
	domain = cleanDomain(domain)

	// Primary: WHOIS via library
	rawWhois, err := whois.Whois(domain)
	if err != nil {
		result.Error = fmt.Sprintf("WHOIS error: %v", err)
		return result, nil
	}

	result.Raw = truncate(rawWhois, 3000)

	// Parse WHOIS result
	parsed, err := whoisparser.Parse(rawWhois)
	if err == nil {
		result.Registrar = parsed.Registrar.Name
		result.Created = parsed.Domain.CreatedDate
		result.Expires = parsed.Domain.ExpirationDate
		result.Updated = parsed.Domain.UpdatedDate
		result.Status = strings.Join(parsed.Domain.Status, ", ")
		result.Nameservers = parsed.Domain.NameServers

		if parsed.Registrant != nil {
			result.Owner = Owner{
				Name:         parsed.Registrant.Name,
				Organization: parsed.Registrant.Organization,
				Address:      parsed.Registrant.Street,
				City:         parsed.Registrant.City,
				State:        parsed.Registrant.Province,
				PostalCode:   parsed.Registrant.PostalCode,
				Country:      parsed.Registrant.Country,
				Phone:        parsed.Registrant.Phone,
				Email:        parsed.Registrant.Email,
			}
		}

		if parsed.Administrative != nil {
			result.AdminContact = Contact{
				Name:  parsed.Administrative.Name,
				Email: parsed.Administrative.Email,
				Phone: parsed.Administrative.Phone,
			}
		}

		if parsed.Technical != nil {
			result.TechContact = Contact{
				Name:  parsed.Technical.Name,
				Email: parsed.Technical.Email,
				Phone: parsed.Technical.Phone,
			}
		}
	}

	// Secondary: RDAP lookup for richer data
	rdapResult := rdapLookup(domain)
	if rdapResult != nil {
		result.RDAPSource = "rdap"
		// Fill gaps from RDAP if WHOIS was incomplete
		if result.Owner.Name == "" {
			result.Owner.Name = rdapResult.Owner.Name
		}
		if result.Owner.Email == "" {
			result.Owner.Email = rdapResult.Owner.Email
		}
		if result.Registrar == "" {
			result.Registrar = rdapResult.Registrar
		}
	}

	return result, nil
}

func cleanDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.Split(domain, "/")[0]
	domain = strings.Split(domain, ":")[0]
	domain = strings.TrimSuffix(domain, ".")
	return strings.ToLower(domain)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n... [truncated]"
}

func rdapLookup(domain string) *Result {
	endpoints := []string{
		fmt.Sprintf("https://rdap.verisign.com/domain/v1/%s", domain),
		fmt.Sprintf("https://rdap.org/domain/%s", domain),
	}

	client := &http.Client{Timeout: 10 * time.Second}

	for _, url := range endpoints {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != 200 {
			continue
		}
		defer resp.Body.Close()

		var rdap RDAPResponse
		if err := json.NewDecoder(resp.Body).Decode(&rdap); err != nil {
			continue
		}

		result := &Result{}
		for _, entity := range rdap.Entities {
			for _, role := range entity.Roles {
				if role == "registrant" {
					// Extract from vcard
					name := extractVCardField(entity.VCard, "fn")
					email := extractVCardField(entity.VCard, "email")
					result.Owner.Name = name
					result.Owner.Email = email
				}
			}
		}

		// Extract registrar from port43
		if rdap.Port43 != "" {
			result.Registrar = rdap.Port43
		}

		return result
	}

	return nil
}

func extractVCardField(vcard []interface{}, field string) string {
	if len(vcard) < 2 {
		return ""
	}

	props, ok := vcard[1].([]interface{})
	if !ok {
		return ""
	}

	for _, prop := range props {
		p, ok := prop.([]interface{})
		if !ok || len(p) < 4 {
			continue
		}
		name, ok := p[0].(string)
		if !ok || name != "prop" {
			continue
		}
		fieldName, ok := p[2].(string)
		if !ok || strings.ToLower(fieldName) != field {
			continue
		}
		value, ok := p[3].(string)
		if ok {
			return value
		}
	}

	return ""
}

// Regex patterns for raw WHOIS fallback
var ownerPatterns = map[string]string{
	"name":         `(?i)(?:Registrant\s*Name|person|descr)\s*:\s*(.+)`,
	"organization": `(?i)(?:Registrant\s*Organization|org-name)\s*:\s*(.+)`,
	"email":        `(?i)(?:Registrant\s*Email|e-mail)\s*:\s*(.+)`,
}

func parseRawWhois(raw string) Owner {
	owner := Owner{}
	for key, pat := range ownerPatterns {
		re := regexp.MustCompile(pat)
		matches := re.FindStringSubmatch(raw)
		if len(matches) >= 2 {
			val := strings.TrimSpace(matches[1])
			redacted := []string{"redacted for privacy", "redacted", "not disclosed"}
			isRedacted := false
			for _, r := range redacted {
				if strings.Contains(strings.ToLower(val), r) {
					isRedacted = true
					break
				}
			}
			if val != "" && !isRedacted {
				switch key {
				case "name":
					owner.Name = val
				case "organization":
					owner.Organization = val
				case "email":
					owner.Email = val
				}
			}
		}
	}
	return owner
}
