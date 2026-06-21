# Domain Probe

CLI domain intelligence tool — comprehensive reconnaissance from the terminal.

```
probe-go example.com --full
```

## Quick Start

```bash
# Install
go install github.com/mectov/domain-probe/cmd/domain-probe@latest

# Or build from source
git clone https://github.com/MAliffadlan/domain-probe
cd domain-probe
go build -o ~/.local/bin/probe-go ./cmd/domain-probe

# Run
probe-go example.com
probe-go example.com --full
```

## Usage

```bash
probe-go <domain> [options]
```

### Scan Levels

| Command | Modules | Subdomains | Ports | Tech Detection |
|---------|---------|------------|-------|----------------|
| `probe-go domain.com` | 10 | passive | socket | 45 signatures |
| `probe-go domain.com --deep` | 16 | passive | nmap | 4000+ apps |
| `probe-go domain.com --full` | 16 | 500 brute | nmap | 4000+ apps |

### Options

| Flag | Description |
|------|-------------|
| `--full` | Maximum scan: all modules + 500 subdomains |
| `--deep` | Deep scan: all modules |
| `-o FILE` | Export to JSON |
| `-s N` | Subdomain brute-force count (100/500/1000) |
| `-q` | Quiet mode (JSON only) |
| `--proxy URL` | Proxy for all requests |
| `--proxy-list FILE` | File with proxies (one per line, auto-rotate) |
| `--delay MS` | Delay between requests in ms |
| `--random-agent` | Random User-Agent per request |
| `--nuclei` | Run Nuclei vulnerability scanner |
| `--timeout SEC` | Overall timeout (default: 120) |

### Examples

```bash
probe-go example.com
probe-go example.com --full
probe-go example.com --full -o report.json
probe-go target.com --full -s 1000
probe-go target.com --proxy http://127.0.0.1:8080 --delay 500
probe-go target.com --full --nuclei
probe-go target.com --proxy-list proxies.txt --random-agent
```

## Features

### Tech Stack Detection
Automatic detection of CMS, frameworks, CDNs, and analytics from HTTP responses using 45+ signature patterns.

```
  Technologies (Signature)
  ┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━┓
  ┃ Category     ┃ Name          ┃ Version ┃ Conf   ┃
  ┠──────────────┼───────────────┼─────────┼────────┨
  ┃ Web Server   ┃ Apache        ┃ —       ┃ certain┃
  ┃ JS Library   ┃ jQuery        ┃ 3.5.1   ┃ certain┃
  ┃ CDN          ┃ Cloudflare    ┃ —       ┃ certain┃
  ┗━━━━━━━━━━━━━━┷━━━━━━━━━━━━━━━┷━━━━━━━━━┷━━━━━━━━┛
```

Detected technologies include:
- **CMS**: WordPress, Drupal, Joomla, Magento, Shopify, Ghost
- **Frameworks**: Laravel, Django, Rails, ASP.NET, Next.js, Vue, React, Angular
- **Web Servers**: Apache, Nginx, IIS, LiteSpeed, Tomcat
- **CDN/WAF**: Cloudflare, CloudFront, Akamai, Fastly, Varnish
- **Analytics**: Google Analytics, Meta Pixel, Hotjar
- **JS Libraries**: jQuery, Bootstrap, Alpine.js, HTMX, Font Awesome
- **Languages**: PHP, Python, Node.js

### Wappalyzer Integration
Detects 3965+ applications via the webanalyze binary. Automatically enabled when webanalyze is installed at `~/.local/bin/webanalyze` with the technologies database at `~/.local/bin/technologies.json`.

```
  Wappalyzer Technologies
  ┏━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━┓
  ┃ Category   ┃ Technology   ┃ Version ┃
  ┠────────────┼──────────────┼─────────┨
  ┃ CDN        ┃ Cloudflare   ┃ —       ┃
  ┃ E-commerce ┃ WooCommerce  ┃ 8.3     ┃
  ┃ SEO        ┃ Yoast SEO    ┃ 21.2    ┃
  ┗━━━━━━━━━━━━┷━━━━━━━━━━━━━━┷━━━━━━━━━┛
```

### Subdomain Enumeration
Multi-source subdomain discovery:
- Passive: crt.sh, AlienVault OTX, BufferOver.run
- Optional: Subfinder binary (30+ sources)
- Active: DNS brute-force with 200+ wordlist
- Wildcard DNS detection (filters false positives)

### Email Security Checks
- SPF record validation and parsing
- DKIM selector discovery (15 common selectors)
- DMARC policy detection
- BIMI logo record checking

### DNS Analysis
- Full record types: A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, SRV
- AXFR (zone transfer) attempt on all authoritative nameservers

### Port Scanning
- Fast TCP connect scan (40 top ports)
- nmap integration for service version detection
- Parallel scanning with 20 concurrent workers

### Security Analysis
- Exposed paths scanner (58 sensitive files and paths)
- Security headers audit (CSP, HSTS, X-Frame-Options, etc.)
- Cookie security audit (Secure, HttpOnly, SameSite flags)
- Shodan InternetDB integration (known ports, CVEs, CPEs)

### Anti-Block Features
- HTTP rate limiting (configurable delay between requests)
- DNS batch rate limiting (pause every 20 queries)
- Random User-Agent rotation
- HTTP/HTTPS/SOCKS proxy support
- Proxy list rotation (round-robin)

### External Integrations
- **Nuclei** — vulnerability scanning with 7000+ templates
- **Shodan** — InternetDB for ports, CVEs, tags
- **Wayback Machine** — historical snapshot analysis
- **YouGetSignal / HackerTarget** — reverse IP lookup

## Modules

| Module | Description | Source |
|--------|-------------|--------|
| WHOIS | Domain ownership, registrar, dates | `pkg/whois` |
| DNS | All record types + zone transfer | `pkg/dns` |
| SSL/TLS | Certificate chain, SANs, cipher | `pkg/ssl` |
| HTTP | Headers, security, cookies | `pkg/http` |
| Tech Detect | 45+ signature engine | `pkg/techdetect` |
| Wappalyzer | 3965+ apps via webanalyze | `pkg/wappalyzer` |
| GeoIP | IP geolocation | `pkg/geoip` |
| Ports | TCP port scanner + nmap | `pkg/ports` |
| Subdomains | Passive + brute + wildcard filter | `pkg/subdomains` |
| Email Security | SPF, DKIM, DMARC, BIMI | `pkg/emailsec` |
| Wayback | CDX API snapshots | `pkg/wayback` |
| Related | Reverse IP lookup | `pkg/related` |
| Exposed | 58 sensitive paths | `pkg/exposed` |
| Shodan | InternetDB API | `pkg/shodan` |
| SEO | robots.txt, sitemap, meta | `pkg/seo` |
| Nuclei | Vuln scanner wrapper | `pkg/nuclei` |

## Project Structure

```
domain-probe-go/
├── cmd/domain-probe/
│   └── main.go              # Entry point
├── internal/
│   ├── config/config.go     # CLI flags, settings
│   ├── session/session.go   # Proxy, rate limiting, UA
│   └── output/output.go     # Terminal output, JSON export
├── pkg/
│   ├── whois/               # WHOIS + RDAP
│   ├── dns/                 # DNS records
│   ├── ssl/                 # TLS certificates
│   ├── http/                # HTTP analysis
│   ├── techdetect/          # Signature engine
│   ├── wappalyzer/          # Wappalyzer wrapper
│   ├── geoip/               # IP geolocation
│   ├── ports/               # Port scanner
│   ├── subdomains/          # Subdomain enumeration
│   ├── emailsec/            # Email security
│   ├── wayback/             # Wayback Machine
│   ├── related/             # Reverse IP
│   ├── exposed/             # Path scanner
│   ├── shodan/              # Shodan InternetDB
│   ├── seo/                 # SEO analysis
│   └── nuclei/              # Nuclei wrapper
├── go.mod
└── README.md
```

## Dependencies

**Go packages** (all external):
- `github.com/fatih/color` — terminal coloring
- `github.com/miekg/dns` — DNS queries and zone transfers
- `github.com/likexian/whois` — WHOIS raw lookup
- `github.com/likexian/whois-parser` — WHOIS response parsing

**External tools** (optional):
- `nmap` — deep port scan with service version detection
- `webanalyze` — Wappalyzer 3965+ app detection
- `subfinder` — subdomain enumeration (30+ sources)
- `nuclei` — vulnerability scanning (7000+ templates)

## Architecture

```
Input domain
  +-- Resolve DNS -> IP
  |   +-- Wildcard detection (3 random subdomains)
  +-- [16 goroutines in parallel]
  |   +-- WHOIS + RDAP
  |   +-- DNS records + AXFR
  |   +-- SSL/TLS handshake
  |   +-- HTTP probe + tech detection
  |   +-- GeoIP lookup
  |   +-- Port scan (socket/nmap)
  |   +-- Subdomain enumeration
  |   +-- Email security (SPF/DKIM/DMARC)
  |   +-- Wayback Machine
  |   +-- Reverse IP
  |   +-- Exposed paths (58 paths)
  |   +-- Shodan InternetDB
  |   +-- SEO analysis
  |   +-- Wappalyzer (post-HTTP)
  |   +-- Nuclei (post-scan, optional)
  +-- Anti-block: proxy + rate limit + random UA
  +-- Aggregate -> Terminal output / JSON
```

## Performance

Single binary, no runtime dependencies. Standard scan completes in 5-20 seconds depending on network conditions and domain.

## License

MIT — MAliffadlan, 2026
