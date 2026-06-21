package config

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// Config holds all scan configuration
type Config struct {
	// Target
	Domain string

	// Scan mode
	Full  bool
	Deep  bool
	Quiet bool

	// Output
	OutputFile string

	// Anti-block
	Proxy       string
	ProxyFile   string
	Delay       int // milliseconds
	RandomAgent bool

	// Subdomain
	SubdomainCount int

	// Extras
	RunNuclei bool
	Timeout   int // seconds overall

	// Computed
	MaxWorkers   int
	ResolvedIP   string
	AllIPs       []string
	Nameservers  []string
}

func ParseFlags() *Config {
	c := &Config{}

	// Scan mode
	flag.BoolVar(&c.Full, "full", false, "Maximum scan: all modules + 500 subdomains + anti-block")
	flag.BoolVar(&c.Deep, "deep", false, "Deep scan: all modules")
	flag.BoolVar(&c.Quiet, "q", false, "Quiet mode (JSON only)")

	// Output
	flag.StringVar(&c.OutputFile, "o", "", "Export to JSON file")

	// Anti-block
	flag.StringVar(&c.Proxy, "proxy", "", "Proxy URL (http://127.0.0.1:8080)")
	flag.StringVar(&c.ProxyFile, "proxy-list", "", "File with proxies (one per line)")
	flag.IntVar(&c.Delay, "delay", 0, "Delay between requests in ms")
	flag.BoolVar(&c.RandomAgent, "random-agent", false, "Rotate User-Agent per request")

	// Subdomain
	flag.IntVar(&c.SubdomainCount, "s", 0, "Subdomain brute-force count (100/500/1000)")

	// Extras
	flag.BoolVar(&c.RunNuclei, "nuclei", false, "Run Nuclei vulnerability scanner")
	flag.IntVar(&c.Timeout, "timeout", 120, "Overall timeout in seconds")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Domain Probe v2.2 — CLI Domain Intelligence Tool\n\n")
		fmt.Fprintf(os.Stderr, "Usage: probe [options] <domain>\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  probe example.com\n")
		fmt.Fprintf(os.Stderr, "  probe example.com --full\n")
		fmt.Fprintf(os.Stderr, "  probe example.com --full --nuclei\n")
		fmt.Fprintf(os.Stderr, "  probe example.com --proxy http://127.0.0.1:8080 --delay 500\n")
	}

	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		flag.Usage()
		os.Exit(1)
	}

	// Clean domain
	c.Domain = strings.TrimSpace(args[0])
	c.Domain = strings.TrimPrefix(c.Domain, "https://")
	c.Domain = strings.TrimPrefix(c.Domain, "http://")
	c.Domain = strings.Split(c.Domain, "/")[0]
	c.Domain = strings.Split(c.Domain, ":")[0]

	// --full implies --deep + 500 + anti-block
	if c.Full {
		c.Deep = true
		if c.SubdomainCount == 0 {
			c.SubdomainCount = 500
		}
		if c.Delay == 0 {
			c.Delay = 100
		}
		if !c.RandomAgent {
			c.RandomAgent = true
		}
	}

	// Worker count
	c.MaxWorkers = 12
	if c.Deep {
		c.MaxWorkers = 16
	}

	return c
}
