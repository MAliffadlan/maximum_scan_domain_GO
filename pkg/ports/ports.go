package ports

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Result holds port scan results
type Result struct {
	OpenPorts     []PortInfo `json:"open_ports"`
	TotalScanned  int        `json:"total_scanned"`
	ScanTime      float64    `json:"scan_time"`
	Error         string     `json:"error,omitempty"`
}

type PortInfo struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Version string `json:"version,omitempty"`
}

var topPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
	143, 443, 445, 465, 587, 993, 995, 1433, 1521, 1723,
	3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9000,
	9090, 9200, 9300, 11211, 27017, 27018, 27019, 28017, 5000, 5001,
}

var serviceMap = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
	80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 443: "https", 445: "microsoft-ds", 465: "smtps",
	587: "submission", 993: "imaps", 995: "pop3s", 1433: "mssql",
	1521: "oracle", 1723: "pptp", 3306: "mysql", 3389: "ms-wbt-server",
	5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt",
	8080: "http-proxy", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
	9090: "websphere", 9200: "elasticsearch", 9300: "elasticsearch",
	11211: "memcached", 27017: "mongodb", 27018: "mongodb", 27019: "mongodb",
	28017: "mongodb", 5000: "upnp", 5001: "upnp",
}

// Run performs TCP port scan
func Run(ctx context.Context, ip string, deep bool) (*Result, error) {
	result := &Result{}

	if ip == "" {
		result.Error = "no IP resolved"
		return result, nil
	}

	start := time.Now()

	if deep {
		// Try nmap first
		if nmapResult := tryNmap(ip); nmapResult != nil {
			return nmapResult, nil
		}
	}

	// Fast socket scan (default)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20) // 20 concurrent workers

	for _, port := range topPorts {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := net.JoinHostPort(ip, fmt.Sprintf("%d", p))
			conn, err := net.DialTimeout("tcp", addr, 1*time.Second)
			if err != nil {
				return
			}
			conn.Close()

			mu.Lock()
			result.OpenPorts = append(result.OpenPorts, PortInfo{
				Port:    p,
				Service: serviceMap[p],
			})
			result.TotalScanned++
			mu.Unlock()
		}(port)
	}
	wg.Wait()

	result.ScanTime = time.Since(start).Seconds()
	return result, nil
}

func tryNmap(ip string) *Result {
	_, err := exec.LookPath("nmap")
	if err != nil {
		return nil
	}

	start := time.Now()
	cmd := exec.Command("nmap", "-sV", "-F", "--host-timeout", "15s", "-oX", "-", ip)
	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	result := &Result{}
	xml := string(output)

	// Simple XML parsing without external deps
	lines := strings.Split(xml, "\n")
	inPort := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if strings.Contains(trimmed, "<port ") {
			inPort = true
		}
		if inPort && strings.Contains(trimmed, "<state ") && strings.Contains(trimmed, `state="open"`) {
			port := 0
			service := "unknown"
			version := ""

			// Extract port number
			fmt.Sscanf(trimmed, `<port protocol="tcp" portid="%d">`, &port)

			// Look for service
			for _, sl := range lines {
				if strings.Contains(sl, `<service`) && strings.Contains(sl, fmt.Sprintf(`portid="%d"`, port)) {
					svcMatch := extractXMLAttr(sl, "name")
					verMatch := extractXMLAttr(sl, "version")
					if svcMatch != "" {
						service = svcMatch
					}
					if verMatch != "" {
						version = verMatch
					}
				}
			}

			if port > 0 {
				result.OpenPorts = append(result.OpenPorts, PortInfo{
					Port:    port,
					Service: service,
					Version: version,
				})
				result.TotalScanned++
			}
			inPort = false
		}
	}

	result.ScanTime = time.Since(start).Seconds()
	return result
}

func extractXMLAttr(xml, attr string) string {
	marker := fmt.Sprintf(`%s="`, attr)
	idx := strings.Index(xml, marker)
	if idx < 0 {
		return ""
	}
	start := idx + len(marker)
	end := strings.Index(xml[start:], `"`)
	if end < 0 {
		return ""
	}
	return xml[start : start+end]
}
