package session

import (
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// RateLimiter controls request rate for HTTP requests
type RateLimiter struct {
	mu    sync.Mutex
	last  time.Time
	delay time.Duration
}

// DNSRateLimiter controls DNS request rate (batch-based)
type DNSRateLimiter struct {
	mu        sync.Mutex
	count     int
	batchSize int
	pause     time.Duration
}

var (
	httpLimiter  = &RateLimiter{}
	dnsLimiter   = &DNSRateLimiter{batchSize: 20, pause: 300 * time.Millisecond}
	proxyList    []string
	proxyIndex   int
	randomAgent  bool
)

// User-Agent strings
var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:127.0) Gecko/20100101 Firefox/127.0",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
	"Mozilla/5.0 (Linux; Android 14; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.6422.165 Mobile Safari/537.36",
}

// Configure sets up session parameters
func Configure(delay int, randomAgentEnabled bool, proxy string, proxyFile string) {
	httpLimiter.delay = time.Duration(delay) * time.Millisecond
	httpLimiter.last = time.Time{}
	randomAgent = randomAgentEnabled

	if proxy != "" {
		proxyList = []string{proxy}
	}
	if proxyFile != "" {
		if data, err := os.ReadFile(proxyFile); err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			for _, l := range lines {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "#") {
					proxyList = append(proxyList, l)
				}
			}
		}
	}
}

// WaitHTTP blocks to enforce HTTP rate limit
func WaitHTTP() {
	if httpLimiter.delay <= 0 {
		return
	}
	httpLimiter.mu.Lock()
	defer httpLimiter.mu.Unlock()

	elapsed := time.Since(httpLimiter.last)
	if elapsed < httpLimiter.delay {
		time.Sleep(httpLimiter.delay - elapsed)
	}
	httpLimiter.last = time.Now()
}

// WaitDNS blocks to enforce DNS batch rate limit
func WaitDNS() {
	dnsLimiter.mu.Lock()
	dnsLimiter.count++
	if dnsLimiter.count >= dnsLimiter.batchSize {
		dnsLimiter.count = 0
		dnsLimiter.mu.Unlock()
		time.Sleep(dnsLimiter.pause)
		return
	}
	dnsLimiter.mu.Unlock()
}

// GetHeaders builds request headers
func GetHeaders(custom map[string]string) map[string]string {
	h := make(map[string]string)
	if randomAgent {
		idx := rand.Intn(len(userAgents))
		h["User-Agent"] = userAgents[idx]
	} else {
		h["User-Agent"] = "DomainProbe/2.0"
	}
	for k, v := range custom {
		h[k] = v
	}
	return h
}

// GetTransport builds HTTP transport with proxy support
func GetTransport(timeout time.Duration) *http.Transport {
	transport := &http.Transport{
		MaxIdleConns:        20,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: timeout,
	}

	proxyURL := GetProxyURL()
	if proxyURL != "" {
		proxyAddr := proxyURL
		if !strings.HasPrefix(proxyAddr, "http://") &&
			!strings.HasPrefix(proxyAddr, "socks5://") &&
			!strings.HasPrefix(proxyAddr, "socks4://") {
			proxyAddr = "http://" + proxyAddr
		}
		if parsedURL, err := url.Parse(proxyAddr); err == nil {
			transport.Proxy = http.ProxyURL(parsedURL)
		}
	}

	return transport
}

// GetProxyURL returns the next proxy URL (round-robin)
func GetProxyURL() string {
	if len(proxyList) == 0 {
		return ""
	}
	url := proxyList[proxyIndex]
	proxyIndex = (proxyIndex + 1) % len(proxyList)
	return url
}

// NewClient creates an HTTP client with proxy and timeouts
func NewClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: GetTransport(timeout),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// DoRequest performs an HTTP request with rate limiting
func DoRequest(method, url string, timeout time.Duration, headers map[string]string) (*http.Response, error) {
	WaitHTTP()

	client := NewClient(timeout)
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}

	for k, v := range GetHeaders(headers) {
		req.Header.Set(k, v)
	}

	return client.Do(req)
}
