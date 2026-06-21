package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"
)

// Result holds SSL certificate details
type Result struct {
	Subject           map[string]string `json:"subject"`
	Issuer            map[string]string `json:"issuer"`
	ValidFrom         string            `json:"valid_from"`
	ValidTo           string            `json:"valid_to"`
	DaysLeft          int               `json:"days_left"`
	SANs              []string          `json:"sans"`
	TLSVersion        string            `json:"tls_version"`
	Cipher            string            `json:"cipher"`
	KeySize           int               `json:"key_size"`
	Serial            string            `json:"serial"`
	FingerprintSHA256 string            `json:"fingerprint_sha256"`
	IsValid           bool              `json:"is_valid"`
	Chain             []string          `json:"chain"`
	Error             string            `json:"error,omitempty"`
}

// Run performs TLS handshake and returns certificate info
func Run(ctx context.Context, domain string, ip string) (*Result, error) {
	result := &Result{}

	target := domain
	if ip != "" {
		target = ip
	}

	// TLS dial with SNI
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(
		dialer,
		"tcp",
		net.JoinHostPort(target, "443"),
		&tls.Config{
			ServerName:         domain,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		},
	)
	if err != nil {
		result.Error = fmt.Sprintf("Network error: %v", err)
		return result, nil
	}
	defer conn.Close()

	// Get peer certificate
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		result.Error = "Server presented no certificate"
		return result, nil
	}

	leaf := certs[0]

	// Subject
	result.Subject = parseName(leaf.Subject)
	result.Issuer = parseName(leaf.Issuer)
	result.ValidFrom = leaf.NotBefore.Format(time.RFC3339)
	result.ValidTo = leaf.NotAfter.Format(time.RFC3339)
	result.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)

	// SANs
	result.SANs = append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		result.SANs = append(result.SANs, ip.String())
	}

	// TLS version
	result.TLSVersion = tlsVersionName(conn.ConnectionState().Version)

	// Cipher suite
	if cs := conn.ConnectionState().CipherSuite; cs != 0 {
		result.Cipher = tls.CipherSuiteName(cs)
	}

	// Key size
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		result.KeySize = pub.N.BitLen()
	case *ecdsa.PublicKey:
		result.KeySize = pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		result.KeySize = 256
	}

	// Serial
	serialHex := fmt.Sprintf("%X", leaf.SerialNumber)
	if len(serialHex)%2 == 1 {
		serialHex = "0" + serialHex
	}
	result.Serial = formatHex(serialHex)

	// Fingerprint
	fingerprint := sha256.Sum256(leaf.Raw)
	result.FingerprintSHA256 = formatHexBytes(fingerprint[:])

	// Validity
	now := time.Now()
	result.IsValid = now.After(leaf.NotBefore) && now.Before(leaf.NotAfter)

	// Chain
	for _, cert := range certs {
		fp := sha256.Sum256(cert.Raw)
		result.Chain = append(result.Chain, formatHexBytes(fp[:]))
	}

	return result, nil
}

func parseName(name pkix.Name) map[string]string {
	result := make(map[string]string)
	if name.CommonName != "" {
		result["commonName"] = name.CommonName
	}
	if len(name.Organization) > 0 {
		result["organization"] = name.Organization[0]
	}
	if len(name.Country) > 0 {
		result["country"] = name.Country[0]
	}
	if len(name.Locality) > 0 {
		result["locality"] = name.Locality[0]
	}
	if len(name.Province) > 0 {
		result["province"] = name.Province[0]
	}
	return result
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04X)", version)
	}
}

func formatHex(s string) string {
	var parts []string
	for i := 0; i < len(s); i += 2 {
		if i+2 <= len(s) {
			parts = append(parts, s[i:i+2])
		}
	}
	return strings.ToUpper(strings.Join(parts, ":"))
}

func formatHexBytes(data []byte) string {
	return strings.ToUpper(hex.EncodeToString(data))
}
