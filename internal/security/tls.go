package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// CertSHA256Fingerprint returns the uppercase colon-separated SHA-256 fingerprint of a certificate.
func CertSHA256Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// NormalizeFingerprint strips colons and whitespace and converts a hex fingerprint to lowercase.
func NormalizeFingerprint(fp string) string {
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return strings.ToLower(strings.TrimSpace(fp))
}

// EnsureSelfSignedCert loads an existing valid cert/key pair if it covers extraHosts,
// or generates a new ECDSA P-256 self-signed server certificate valid for 3650 days.
func EnsureSelfSignedCert(certPath, keyPath string, extraHosts []string) (string, error) {
	if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && len(pair.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			now := time.Now()
			if now.After(leaf.NotBefore) && now.Before(leaf.NotAfter.Add(-24*time.Hour)) && certCoversHosts(leaf, extraHosts) {
				return CertSHA256Fingerprint(leaf), nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate ECDSA key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", fmt.Errorf("generate serial number: %w", err)
	}

	dnsNames, ipAddrs := collectSANs(extraHosts)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "mac-agentd",
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", fmt.Errorf("create self-signed certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("parse generated certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := WriteFile0600(certPath, certPEM); err != nil {
		return "", fmt.Errorf("write certificate: %w", err)
	}
	if err := WriteFile0600(keyPath, keyPEM); err != nil {
		return "", fmt.Errorf("write private key: %w", err)
	}

	return CertSHA256Fingerprint(leaf), nil
}

// NewPinnedHTTPClient returns an http.Client pinning the peer leaf certificate's SHA-256 fingerprint
// when fingerprint is non-empty.
func NewPinnedHTTPClient(fingerprint string, timeout time.Duration) *http.Client {
	if strings.TrimSpace(fingerprint) == "" {
		return &http.Client{Timeout: timeout}
	}

	expected := NormalizeFingerprint(fingerprint)
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if ok {
		transport = baseTransport.Clone()
	} else {
		transport = &http.Transport{}
	}

	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Verified explicitly via VerifyPeerCertificate leaf fingerprint pinning.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("no peer certificate presented")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse peer certificate: %w", err)
			}
			actual := NormalizeFingerprint(CertSHA256Fingerprint(cert))
			if len(expected) != 64 || subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
				return fmt.Errorf("tls certificate fingerprint mismatch: got %s", CertSHA256Fingerprint(cert))
			}
			return nil
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

func collectSANs(extraHosts []string) ([]string, []net.IP) {
	dnsSeen := make(map[string]struct{})
	var dnsNames []string
	addDNS := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, exists := dnsSeen[h]; exists {
			return
		}
		dnsSeen[h] = struct{}{}
		dnsNames = append(dnsNames, h)
	}

	ipSeen := make(map[string]struct{})
	var ipAddrs []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		key := ip.String()
		if _, exists := ipSeen[key]; exists {
			return
		}
		ipSeen[key] = struct{}{}
		ipAddrs = append(ipAddrs, ip)
	}

	addDNS("localhost")
	if host, err := os.Hostname(); err == nil && host != "" {
		addDNS(host)
		if !strings.HasSuffix(strings.ToLower(host), ".local") {
			addDNS(host + ".local")
		}
	}

	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))

	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				addIP(ip4)
			} else if !ip.IsLinkLocalUnicast() {
				addIP(ip)
			}
		}
	}

	for _, h := range extraHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			addIP(ip)
		} else {
			addDNS(h)
		}
	}

	return dnsNames, ipAddrs
}

func certCoversHosts(cert *x509.Certificate, extraHosts []string) bool {
	if len(extraHosts) == 0 {
		return true
	}
	dnsSet := make(map[string]struct{}, len(cert.DNSNames))
	for _, d := range cert.DNSNames {
		dnsSet[strings.ToLower(d)] = struct{}{}
	}
	ipSet := make(map[string]struct{}, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ipSet[ip.String()] = struct{}{}
	}
	for _, h := range extraHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			if _, ok := ipSet[ip.String()]; !ok {
				return false
			}
		} else {
			if _, ok := dnsSet[strings.ToLower(h)]; !ok {
				return false
			}
		}
	}
	return true
}
