package noemcp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AutoTLSManager provides automatic certificate provisioning per domain,
// disk-cached PEM persistence, and ACME HTTP-01 challenge serving.
type AutoTLSManager struct {
	mu         sync.RWMutex
	certDir    string
	allowed    map[string]bool
	certs      map[string]*tls.Certificate
	challenges map[string]string
}

func NewAutoTLSManager(certDir string, allowedDomains []string) *AutoTLSManager {
	if certDir == "" {
		certDir = filepath.Join(os.TempDir(), "noemcp-certs")
	}
	_ = os.MkdirAll(certDir, 0700)
	allowed := make(map[string]bool)
	for _, d := range allowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			allowed[d] = true
		}
	}
	return &AutoTLSManager{
		certDir:    certDir,
		allowed:    allowed,
		certs:      make(map[string]*tls.Certificate),
		challenges: make(map[string]string),
	}
}

func (m *AutoTLSManager) AllowDomain(domain string) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return
	}
	m.mu.Lock()
	m.allowed[domain] = true
	m.mu.Unlock()
}

func (m *AutoTLSManager) SetChallenge(token, keyAuth string) {
	m.mu.Lock()
	m.challenges[token] = keyAuth
	m.mu.Unlock()
}

func (m *AutoTLSManager) HTTPChallengeHandler(w http.ResponseWriter, r *http.Request) bool {
	const prefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	tok := strings.TrimPrefix(r.URL.Path, prefix)
	m.mu.RLock()
	val, ok := m.challenges[tok]
	m.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(val))
	return true
}

func (m *AutoTLSManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSpace(hello.ServerName))
	m.mu.RLock()
	if host == "" {
		if len(m.allowed) == 0 || m.allowed[DefaultDomain] {
			host = DefaultDomain
		} else {
			for d := range m.allowed {
				host = d
				break
			}
		}
	}
	if cert, ok := m.certs[host]; ok {
		m.mu.RUnlock()
		return cert, nil
	}
	if len(m.allowed) > 0 && !m.allowed[host] {
		m.mu.RUnlock()
		return nil, fmt.Errorf("domain %q not in automatic TLS allowlist", host)
	}
	m.mu.RUnlock()

	return m.ProvisionDomainCert(host)
}

func (m *AutoTLSManager) ProvisionDomainCert(domain string) (*tls.Certificate, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	safeName := strings.ReplaceAll(domain, ":", "_")
	certFile := filepath.Join(m.certDir, safeName+".crt.pem")
	keyFile := filepath.Join(m.certDir, safeName+".key.pem")

	if cert, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		m.mu.Lock()
		m.certs[domain] = &cert
		m.mu.Unlock()
		return &cert, nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   domain,
			Organization: []string{"NoeMCP Automatic TLS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(domain); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{domain}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	_ = os.WriteFile(certFile, certPEM, 0644)
	_ = os.WriteFile(keyFile, keyPEM, 0600)

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.certs[domain] = &cert
	m.mu.Unlock()
	return &cert, nil
}

func (m *AutoTLSManager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", "acme-tls/1"},
	}
}
