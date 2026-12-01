package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const portableCertCommonName = "HomeProxy Portable Server"

func detectLocalIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var priv []net.IP
	var pub []net.IP
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if ip.IsPrivate() {
			priv = append(priv, ip)
		} else {
			pub = append(pub, ip)
		}
	}
	sort.Slice(priv, func(i, j int) bool { return priv[i].String() < priv[j].String() })
	sort.Slice(pub, func(i, j int) bool { return pub[i].String() < pub[j].String() })
	return append(priv, pub...)
}

func ensurePortableConfig(exeDir string) (string, bool, error) {
	cfgPath := filepath.Join(exeDir, "server.json")
	if _, err := os.Stat(cfgPath); err == nil {
		return cfgPath, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}

	tokenRel := filepath.Join("keys", "admin-token.txt")
	tokenPath := filepath.Join(exeDir, tokenRel)
	if err := ensurePortableAdminToken(tokenPath); err != nil {
		return "", false, err
	}

	publicHost := "localhost"
	if ips := detectLocalIPs(); len(ips) > 0 {
		publicHost = ips[0].String()
	}

	certRel := filepath.Join("tls", "cert.pem")
	keyRel := filepath.Join("tls", "key.pem")
	if err := ensurePortableTLSSAN(filepath.Join(exeDir, certRel), filepath.Join(exeDir, keyRel), []string{publicHost}); err != nil {
		return "", false, err
	}

	singBoxName := "sing-box"
	if runtime.GOOS == "windows" {
		singBoxName = "sing-box.exe"
	}

	cfg := settings{
		Listen:         "0.0.0.0:8443",
		PublicURL:      "https://" + net.JoinHostPort(publicHost, "8443"),
		Database:       filepath.ToSlash(filepath.Join("data", "homeproxy.sqlite")),
		KeyFile:        filepath.ToSlash(filepath.Join("data", "vault.key")),
		RealityKeyFile: filepath.ToSlash(filepath.Join("data", "reality.key")),
		CertFile:       filepath.ToSlash(certRel),
		TLSKeyFile:     filepath.ToSlash(keyRel),
		AdminTokenFile: filepath.ToSlash(tokenRel),
		SingBox:        singBoxName,
		TunnelListen:   "0.0.0.0:8444",
		TunnelHost:     publicHost,
		TunnelPort:     8444,
		ServerName:     "www.cloudflare.com",
		HandshakeHost:  "www.cloudflare.com",
		HandshakePort:  443,
		ProbeURL:       "https://www.gstatic.com/generate_204",
		LoopbackDev:    false,
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", false, err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		return "", false, err
	}

	log.Printf("Portable configuration initialized at %s", cfgPath)
	log.Printf("Admin UI: %s/ (token file: %s)", cfg.PublicURL, tokenPath)
	log.Printf("To move this server to another PC, stop homeproxy-server and copy the entire folder.")
	return cfgPath, true, nil
}

func ensurePortableAdminToken(path string) error {
	if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) != "" {
		// Preserve non-empty user-provided token file.
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(randomToken()+"\n"), 0600)
}

func ensurePortableTLS(certPath, keyPath string) error {
	return ensurePortableTLSSAN(certPath, keyPath, nil)
}

func collectPortableSANs(extraHosts []string) ([]string, []net.IP) {
	dnsSeen := make(map[string]struct{})
	var dnsNames []string
	addDNS := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || !validHost(h) || net.ParseIP(h) != nil {
			return
		}
		if _, ok := dnsSeen[h]; !ok {
			dnsSeen[h] = struct{}{}
			dnsNames = append(dnsNames, h)
		}
	}

	ipSeen := make(map[string]struct{})
	var ips []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		key := ip.String()
		if _, ok := ipSeen[key]; !ok {
			ipSeen[key] = struct{}{}
			ips = append(ips, ip)
		}
	}

	addDNS("localhost")
	if host, err := os.Hostname(); err == nil {
		addDNS(host)
	}
	addIP(net.IPv4(127, 0, 0, 1))
	addIP(net.IPv6loopback)
	for _, ip := range detectLocalIPs() {
		addIP(ip)
	}
	for _, raw := range extraHosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			addIP(ip)
		} else {
			addDNS(h)
		}
	}
	return dnsNames, ips
}

func certCoversSANs(cert *x509.Certificate, dnsNames []string, ips []net.IP) bool {
	if time.Now().Add(30 * 24 * time.Hour).After(cert.NotAfter) {
		return false
	}
	dnsSet := make(map[string]struct{}, len(cert.DNSNames))
	for _, d := range cert.DNSNames {
		dnsSet[strings.ToLower(d)] = struct{}{}
	}
	for _, want := range dnsNames {
		if _, ok := dnsSet[strings.ToLower(want)]; !ok {
			return false
		}
	}
	ipSet := make(map[string]struct{}, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		ipSet[ip.String()] = struct{}{}
	}
	for _, want := range ips {
		if _, ok := ipSet[want.String()]; !ok {
			return false
		}
	}
	return true
}

func ensurePortableTLSSAN(certPath, keyPath string, extraHosts []string) error {
	dnsNames, ips := collectPortableSANs(extraHosts)

	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if certErr == nil && keyErr == nil {
		raw, err := os.ReadFile(certPath)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return errors.New("invalid TLS certificate PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		if cert.Subject.CommonName != portableCertCommonName {
			// User-supplied certificate: leave untouched.
			return nil
		}
		if certCoversSANs(cert, dnsNames, ips) {
			return nil
		}
	} else if !errors.Is(certErr, os.ErrNotExist) && certErr != nil {
		return certErr
	} else if !errors.Is(keyErr, os.ErrNotExist) && keyErr != nil {
		return keyErr
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}

	now := time.Now().Add(-time.Hour)
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: portableCertCommonName},
		NotBefore:    now,
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0600)
}
