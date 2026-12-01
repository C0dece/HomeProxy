package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsurePortableConfigGeneratesValidRelocatableSetup(t *testing.T) {
	dir := t.TempDir()

	cfgPath, created, err := ensurePortableConfig(dir)
	if err != nil {
		t.Fatalf("ensurePortableConfig failed: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first initialization")
	}
	if cfgPath != filepath.Join(dir, "server.json") {
		t.Fatalf("unexpected config path: %q", cfgPath)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated server.json: %v", err)
	}
	var cfg settings
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse generated server.json: %v", err)
	}
	if cfg.LoopbackDev {
		t.Fatal("expected loopbackDev=false in portable config")
	}
	for _, rel := range []string{cfg.Database, cfg.KeyFile, cfg.RealityKeyFile, cfg.CertFile, cfg.TLSKeyFile, cfg.AdminTokenFile} {
		if filepath.IsAbs(rel) {
			t.Fatalf("portable config must use relative paths, got %q", rel)
		}
	}

	cfg.resolvePaths(dir)
	if err := cfg.validate(); err != nil {
		t.Fatalf("generated portable config failed validate(): %v", err)
	}

	tokenRaw, err := os.ReadFile(cfg.AdminTokenFile)
	if err != nil {
		t.Fatalf("read generated admin token: %v", err)
	}
	token := strings.TrimSpace(string(tokenRaw))
	if !tokenFormat.MatchString(token) {
		t.Fatalf("generated admin token %q does not match tokenFormat", token)
	}

	certPEM, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		t.Fatalf("read generated cert.pem: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("invalid generated cert.pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse generated cert.pem: %v", err)
	}
	if len(cert.DNSNames) == 0 || cert.DNSNames[0] != "localhost" {
		t.Fatalf("expected localhost DNS SAN in cert, got %v", cert.DNSNames)
	}

	// Second call must preserve existing configuration and secrets.
	cfgPath2, created2, err := ensurePortableConfig(dir)
	if err != nil {
		t.Fatalf("second ensurePortableConfig failed: %v", err)
	}
	if created2 || cfgPath2 != cfgPath {
		t.Fatalf("expected second call to be no-op, got created=%v path=%q", created2, cfgPath2)
	}
	tokenRaw2, _ := os.ReadFile(cfg.AdminTokenFile)
	if strings.TrimSpace(string(tokenRaw2)) != token {
		t.Fatal("admin token was overwritten on second call")
	}
}
