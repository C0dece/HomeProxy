package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPortableBundleRoundTrip(t *testing.T) {
	s, token := testServer(t, "http://127.0.0.1:9")
	srcDir := t.TempDir()

	if _, _, err := ensurePortableConfig(srcDir); err != nil {
		t.Fatalf("ensurePortableConfig src: %v", err)
	}
	srcCfgPath := filepath.Join(srcDir, "server.json")
	srcRaw, _ := os.ReadFile(srcCfgPath)
	var srcCfg settings
	_ = json.Unmarshal(srcRaw, &srcCfg)
	srcCfg.resolvePaths(srcDir)

	// Point our testServer secrets/database paths to srcDir files for bundle creation.
	_ = os.MkdirAll(filepath.Dir(srcCfg.KeyFile), 0700)
	if err := os.WriteFile(srcCfg.KeyFile, randomBytes(32), 0600); err != nil {
		t.Fatal(err)
	}
	srcVaultRaw, _ := os.ReadFile(srcCfg.KeyFile)
	block, _ := aes.NewCipher(srcVaultRaw)
	srcSecrets, _ := cipher.NewGCMWithRandomNonce(block)
	s.secrets = srcSecrets
	s.cfg.Database = srcCfg.Database
	s.cfg.KeyFile = srcCfg.KeyFile
	s.cfg.RealityKeyFile = srcCfg.RealityKeyFile
	s.cfg.AdminTokenFile = srcCfg.AdminTokenFile
	s.cfg.CertFile = srcCfg.CertFile
	s.cfg.TLSKeyFile = srcCfg.TLSKeyFile
	s.cfgPath = srcCfgPath
	if err := os.WriteFile(srcCfg.RealityKeyFile, randomBytes(40), 0600); err != nil {
		t.Fatal(err)
	}
	srcRealityRaw, _ := os.ReadFile(srcCfg.RealityKeyFile)
	srcTokenRaw, _ := os.ReadFile(srcCfg.AdminTokenFile)

	mux := http.NewServeMux()
	s.adminRoutes(mux)

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, r)
		return rr
	}

	if rr := req("PUT", "/api/v1/admin/groups", map[string]any{
		"name":   "AI-Services",
		"action": "PROXY",
		"entries": []map[string]any{
			{"kind": "domain", "pattern": "openai.com", "enabled": true},
		},
	}); rr.Code != 200 && rr.Code != 201 {
		t.Fatalf("create group status = %d: %s", rr.Code, rr.Body.String())
	}

	if rr := req("POST", "/api/v1/admin/invites", map[string]any{
		"label":    "Phone-1",
		"linkType": "permanent",
	}); rr.Code != 201 {
		t.Fatalf("create invite status = %d: %s", rr.Code, rr.Body.String())
	}

	// Also insert an encrypted proxy row to verify vault.key portability.
	sealed := s.secrets.Seal(nil, nil, []byte(`["proxyuser","proxypass"]`), []byte("proxy-1"))
	if _, err := s.db.Exec("INSERT INTO proxies(id,name,host,port,tls,credentials,headers) VALUES('proxy-1','NL','nl.example.com',443,1,?, '')", sealed); err != nil {
		t.Fatalf("insert proxy: %v", err)
	}

	rr := req("POST", "/api/v1/admin/backup-bundle", nil)
	if rr.Code != 201 {
		t.Fatalf("backup-bundle status = %d: %s", rr.Code, rr.Body.String())
	}
	var res struct {
		File string `json:"file"`
		Path string `json:"path"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &res)
	if res.File == "" || res.Path == "" {
		t.Fatalf("unexpected bundle response: %s", rr.Body.String())
	}

	dl := req("GET", "/api/v1/admin/backup-bundle/download?file="+res.File, nil)
	if dl.Code != 200 || dl.Body.Len() < 100 {
		t.Fatalf("download bundle failed: code=%d len=%d", dl.Code, dl.Body.Len())
	}

	// Simulate fresh destination PC with completely different initial keys.
	dstDir := t.TempDir()
	if _, _, err := ensurePortableConfig(dstDir); err != nil {
		t.Fatalf("ensurePortableConfig dst: %v", err)
	}
	dstCfgPath := filepath.Join(dstDir, "server.json")
	dstRaw, _ := os.ReadFile(dstCfgPath)
	var dstCfg settings
	_ = json.Unmarshal(dstRaw, &dstCfg)
	dstCfg.resolvePaths(dstDir)
	dstCfg.LoopbackDev = true

	if err := restorePortableBundle(dstCfgPath, dstCfg, res.Path); err != nil {
		t.Fatalf("restorePortableBundle: %v", err)
	}

	gotVault, _ := os.ReadFile(dstCfg.KeyFile)
	gotReality, _ := os.ReadFile(dstCfg.RealityKeyFile)
	gotToken, _ := os.ReadFile(dstCfg.AdminTokenFile)
	if !bytes.Equal(gotVault, srcVaultRaw) || !bytes.Equal(gotReality, srcRealityRaw) || !bytes.Equal(gotToken, srcTokenRaw) {
		t.Fatal("restored keys or admin token did not match source bundle")
	}

	restoredDB, err := openStore(dstCfg.Database)
	if err != nil {
		t.Fatalf("open restored DB: %v", err)
	}
	defer restoredDB.Close()

	var label string
	if err := restoredDB.QueryRow("SELECT label FROM devices WHERE label='Phone-1'").Scan(&label); err != nil {
		t.Fatalf("restored device missing: %v", err)
	}
	var credBlob []byte
	if err := restoredDB.QueryRow("SELECT credentials FROM proxies WHERE id='proxy-1'").Scan(&credBlob); err != nil {
		t.Fatalf("restored proxy missing: %v", err)
	}
	plain, err := s.secrets.Open(nil, nil, credBlob, []byte("proxy-1"))
	if err != nil || !strings.Contains(string(plain), "proxypass") {
		t.Fatalf("failed to decrypt restored proxy creds: %v (%s)", err, string(plain))
	}
}

func TestRestorePortableBundleSecurityChecks(t *testing.T) {
	dir := t.TempDir()
	cfg := settings{
		Database:       filepath.Join(dir, "homeproxy.sqlite"),
		KeyFile:        filepath.Join(dir, "vault.key"),
		RealityKeyFile: filepath.Join(dir, "reality.key"),
		LoopbackDev:    true,
	}

	// Zip-slip path rejection.
	badZip := filepath.Join(dir, "zipslip.hpbackup")
	f, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("../evil.txt")
	_, _ = w.Write([]byte("pwned"))
	zw.Close()
	f.Close()

	if err := restorePortableBundle("", cfg, badZip); err == nil {
		t.Fatal("expected zip-slip bundle to be rejected")
	}

	// Tampered manifest hash rejection.
	tampered := filepath.Join(dir, "tampered.hpbackup")
	f2, err := os.Create(tampered)
	if err != nil {
		t.Fatal(err)
	}
	zw2 := zip.NewWriter(f2)
	addEntry := func(name string, data []byte) {
		fw, _ := zw2.Create(name)
		_, _ = fw.Write(data)
	}
	addEntry("data/homeproxy.sqlite", []byte("SQLite format 3\x00dummy"))
	addEntry("data/vault.key", randomBytes(32))
	addEntry("data/reality.key", randomBytes(40))
	manifestBytes, _ := json.Marshal(bundleManifest{
		Format: "homeproxy-bundle-v1",
		Files: map[string]string{
			"data/homeproxy.sqlite": strings.Repeat("0", 64),
			"data/vault.key":        strings.Repeat("0", 64),
			"data/reality.key":      strings.Repeat("0", 64),
		},
	})
	addEntry("manifest.json", manifestBytes)
	zw2.Close()
	f2.Close()

	if err := restorePortableBundle("", cfg, tampered); err == nil {
		t.Fatal("expected tampered checksum bundle to be rejected")
	}
}

func TestAutoBackupPruneAndRun(t *testing.T) {
	s, _ := testServer(t, "http://127.0.0.1:9")
	dir := t.TempDir()
	s.cfg.KeyFile = filepath.Join(dir, "vault.key")
	s.cfg.RealityKeyFile = filepath.Join(dir, "reality.key")
	_ = os.WriteFile(s.cfg.KeyFile, randomBytes(32), 0600)
	_ = os.WriteFile(s.cfg.RealityKeyFile, randomBytes(40), 0600)

	abDir := filepath.Join(dir, "cloud-backups")
	if err := os.MkdirAll(abDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Pre-seed two older auto backups with distinct mtimes.
	old1 := filepath.Join(abDir, "homeproxy-auto-20260101-010000.hpbackup")
	old2 := filepath.Join(abDir, "homeproxy-auto-20260102-010000.hpbackup")
	_ = os.WriteFile(old1, []byte("old1"), 0600)
	_ = os.WriteFile(old2, []byte("old2"), 0600)
	_ = os.Chtimes(old1, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour))
	_ = os.Chtimes(old2, time.Now().Add(-24*time.Hour), time.Now().Add(-24*time.Hour))

	s.cfg.AutoBackup = &autoBackupSettings{
		Enabled:       true,
		Dir:           abDir,
		IntervalHours: 24,
		KeepCount:     2,
	}
	s.backupMgr = newAutoBackupManager(s)

	dest, err := s.backupMgr.runNow()
	if err != nil {
		t.Fatalf("autoBackup runNow: %v", err)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("created auto backup missing: %v", err)
	}
	entries, _ := os.ReadDir(abDir)
	if len(entries) != 2 {
		t.Fatalf("expected 2 backups kept after prune, got %d", len(entries))
	}
	if _, err := os.Stat(old1); !os.IsNotExist(err) {
		t.Fatal("oldest auto backup should have been pruned")
	}
}
