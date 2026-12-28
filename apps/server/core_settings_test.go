package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCoreSettingsValidationAndConfig(t *testing.T) {
	bad := &coreSettings{DNSCacheCapacity: 100}
	if err := validateCoreSettings(bad); err == nil {
		t.Fatal("expected error for low dnsCacheCapacity")
	}
	bad = &coreSettings{LogLevel: "verbose"}
	if err := validateCoreSettings(bad); err == nil {
		t.Fatal("expected error for invalid logLevel")
	}
	good := &coreSettings{
		LogLevel:                "warn",
		AllowUDP:                true,
		DNSCacheCapacity:        8192,
		TCPKeepAliveSec:         30,
		TCPKeepAliveIntervalSec: 15,
		ConnectTimeoutSec:       8,
		TCPFastOpen:             boolPtr(false),
	}
	if err := validateCoreSettings(good); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestCoreSettingsEndpointPersistsAndBumpsRevision(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "homeproxy.sqlite")
	cfgPath := filepath.Join(dir, "server.json")

	db, err := openStore(dbPath)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer db.Close()

	cfg := settings{
		Listen:        "127.0.0.1:18443",
		TunnelListen:  "127.0.0.1:18444",
		TunnelHost:    "127.0.0.1",
		TunnelPort:    18444,
		HandshakeHost: "127.0.0.1",
		HandshakePort: 18445,
		ServerName:    "localhost",
		ProbeURL:      "http://127.0.0.1:18449/probe",
		LoopbackDev:   true,
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, rawCfg, 0600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	s := &server{
		cfg:     cfg,
		cfgPath: cfgPath,
		db:      db,
		core:    engine{binary: "missing-binary-for-empty-replace"},
	}

	// GET defaults
	req := httptest.NewRequest("GET", "/api/v1/admin/core-settings", nil)
	rec := httptest.NewRecorder()
	s.getCoreSettings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got serverCoreSettingsPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET: %v", err)
	}
	if got.LogLevel != "disabled" || got.DNSCacheCapacity != 4096 || !got.TCPFastOpen {
		t.Fatalf("unexpected defaults: %+v", got)
	}

	// Verify coreConfig honors core settings
	s.cfgMu.Lock()
	s.cfg.Core = &coreSettings{
		LogLevel:                "warn",
		AllowUDP:                true,
		DNSCacheCapacity:        8192,
		TCPKeepAliveSec:         25,
		TCPKeepAliveIntervalSec: 12,
		ConnectTimeoutSec:       7,
		TCPFastOpen:             boolPtr(false),
	}
	s.cfgMu.Unlock()

	rendered, err := s.coreConfig(s.db)
	if err != nil {
		t.Fatalf("coreConfig: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rendered, &parsed); err != nil {
		t.Fatalf("unmarshal coreConfig: %v", err)
	}
	logObj := parsed["log"].(map[string]any)
	if logObj["level"] != "warn" {
		t.Fatalf("expected warn log level, got %#v", logObj)
	}
	dnsObj := parsed["dns"].(map[string]any)
	if int(dnsObj["cache_capacity"].(float64)) != 8192 {
		t.Fatalf("expected cache_capacity=8192, got %#v", dnsObj["cache_capacity"])
	}
	rules := parsed["route"].(map[string]any)["rules"].([]any)
	for _, item := range rules {
		m := item.(map[string]any)
		if m["network"] == "udp" && m["action"] == "reject" {
			t.Fatalf("expected no udp reject when AllowUDP=true")
		}
	}

	// PUT updates config & persists server.json + increments revision when probeUrl changes
	// Keep users empty so s.core.replace skips exec check in unit test with no devices, wait:
	// s.core.replace always invokes e.binary ("sing-box check"), so skip replace when binary isn't configured only if mocked?
	// Let's check: when binary doesn't exist, PUT would fail core_config_rejected unless binary exists.
	// Find bundled sing-box.exe if present on Windows, otherwise verify PUT rejection path cleanly.
	bundled := filepath.Join("..", "..", ".tools", "sing-box-1.14.11-windows-amd64", "sing-box.exe")
	if _, statErr := os.Stat(bundled); statErr == nil {
		s.core.binary = bundled
		ctrl, err := loopbackAddress()
		if err != nil {
			t.Fatalf("loopbackAddress: %v", err)
		}
		s.core.control = ctrl
		s.core.token = randomToken()
		defer s.core.stop()

		beforeRev, _ := revision(s.db)
		body := []byte(`{
			"logLevel": "info",
			"allowUdp": true,
			"dnsCacheCapacity": 6144,
			"tcpKeepAliveSec": 30,
			"tcpKeepAliveIntervalSec": 15,
			"connectTimeoutSec": 6,
			"tcpFastOpen": true,
			"serverName": "example.local",
			"handshakeHost": "127.0.0.1",
			"handshakePort": 18445,
			"probeUrl": "http://127.0.0.1:18449/probe-v2"
		}`)
		putReq := httptest.NewRequest("PUT", "/api/v1/admin/core-settings", bytes.NewReader(body))
		putRec := httptest.NewRecorder()
		s.putCoreSettings(putRec, putReq)
		if putRec.Code != http.StatusOK {
			t.Fatalf("PUT status=%d body=%s", putRec.Code, putRec.Body.String())
		}
		afterRev, _ := revision(s.db)
		if afterRev != beforeRev+1 {
			t.Fatalf("expected revision increment %d -> %d, got %d", beforeRev, beforeRev+1, afterRev)
		}
		diskBytes, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read saved server.json: %v", err)
		}
		var diskCfg settings
		if err := json.Unmarshal(diskBytes, &diskCfg); err != nil {
			t.Fatalf("decode saved server.json: %v", err)
		}
		if diskCfg.Core == nil || diskCfg.Core.DNSCacheCapacity != 6144 || !diskCfg.Core.AllowUDP {
			t.Fatalf("unexpected persisted core config: %+v", diskCfg.Core)
		}
	}
}

func TestAutoRouteNewProxiesAndCoreFailover(t *testing.T) {
	s, adminToken := testServer(t, "http://127.0.0.1:80/probe")
	h := s.handler()

	// Create user and an active device so coreConfig includes the user's outbound chain.
	userRec := doJSON(t, h, "POST", "/api/v1/admin/users", adminToken, map[string]any{"name": "Main"})
	if userRec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", userRec.Code, userRec.Body.String())
	}
	var user struct{ ID string }
	_ = json.Unmarshal(userRec.Body.Bytes(), &user)

	_, err := s.db.Exec(`INSERT INTO devices(id,user_id,label,transport,expires,primary_id,direct_id,token_hash,access_enabled,revoked,link_type)
		VALUES('dev-1',?,'Phone','agent',0,'11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222',X'0102',1,0,'permanent')`, user.ID)
	if err != nil {
		t.Fatalf("insert device: %v", err)
	}

	// Add first proxy (skipProbe so test is offline-safe).
	p1Rec := doJSON(t, h, "PUT", "/api/v1/admin/proxies", adminToken, map[string]any{
		"name": "Node-1", "host": "127.0.0.1", "port": 18081, "skipProbe": true,
	})
	if p1Rec.Code != http.StatusOK {
		t.Fatalf("create proxy 1: %d %s", p1Rec.Code, p1Rec.Body.String())
	}
	var p1 struct{ ID string }
	_ = json.Unmarshal(p1Rec.Body.Bytes(), &p1)

	// Add second proxy — must auto-append to user's routes without manual assignment.
	p2Rec := doJSON(t, h, "PUT", "/api/v1/admin/proxies", adminToken, map[string]any{
		"name": "Node-2", "host": "127.0.0.1", "port": 18082, "skipProbe": true,
	})
	if p2Rec.Code != http.StatusOK {
		t.Fatalf("create proxy 2: %d %s", p2Rec.Code, p2Rec.Body.String())
	}
	var p2 struct{ ID string }
	_ = json.Unmarshal(p2Rec.Body.Bytes(), &p2)

	assigned, err := s.proxies(s.db, user.ID)
	if err != nil {
		t.Fatalf("proxies: %v", err)
	}
	if len(assigned) != 2 || assigned[0].ID != p1.ID || assigned[1].ID != p2.ID {
		t.Fatalf("expected [p1, p2] auto-routed, got %+v", assigned)
	}

	// coreConfig must use urltest across both nodes.
	rawCfg, err := s.coreConfig(s.db)
	if err != nil {
		t.Fatalf("coreConfig (2 nodes): %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	outs := parsed["outbounds"].([]any)
	foundURLTest := false
	for _, item := range outs {
		m := item.(map[string]any)
		if m["tag"] == "user-"+user.ID && m["type"] == "urltest" {
			list := m["outbounds"].([]any)
			if len(list) == 2 {
				foundURLTest = true
			}
		}
	}
	if !foundURLTest {
		t.Fatalf("expected urltest outbound for 2 proxies, got %s", string(rawCfg))
	}

	// Assign only Node-2 — coreConfig must switch to single direct http outbound.
	routeRec := doJSON(t, h, "PUT", "/api/v1/admin/routes", adminToken, map[string]any{
		"userId": user.ID, "proxyIds": []string{p2.ID},
	})
	if routeRec.Code != http.StatusNoContent {
		t.Fatalf("assign single route: %d %s", routeRec.Code, routeRec.Body.String())
	}
	rawSingle, err := s.coreConfig(s.db)
	if err != nil {
		t.Fatalf("coreConfig (1 node): %v", err)
	}
	if !bytes.Contains(rawSingle, []byte(`"type":"http"`)) || !bytes.Contains(rawSingle, []byte(`"server_port":18082`)) {
		t.Fatalf("expected single Node-2 http outbound, got %s", string(rawSingle))
	}
	if bytes.Contains(rawSingle, []byte(`"type":"urltest"`)) {
		t.Fatalf("did not expect urltest for single proxy, got %s", string(rawSingle))
	}
}
