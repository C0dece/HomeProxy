package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestCheckServerUpdateFromVerifiesSignatureAndSchema(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	manifest := map[string]any{
		"format": 1,
		"artifacts": []map[string]any{
			{
				"component": "server", "channel": "stable", "version": "0.3.1",
				"platform": runtime.GOOS, "arch": runtime.GOARCH,
				"apiMin": 1, "apiMax": 1, "dbSchema": 4, "notes": "Downgrade blocked",
			},
			{
				"component": "server", "channel": "stable", "version": "0.3.2",
				"platform": runtime.GOOS, "arch": runtime.GOARCH,
				"apiMin": 1, "apiMax": 1, "dbSchema": 5, "notes": "HomeProxy 0.3.2",
			},
		},
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawManifest))
	tamperSig := false

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release.json":
			_, _ = w.Write(rawManifest)
		case "/release.sig":
			if tamperSig {
				_, _ = w.Write([]byte("AAAA"))
				return
			}
			_, _ = w.Write([]byte(sig))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	info, err := checkServerUpdateFrom(context.Background(), srv.Client(), srv.URL, pubPEM, "0.3.0", 1, 5, true)
	if err != nil {
		t.Fatalf("expected valid update check, got %v", err)
	}
	if !info.Available || info.Latest != "0.3.2" || !info.CanApply {
		t.Fatalf("unexpected update info: %+v", info)
	}

	// Same or higher installed version -> no update.
	upToDate, err := checkServerUpdateFrom(context.Background(), srv.Client(), srv.URL, pubPEM, "0.3.2", 1, 5, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if upToDate.Available {
		t.Fatalf("expected no update available when already on 0.3.2: %+v", upToDate)
	}

	// Schema downgrade (installed schema 6 vs artifacts 4, 5) -> no update.
	downgrade, err := checkServerUpdateFrom(context.Background(), srv.Client(), srv.URL, pubPEM, "0.3.0", 1, 6, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if downgrade.Available {
		t.Fatalf("expected schema downgrade to be rejected: %+v", downgrade)
	}

	// Bad signature -> error.
	tamperSig = true
	if _, err := checkServerUpdateFrom(context.Background(), srv.Client(), srv.URL, pubPEM, "0.3.0", 1, 5, true); err == nil {
		t.Fatal("expected signature verification error")
	}
}

func TestPreLoginUpdateEndpointsAndBrowserConfigProxies(t *testing.T) {
	s, adminToken := testServer(t, "http://127.0.0.1:80/probe")
	h := s.handler()

	// Pre-login update check: allowed from loopback without token, rejected from external IP.
	loopReq := httptest.NewRequest(http.MethodGet, "/api/v1/updates/check", nil)
	loopReq.RemoteAddr = "127.0.0.1:54321"
	loopRec := httptest.NewRecorder()
	h.ServeHTTP(loopRec, loopReq)
	if loopRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from loopback /api/v1/updates/check, got %d: %s", loopRec.Code, loopRec.Body.String())
	}

	extReq := httptest.NewRequest(http.MethodGet, "/api/v1/updates/check", nil)
	extReq.RemoteAddr = "203.0.113.5:54321"
	extRec := httptest.NewRecorder()
	h.ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from external IP /api/v1/updates/check, got %d", extRec.Code)
	}

	// Browser transport config should receive proxies assigned to its user.
	uRec := doJSON(t, h, http.MethodPost, "/api/v1/admin/users", adminToken, map[string]any{"name": "BrowserUser"})
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var user struct{ ID string }
	_ = json.Unmarshal(uRec.Body.Bytes(), &user)

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxySrv.Close()
	parsed, _ := url.Parse(proxySrv.URL)
	port, _ := strconv.Atoi(parsed.Port())
	pRec := doJSON(t, h, http.MethodPut, "/api/v1/admin/proxies", adminToken, map[string]any{
		"name": "ExtHTTP", "host": parsed.Hostname(), "port": port, "tls": false,
	})
	if pRec.Code != http.StatusCreated && pRec.Code != http.StatusOK {
		t.Fatalf("create proxy failed: %d %s", pRec.Code, pRec.Body.String())
	}
	var proxy struct{ ID string }
	_ = json.Unmarshal(pRec.Body.Bytes(), &proxy)
	rRec := doJSON(t, h, http.MethodPut, "/api/v1/admin/routes", adminToken, map[string]any{
		"userId": user.ID, "proxyIds": []string{proxy.ID},
	})
	if rRec.Code != http.StatusNoContent {
		t.Fatalf("assign routes failed: %d %s", rRec.Code, rRec.Body.String())
	}

	invRec := doJSON(t, h, http.MethodPost, "/api/v1/admin/invites", adminToken, map[string]any{
		"userId": user.ID, "label": "Browser Ext", "transport": "browser", "minutes": 15,
	})
	if invRec.Code != http.StatusCreated {
		t.Fatalf("create invite failed: %d %s", invRec.Code, invRec.Body.String())
	}
	var inv struct{ Link string }
	_ = json.Unmarshal(invRec.Body.Bytes(), &inv)
	tok := strings.Split(inv.Link, "#")[1]
	devKey := randomToken()
	connRec := doJSON(t, h, http.MethodPost, "/api/v1/connect", "", map[string]any{
		"token": tok, "deviceKey": devKey, "transport": "browser",
	})
	if connRec.Code != http.StatusCreated {
		t.Fatalf("connect browser failed: %d %s", connRec.Code, connRec.Body.String())
	}

	cfgReq := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	cfgReq.Header.Set("Authorization", "Bearer "+devKey)
	cfgRec := httptest.NewRecorder()
	h.ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("browser config failed: %d %s", cfgRec.Code, cfgRec.Body.String())
	}
	var cfg struct {
		Proxies []struct{ Name, Host string } `json:"proxies"`
	}
	_ = json.Unmarshal(cfgRec.Body.Bytes(), &cfg)
	if len(cfg.Proxies) != 1 || cfg.Proxies[0].Name != "ExtHTTP" {
		t.Fatalf("expected 1 proxy in browser config, got %+v", cfg.Proxies)
	}
}
