package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestClassifyNAT(t *testing.T) {
	cases := []struct {
		wan  string
		pub  string
		want string
	}{
		{"100.64.12.34", "203.0.113.5", "cgnat"},
		{"100.127.255.1", "203.0.113.5", "cgnat"},
		{"192.168.100.2", "203.0.113.5", "cgnat"},
		{"10.10.0.5", "203.0.113.5", "cgnat"},
		{"198.51.100.2", "203.0.113.5", "cgnat"},
		{"203.0.113.5", "203.0.113.5", "public"},
		{"203.0.113.5", "", "public"},
		{"", "203.0.113.5", "unknown"},
		{"not-an-ip", "203.0.113.5", "unknown"},
	}
	for _, tc := range cases {
		if got := classifyNAT(tc.wan, tc.pub); got != tc.want {
			t.Errorf("classifyNAT(%q, %q) = %q, want %q", tc.wan, tc.pub, got, tc.want)
		}
	}
}

func TestUPnPXMLParsingAndSSRFValidation(t *testing.T) {
	if _, err := validateUPnPLocation("http://192.168.1.1:5000/rootDesc.xml"); err != nil {
		t.Fatalf("expected private LAN URL to pass, got %v", err)
	}
	for _, bad := range []string{
		"http://127.0.0.1:8080/desc.xml",
		"http://8.8.8.8/desc.xml",
		"https://evil.example/desc.xml",
		"ftp://192.168.1.1/desc.xml",
	} {
		if _, err := validateUPnPLocation(bad); err == nil {
			t.Fatalf("expected validateUPnPLocation(%q) to fail", bad)
		}
	}

	base, _ := url.Parse("http://192.168.1.1:49152/igd.xml")
	igdXML := `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>`
	ctrl, svc, err := parseUPnPControlURL(base, []byte(igdXML))
	if err != nil {
		t.Fatalf("parseUPnPControlURL failed: %v", err)
	}
	if ctrl != "http://192.168.1.1:49152/ctl/IPConn" || svc != "urn:schemas-upnp-org:service:WANIPConnection:1" {
		t.Fatalf("unexpected UPnP result: ctrl=%q svc=%q", ctrl, svc)
	}

	soapResp := `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
      <NewExternalIPAddress>198.51.100.42</NewExternalIPAddress>
    </u:GetExternalIPAddressResponse>
  </s:Body>
</s:Envelope>`
	extIP, err := parseUPnPExternalIP([]byte(soapResp))
	if err != nil || extIP != "198.51.100.42" {
		t.Fatalf("parseUPnPExternalIP = %q, %v", extIP, err)
	}
}

func TestEnsurePortableTLSSAN(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	if err := ensurePortableTLSSAN(certPath, keyPath, []string{"192.168.55.10", "myhome.example.com"}); err != nil {
		t.Fatalf("initial ensurePortableTLSSAN: %v", err)
	}
	readCert := func() *x509.Certificate {
		raw, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	c1 := readCert()
	if !slices.Contains(c1.DNSNames, "myhome.example.com") {
		t.Fatalf("expected myhome.example.com in DNSNames, got %v", c1.DNSNames)
	}
	hasIP := false
	for _, ip := range c1.IPAddresses {
		if ip.String() == "192.168.55.10" {
			hasIP = true
		}
	}
	if !hasIP {
		t.Fatalf("expected 192.168.55.10 in IPAddresses, got %v", c1.IPAddresses)
	}

	// Adding a new host must regenerate the portable certificate cleanly.
	if err := ensurePortableTLSSAN(certPath, keyPath, []string{"ddns.example.org"}); err != nil {
		t.Fatalf("update ensurePortableTLSSAN: %v", err)
	}
	c2 := readCert()
	if !slices.Contains(c2.DNSNames, "ddns.example.org") {
		t.Fatalf("expected ddns.example.org in DNSNames, got %v", c2.DNSNames)
	}

	// User-supplied cert with a different CN must NOT be overwritten.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Custom User Certificate"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	customPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, customPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensurePortableTLSSAN(certPath, keyPath, []string{"another.example.com"}); err != nil {
		t.Fatalf("custom cert ensurePortableTLSSAN: %v", err)
	}
	after, _ := os.ReadFile(certPath)
	if !bytes.Equal(customPEM, after) {
		t.Fatal("user-supplied certificate was overwritten")
	}
}

func TestAdminNetworkEndpointsAndPortsConfig(t *testing.T) {
	s, token := testServer(t, "http://127.0.0.1:9")
	s.cfg.Listen = "127.0.0.1:8443"
	s.cfg.TunnelListen = "127.0.0.1:8444"
	s.cfg.TunnelPort = 8444
	s.netMgr = newNetworkManager(s)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.json")
	initialCfg := `{
  "listen": "127.0.0.1:8443",
  "publicUrl": "http://127.0.0.1:8443",
  "database": "data/homeproxy.sqlite",
  "keyFile": "data/vault.key",
  "realityKeyFile": "data/reality.key",
  "singBox": "sing-box.exe",
  "tunnelListen": "127.0.0.1:8444",
  "tunnelHost": "127.0.0.1",
  "tunnelPort": 8444,
  "handshakeHost": "127.0.0.1",
  "handshakePort": 443,
  "serverName": "localhost",
  "probeUrl": "http://127.0.0.1:9",
  "loopbackDev": true
}
`
	if err := os.WriteFile(cfgPath, []byte(initialCfg), 0600); err != nil {
		t.Fatal(err)
	}
	s.cfgPath = cfgPath

	mux := http.NewServeMux()
	s.adminRoutes(mux)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}

	// Updating publicUrl and host without changing listen/tunnelListen ports -> restartRequired=false.
	rr := doReq("PUT", "/api/v1/admin/network", map[string]any{
		"mode":        "direct",
		"upnpEnabled": false,
		"publicUrl":   "http://127.0.0.1:8443",
		"apiPort":     8443,
		"tunnelHost":  "127.0.0.1",
		"tunnelPort":  8444,
		"ddnsUrl":     "https://duckdns.org/update?domains=test&token=abc&ip={ip}",
	})
	if rr.Code != 200 {
		t.Fatalf("PUT network status = %d: %s", rr.Code, rr.Body.String())
	}
	var got map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	if got["restartRequired"] != false || got["mode"] != "direct" {
		t.Fatalf("unexpected PUT network response: %v", got)
	}

	// Changing apiPort and tunnelPort -> updates listen/tunnelListen and returns restartRequired=true while keeping relative paths.
	rr2 := doReq("PUT", "/api/v1/admin/network", map[string]any{
		"mode":        "upnp",
		"upnpEnabled": true,
		"publicUrl":   "http://127.0.0.1:9443",
		"apiPort":     9443,
		"tunnelHost":  "127.0.0.1",
		"tunnelPort":  9444,
	})
	if rr2.Code != 200 {
		t.Fatalf("second PUT network status = %d: %s", rr2.Code, rr2.Body.String())
	}
	var got2 map[string]any
	_ = json.Unmarshal(rr2.Body.Bytes(), &got2)
	if got2["restartRequired"] != true || got2["apiPort"] != float64(9443) || got2["tunnelPort"] != float64(9444) {
		t.Fatalf("unexpected second PUT result: %v", got2)
	}

	savedRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	_ = json.Unmarshal(savedRaw, &saved)
	if saved["database"] != "data/homeproxy.sqlite" {
		t.Fatalf("relative path in server.json overwritten: %v", saved["database"])
	}
	if saved["listen"] != "127.0.0.1:9443" || saved["tunnelListen"] != "127.0.0.1:9444" {
		t.Fatalf("ports in server.json not updated: listen=%v tunnelListen=%v", saved["listen"], saved["tunnelListen"])
	}
}
