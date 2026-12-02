package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type networkSettings struct {
	Mode        string `json:"mode,omitempty"`
	UPnPEnabled bool   `json:"upnpEnabled,omitempty"`
	DDNSURL     string `json:"ddnsUrl,omitempty"`
}

type networkDiagnosis struct {
	LanIPs              []string `json:"lanIps"`
	Hostname            string   `json:"hostname"`
	PublicIP            string   `json:"publicIp,omitempty"`
	RouterWanIP         string   `json:"routerWanIp,omitempty"`
	NATType             string   `json:"natType"`
	UPnPAvailable       bool     `json:"upnpAvailable"`
	UPnPMappedPorts     []int    `json:"upnpMappedPorts,omitempty"`
	UPnPError           string   `json:"upnpError,omitempty"`
	APIListenPort       int      `json:"apiPort"`
	TunnelListenPort    int      `json:"tunnelPort"`
	EffectivePublicURL  string   `json:"effectivePublicUrl"`
	EffectiveTunnelHost string   `json:"effectiveTunnelHost"`
	EffectiveTunnelPort int      `json:"effectiveTunnelPort"`
	RecommendedMode     string   `json:"recommendedMode"`
	LastDDNSAt          int64    `json:"lastDdnsAt,omitempty"`
	LastDDNSError       string   `json:"lastDdnsError,omitempty"`
}

type networkManager struct {
	s *server

	mu              sync.Mutex
	cancel          context.CancelFunc
	upnpControlURL  string
	upnpServiceType string
	upnpMappedPorts []int
	upnpLastAt      int64
	upnpError       string

	lastPublicIP  string
	routerWanIP   string
	lastDDNSAt    int64
	lastDDNSError string
}

func newNetworkManager(s *server) *networkManager {
	return &networkManager{s: s}
}

func (m *networkManager) start(parent context.Context) {
	if m == nil || m.s.cfg.LoopbackDev {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()

	go func() {
		m.reconcile(ctx)
		upnpTicker := time.NewTicker(25 * time.Minute)
		ddnsTicker := time.NewTicker(15 * time.Minute)
		defer upnpTicker.Stop()
		defer ddnsTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-upnpTicker.C:
				m.refreshUPnP(ctx)
			case <-ddnsTicker.C:
				m.refreshDDNS(ctx)
			}
		}
	}()
}

func (m *networkManager) stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	ctrl := m.upnpControlURL
	svc := m.upnpServiceType
	ports := append([]int(nil), m.upnpMappedPorts...)
	m.upnpMappedPorts = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ctrl != "" && len(ports) > 0 {
		ctx, c := context.WithTimeout(context.Background(), 2*time.Second)
		defer c()
		for _, port := range ports {
			_ = deleteUPnPPortMapping(ctx, ctrl, svc, port)
		}
	}
}

func (m *networkManager) applyNow() {
	if m == nil || m.s.cfg.LoopbackDev {
		return
	}
	go m.reconcile(context.Background())
}

func (m *networkManager) reconcile(ctx context.Context) {
	if m.s.cfg.LoopbackDev {
		return
	}
	m.refreshUPnP(ctx)
	m.refreshDDNS(ctx)
}

func (m *networkManager) refreshUPnP(ctx context.Context) {
	cfg := m.s.networkSnapshot()
	apiPort, tunnelPort := m.s.listenPorts()
	wantUPnP := cfg.UPnPEnabled || cfg.Mode == "upnp"

	if !wantUPnP {
		m.mu.Lock()
		ctrl := m.upnpControlURL
		svc := m.upnpServiceType
		ports := append([]int(nil), m.upnpMappedPorts...)
		m.upnpMappedPorts = nil
		m.upnpError = ""
		m.mu.Unlock()
		if ctrl != "" {
			delCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			for _, port := range ports {
				_ = deleteUPnPPortMapping(delCtx, ctrl, svc, port)
			}
		}
		return
	}

	opCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	ctrl, svc, localIP, err := discoverUPnPIGD(opCtx)
	if err != nil {
		m.mu.Lock()
		m.upnpError = err.Error()
		m.mu.Unlock()
		return
	}
	wanIP, wanErr := getUPnPExternalIP(opCtx, ctrl, svc)
	mapped := make([]int, 0, 2)
	var mapErrs []string
	for _, entry := range []struct {
		port int
		desc string
	}{
		{apiPort, "HomeProxy API"},
		{tunnelPort, "HomeProxy Tunnel"},
	} {
		if entry.port <= 0 {
			continue
		}
		if err := addUPnPPortMapping(opCtx, ctrl, svc, entry.port, localIP, entry.desc); err != nil {
			mapErrs = append(mapErrs, fmt.Sprintf("%d: %v", entry.port, err))
		} else {
			mapped = append(mapped, entry.port)
		}
	}

	m.mu.Lock()
	m.upnpControlURL = ctrl
	m.upnpServiceType = svc
	m.upnpMappedPorts = mapped
	m.upnpLastAt = time.Now().Unix()
	if wanErr == nil && wanIP != "" {
		m.routerWanIP = wanIP
	}
	if len(mapErrs) > 0 {
		m.upnpError = strings.Join(mapErrs, "; ")
	} else {
		m.upnpError = ""
	}
	m.mu.Unlock()
}

func (m *networkManager) refreshDDNS(ctx context.Context) {
	cfg := m.s.networkSnapshot()
	if strings.TrimSpace(cfg.DDNSURL) == "" {
		return
	}
	if err := validateDDNSURL(cfg.DDNSURL); err != nil {
		m.mu.Lock()
		m.lastDDNSError = err.Error()
		m.mu.Unlock()
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	pubIP, _ := fetchPublicIP(opCtx)
	target := cfg.DDNSURL
	if pubIP != "" {
		target = strings.ReplaceAll(target, "{ip}", url.QueryEscape(pubIP))
	}
	req, err := http.NewRequestWithContext(opCtx, http.MethodGet, target, nil)
	if err != nil {
		m.mu.Lock()
		m.lastDDNSError = err.Error()
		m.mu.Unlock()
		return
	}
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		m.mu.Lock()
		m.lastDDNSError = err.Error()
		m.mu.Unlock()
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	m.mu.Lock()
	if pubIP != "" {
		m.lastPublicIP = pubIP
	}
	m.lastDDNSAt = time.Now().Unix()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		m.lastDDNSError = ""
	} else {
		m.lastDDNSError = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	m.mu.Unlock()
}

func (m *networkManager) diagnose(ctx context.Context) networkDiagnosis {
	rawIPs := detectLocalIPs()
	lanIPs := make([]string, 0, len(rawIPs))
	for _, ip := range rawIPs {
		lanIPs = append(lanIPs, ip.String())
	}
	hostname, _ := os.Hostname()
	apiPort, tunnelListenPort := m.s.listenPorts()

	var pubIP, wanIP, upnpErr string
	var upnpAvail bool
	if !m.s.cfg.LoopbackDev {
		opCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			pubIP, _ = fetchPublicIP(opCtx)
		}()
		go func() {
			defer wg.Done()
			ctrl, svc, _, err := discoverUPnPIGD(opCtx)
			if err != nil {
				upnpErr = err.Error()
				return
			}
			upnpAvail = true
			if ext, err := getUPnPExternalIP(opCtx, ctrl, svc); err == nil {
				wanIP = ext
			}
		}()
		wg.Wait()
	}

	natType := classifyNAT(wanIP, pubIP)
	hasDirectPublic := pubIP != "" && slicesContains(lanIPs, pubIP)
	if hasDirectPublic && natType == "unknown" {
		natType = "public"
	}

	m.mu.Lock()
	if pubIP != "" {
		m.lastPublicIP = pubIP
	}
	if wanIP != "" {
		m.routerWanIP = wanIP
	} else {
		wanIP = m.routerWanIP
	}
	mappedPorts := append([]int(nil), m.upnpMappedPorts...)
	if upnpErr == "" {
		upnpErr = m.upnpError
	}
	lastDDNSAt := m.lastDDNSAt
	lastDDNSError := m.lastDDNSError
	m.mu.Unlock()

	recMode := "lan"
	if hasDirectPublic {
		recMode = "direct"
	} else if natType == "public" {
		if upnpAvail {
			recMode = "upnp"
		} else {
			recMode = "direct"
		}
	}

	effURL := m.s.effectivePublicURL()
	effTHost, effTPort := m.s.effectiveTunnelEndpoint()

	return networkDiagnosis{
		LanIPs:              lanIPs,
		Hostname:            hostname,
		PublicIP:            pubIP,
		RouterWanIP:         wanIP,
		NATType:             natType,
		UPnPAvailable:       upnpAvail,
		UPnPMappedPorts:     mappedPorts,
		UPnPError:           upnpErr,
		APIListenPort:       apiPort,
		TunnelListenPort:    tunnelListenPort,
		EffectivePublicURL:  effURL,
		EffectiveTunnelHost: effTHost,
		EffectiveTunnelPort: effTPort,
		RecommendedMode:     recMode,
		LastDDNSAt:          lastDDNSAt,
		LastDDNSError:       lastDDNSError,
	}
}

func slicesContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func classifyNAT(routerWanIP, publicIP string) string {
	wan := strings.TrimSpace(routerWanIP)
	pub := strings.TrimSpace(publicIP)
	if wan == "" {
		return "unknown"
	}
	ip := net.ParseIP(wan)
	if ip == nil {
		return "unknown"
	}
	_, cgnatNet, _ := net.ParseCIDR("100.64.0.0/10")
	if cgnatNet != nil && cgnatNet.Contains(ip) {
		return "cgnat"
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "cgnat"
	}
	if pub != "" && wan != pub {
		return "cgnat"
	}
	return "public"
}

func validateDDNSURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(strings.ReplaceAll(trimmed, "{ip}", "1.2.3.4"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("DDNS URL должен использовать https://")
	}
	return nil
}

func fetchPublicIP(ctx context.Context) (string, error) {
	client := &http.Client{Timeout: 4 * time.Second}
	for _, endpoint := range []string{"https://api.ipify.org", "https://ifconfig.me/ip"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(string(body)))
		if ip != nil && ip.To4() != nil {
			return ip.String(), nil
		}
	}
	return "", errors.New("не удалось определить внешний IP")
}

// --- UPnP SSDP + SOAP (stdlib) ---

func validateUPnPLocation(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("некорректный UPnP LOCATION URL")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || (!ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
		return nil, errors.New("UPnP разрешён только для локального адреса роутера")
	}
	return u, nil
}

func discoverUPnPIGD(ctx context.Context) (controlURL, serviceType, localIP string, err error) {
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return "", "", "", err
	}
	defer pc.Close()

	dst, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return "", "", "", err
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = pc.SetDeadline(deadline)

	for _, st := range []string{
		"urn:schemas-upnp-org:service:WANIPConnection:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	} {
		msg := fmt.Sprintf("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", st)
		_, _ = pc.WriteTo([]byte(msg), dst)
	}

	buf := make([]byte, 4096)
	var locations []string
	seen := make(map[string]struct{})
	for {
		n, _, readErr := pc.ReadFrom(buf)
		if readErr != nil {
			break
		}
		if loc := extractSSDPHeader(string(buf[:n]), "LOCATION"); loc != "" {
			if _, ok := seen[loc]; !ok {
				seen[loc] = struct{}{}
				locations = append(locations, loc)
			}
		}
	}
	if len(locations) == 0 {
		return "", "", "", errors.New("роутер не ответил на UPnP SSDP")
	}

	for _, loc := range locations {
		u, err := validateUPnPLocation(loc)
		if err != nil {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			continue
		}
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		ctrl, svc, parseErr := parseUPnPControlURL(u, body)
		if parseErr == nil {
			if conn, dialErr := net.DialTimeout("udp4", u.Host, time.Second); dialErr == nil {
				if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
					localIP = addr.IP.String()
				}
				conn.Close()
			}
			if localIP == "" {
				if ips := detectLocalIPs(); len(ips) > 0 {
					localIP = ips[0].String()
				}
			}
			return ctrl, svc, localIP, nil
		}
	}
	return "", "", "", errors.New("UPnP сервис WANIPConnection не найден на роутере")
}

func extractSSDPHeader(packet, header string) string {
	want := strings.ToLower(header) + ":"
	for _, line := range strings.Split(packet, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), want) {
			return strings.TrimSpace(trimmed[len(want):])
		}
	}
	return ""
}

type upnpRootXML struct {
	Device upnpDeviceXML `xml:"device"`
}
type upnpDeviceXML struct {
	ServiceList []upnpServiceXML `xml:"serviceList>service"`
	DeviceList  []upnpDeviceXML  `xml:"deviceList>device"`
}
type upnpServiceXML struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

func parseUPnPControlURL(base *url.URL, doc []byte) (string, string, error) {
	var root upnpRootXML
	if err := xml.Unmarshal(doc, &root); err != nil {
		return "", "", err
	}
	var find func(d upnpDeviceXML) (string, string, bool)
	find = func(d upnpDeviceXML) (string, string, bool) {
		for _, svc := range d.ServiceList {
			if strings.Contains(svc.ServiceType, "WANIPConnection") || strings.Contains(svc.ServiceType, "WANPPPConnection") {
				rel, err := url.Parse(strings.TrimSpace(svc.ControlURL))
				if err == nil {
					resolved := base.ResolveReference(rel)
					if _, err := validateUPnPLocation(resolved.String()); err == nil {
						return resolved.String(), svc.ServiceType, true
					}
				}
			}
		}
		for _, sub := range d.DeviceList {
			if c, s, ok := find(sub); ok {
				return c, s, true
			}
		}
		return "", "", false
	}
	ctrl, svc, ok := find(root.Device)
	if !ok {
		return "", "", errors.New("WANIPConnection controlURL not found")
	}
	return ctrl, svc, nil
}

func upnpSOAPCall(ctx context.Context, controlURL, serviceType, action, innerXML string) ([]byte, error) {
	envelope := fmt.Sprintf(
		`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`,
		action, serviceType, innerXML, action,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL, strings.NewReader(envelope))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPACTION", fmt.Sprintf(`"%s#%s"`, serviceType, action))
	resp, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("UPnP %s HTTP %d", action, resp.StatusCode)
	}
	return body, nil
}

func parseUPnPExternalIP(xmlBytes []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "NewExternalIPAddress" {
			var val string
			if err := dec.DecodeElement(&val, &se); err == nil {
				return strings.TrimSpace(val), nil
			}
		}
	}
	return "", errors.New("NewExternalIPAddress not found")
}

func getUPnPExternalIP(ctx context.Context, controlURL, serviceType string) (string, error) {
	body, err := upnpSOAPCall(ctx, controlURL, serviceType, "GetExternalIPAddress", "")
	if err != nil {
		return "", err
	}
	return parseUPnPExternalIP(body)
}

func addUPnPPortMapping(ctx context.Context, controlURL, serviceType string, port int, internalClient, desc string) error {
	var body strings.Builder
	fmt.Fprintf(&body, `<NewRemoteHost></NewRemoteHost>`)
	fmt.Fprintf(&body, `<NewExternalPort>%d</NewExternalPort>`, port)
	fmt.Fprintf(&body, `<NewProtocol>TCP</NewProtocol>`)
	fmt.Fprintf(&body, `<NewInternalPort>%d</NewInternalPort>`, port)
	fmt.Fprintf(&body, `<NewInternalClient>%s</NewInternalClient>`, xmlEscape(internalClient))
	fmt.Fprintf(&body, `<NewEnabled>1</NewEnabled>`)
	fmt.Fprintf(&body, `<NewPortMappingDescription>%s</NewPortMappingDescription>`, xmlEscape(desc))
	fmt.Fprintf(&body, `<NewLeaseDuration>3600</NewLeaseDuration>`)
	_, err := upnpSOAPCall(ctx, controlURL, serviceType, "AddPortMapping", body.String())
	return err
}

func deleteUPnPPortMapping(ctx context.Context, controlURL, serviceType string, port int) error {
	inner := fmt.Sprintf(`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>`, port)
	_, err := upnpSOAPCall(ctx, controlURL, serviceType, "DeletePortMapping", inner)
	return err
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// --- Config persistence & HTTP handlers ---

func saveServerConfig(cfgPath string, patch func(raw map[string]any) error) error {
	if strings.TrimSpace(cfgPath) == "" {
		return errors.New("server configuration file path is unavailable")
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	raw := make(map[string]any)
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if err := patch(raw); err != nil {
		return err
	}
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(cfgPath), ".server.json-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, cfgPath)
}

func replaceAddrPort(listenAddr string, port int) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || host == "" {
		host = "0.0.0.0"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *server) networkSnapshot() networkSettings {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.cfg.Network == nil {
		return networkSettings{Mode: "lan"}
	}
	cp := *s.cfg.Network
	if cp.Mode == "" {
		cp.Mode = "lan"
	}
	return cp
}

func (s *server) listenPorts() (apiPort, tunnelPort int) {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if _, p, err := net.SplitHostPort(s.cfg.Listen); err == nil {
		apiPort, _ = strconv.Atoi(p)
	}
	if _, p, err := net.SplitHostPort(s.cfg.TunnelListen); err == nil {
		tunnelPort, _ = strconv.Atoi(p)
	}
	return apiPort, tunnelPort
}

func (s *server) effectivePublicURL() string {
	s.cfgMu.RLock()
	base := s.cfg.PublicURL
	s.cfgMu.RUnlock()
	return base
}

func (s *server) effectiveTunnelEndpoint() (string, int) {
	s.cfgMu.RLock()
	host := s.cfg.TunnelHost
	port := s.cfg.TunnelPort
	s.cfgMu.RUnlock()
	return host, port
}

func (s *server) networkPayload(ctx context.Context, restartRequired bool) obj {
	netCfg := s.networkSnapshot()
	apiPort, _ := s.listenPorts()
	s.cfgMu.RLock()
	pubURL := s.cfg.PublicURL
	tHost := s.cfg.TunnelHost
	tPort := s.cfg.TunnelPort
	s.cfgMu.RUnlock()

	return obj{
		"mode":            netCfg.Mode,
		"upnpEnabled":     netCfg.UPnPEnabled,
		"publicUrl":       pubURL,
		"apiPort":         apiPort,
		"tunnelHost":      tHost,
		"tunnelPort":      tPort,
		"ddnsUrl":         netCfg.DDNSURL,
		"restartRequired": restartRequired,
		"diagnosis":       s.netMgr.diagnose(ctx),
	}
}

func (s *server) getNetwork(w http.ResponseWriter, r *http.Request) {
	send(w, 200, s.networkPayload(r.Context(), false))
}

func (s *server) diagnoseNetworkHandler(w http.ResponseWriter, r *http.Request) {
	send(w, 200, s.netMgr.diagnose(r.Context()))
}

func (s *server) putNetwork(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode        string `json:"mode"`
		UPnPEnabled bool   `json:"upnpEnabled"`
		PublicURL   string `json:"publicUrl"`
		APIPort     int    `json:"apiPort"`
		TunnelHost  string `json:"tunnelHost"`
		TunnelPort  int    `json:"tunnelPort"`
		DDNSURL     string `json:"ddnsUrl"`
	}
	if !decode(w, r, &in) {
		return
	}

	switch in.Mode {
	case "", "lan", "direct", "upnp":
	default:
		fail(w, 400, "invalid_network_mode")
		return
	}
	mode := in.Mode
	if mode == "" {
		mode = "lan"
	}

	if err := validateDDNSURL(in.DDNSURL); err != nil {
		fail(w, 400, "invalid_ddns_url")
		return
	}

	curAPIPort, curTunnelListenPort := s.listenPorts()
	s.cfgMu.RLock()
	curListen := s.cfg.Listen
	curTunnelListen := s.cfg.TunnelListen
	curPubURL := s.cfg.PublicURL
	curTHost := s.cfg.TunnelHost
	curTPort := s.cfg.TunnelPort
	curLoopback := s.cfg.LoopbackDev
	curCert := s.cfg.CertFile
	curKey := s.cfg.TLSKeyFile
	s.cfgMu.RUnlock()

	pubURL := strings.TrimRight(strings.TrimSpace(in.PublicURL), "/")
	if pubURL == "" {
		pubURL = curPubURL
	}
	u, err := url.Parse(pubURL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(curLoopback && u.Scheme == "http")) {
		fail(w, 400, "invalid_public_url")
		return
	}

	nextAPIPort := curAPIPort
	if in.APIPort != 0 {
		if !validPort(in.APIPort) {
			fail(w, 400, "invalid_api_port")
			return
		}
		nextAPIPort = in.APIPort
	}

	tHost := strings.TrimSpace(in.TunnelHost)
	if tHost == "" {
		tHost = u.Hostname()
		if tHost == "" {
			tHost = curTHost
		}
	}
	if !validHost(tHost) {
		fail(w, 400, "invalid_tunnel_host")
		return
	}

	tPort := in.TunnelPort
	if tPort == 0 {
		tPort = curTPort
	} else if !validPort(tPort) {
		fail(w, 400, "invalid_tunnel_port")
		return
	}

	nextListen := curListen
	if nextAPIPort > 0 {
		nextListen = replaceAddrPort(curListen, nextAPIPort)
	}
	nextTunnelListen := curTunnelListen
	if tPort > 0 {
		nextTunnelListen = replaceAddrPort(curTunnelListen, tPort)
	}

	restartRequired := (nextAPIPort > 0 && nextAPIPort != curAPIPort) ||
		(tPort > 0 && curTunnelListenPort > 0 && tPort != curTunnelListenPort)

	nextNet := networkSettings{
		Mode:        mode,
		UPnPEnabled: in.UPnPEnabled || mode == "upnp",
		DDNSURL:     strings.TrimSpace(in.DDNSURL),
	}

	s.write.Lock()
	if s.cfgPath != "" {
		if err := saveServerConfig(s.cfgPath, func(raw map[string]any) error {
			raw["listen"] = nextListen
			raw["tunnelListen"] = nextTunnelListen
			raw["publicUrl"] = pubURL
			raw["tunnelHost"] = tHost
			raw["tunnelPort"] = tPort
			raw["network"] = nextNet
			return nil
		}); err != nil {
			s.write.Unlock()
			internal(w, err)
			return
		}
	}
	if tHost != curTHost || tPort != curTPort {
		_, _ = s.db.Exec("UPDATE state SET revision = revision + 1")
	}
	s.cfgMu.Lock()
	s.cfg.Listen = nextListen
	s.cfg.TunnelListen = nextTunnelListen
	s.cfg.PublicURL = pubURL
	s.cfg.TunnelHost = tHost
	s.cfg.TunnelPort = tPort
	s.cfg.Network = &nextNet
	s.cfgMu.Unlock()
	s.write.Unlock()

	if !curLoopback && curCert != "" && curKey != "" {
		_ = ensurePortableTLSSAN(curCert, curKey, []string{u.Hostname(), tHost})
	}
	if !curLoopback {
		s.netMgr.applyNow()
	}

	send(w, 200, s.networkPayload(r.Context(), restartRequired))
}
