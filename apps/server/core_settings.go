package main

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type coreSettings struct {
	LogLevel                string `json:"logLevel,omitempty"`
	AllowUDP                bool   `json:"allowUdp,omitempty"`
	DNSCacheCapacity        int    `json:"dnsCacheCapacity,omitempty"`
	TCPKeepAliveSec         int    `json:"tcpKeepAliveSec,omitempty"`
	TCPKeepAliveIntervalSec int    `json:"tcpKeepAliveIntervalSec,omitempty"`
	ConnectTimeoutSec       int    `json:"connectTimeoutSec,omitempty"`
	TCPFastOpen             *bool  `json:"tcpFastOpen,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func normalizedCoreSettings(c *coreSettings) coreSettings {
	out := coreSettings{
		LogLevel:                "disabled",
		AllowUDP:                false,
		DNSCacheCapacity:        4096,
		TCPKeepAliveSec:         20,
		TCPKeepAliveIntervalSec: 10,
		ConnectTimeoutSec:       5,
		TCPFastOpen:             boolPtr(true),
	}
	if c == nil {
		return out
	}
	if level := strings.ToLower(strings.TrimSpace(c.LogLevel)); level != "" {
		out.LogLevel = level
	}
	out.AllowUDP = c.AllowUDP
	if c.DNSCacheCapacity != 0 {
		out.DNSCacheCapacity = c.DNSCacheCapacity
	}
	if c.TCPKeepAliveSec != 0 {
		out.TCPKeepAliveSec = c.TCPKeepAliveSec
	}
	if c.TCPKeepAliveIntervalSec != 0 {
		out.TCPKeepAliveIntervalSec = c.TCPKeepAliveIntervalSec
	}
	if c.ConnectTimeoutSec != 0 {
		out.ConnectTimeoutSec = c.ConnectTimeoutSec
	}
	if c.TCPFastOpen != nil {
		out.TCPFastOpen = boolPtr(*c.TCPFastOpen)
	}
	return out
}

func validateCoreSettings(c *coreSettings) error {
	if c == nil {
		return nil
	}
	n := normalizedCoreSettings(c)
	switch n.LogLevel {
	case "disabled", "error", "warn", "info", "debug":
	default:
		return errors.New("core logLevel must be disabled, error, warn, info or debug")
	}
	if n.DNSCacheCapacity < 512 || n.DNSCacheCapacity > 16384 {
		return errors.New("core dnsCacheCapacity must be between 512 and 16384")
	}
	if n.TCPKeepAliveSec < 5 || n.TCPKeepAliveSec > 120 {
		return errors.New("core tcpKeepAliveSec must be between 5 and 120")
	}
	if n.TCPKeepAliveIntervalSec < 5 || n.TCPKeepAliveIntervalSec > 60 {
		return errors.New("core tcpKeepAliveIntervalSec must be between 5 and 60")
	}
	if n.ConnectTimeoutSec < 2 || n.ConnectTimeoutSec > 30 {
		return errors.New("core connectTimeoutSec must be between 2 and 30")
	}
	return nil
}

type serverCoreSettingsPayload struct {
	LogLevel                string       `json:"logLevel"`
	AllowUDP                bool         `json:"allowUdp"`
	DNSCacheCapacity        int          `json:"dnsCacheCapacity"`
	TCPKeepAliveSec         int          `json:"tcpKeepAliveSec"`
	TCPKeepAliveIntervalSec int          `json:"tcpKeepAliveIntervalSec"`
	ConnectTimeoutSec       int          `json:"connectTimeoutSec"`
	TCPFastOpen             bool         `json:"tcpFastOpen"`
	DestinationDNS          *dnsResolver `json:"destinationDns"`
	ServerName              string       `json:"serverName"`
	HandshakeHost           string       `json:"handshakeHost"`
	HandshakePort           int          `json:"handshakePort"`
	ProbeURL                string       `json:"probeUrl"`
	TunnelPort              int          `json:"tunnelPort"`
	LoopbackDev             bool         `json:"loopbackDev"`
}

func (s *server) coreSettingsPayload() serverCoreSettingsPayload {
	s.cfgMu.RLock()
	cfg := s.cfg
	s.cfgMu.RUnlock()
	cs := normalizedCoreSettings(cfg.Core)
	var dnsCopy *dnsResolver
	if cfg.DestinationDNS != nil {
		cp := *cfg.DestinationDNS
		dnsCopy = &cp
	}
	return serverCoreSettingsPayload{
		LogLevel:                cs.LogLevel,
		AllowUDP:                cs.AllowUDP,
		DNSCacheCapacity:        cs.DNSCacheCapacity,
		TCPKeepAliveSec:         cs.TCPKeepAliveSec,
		TCPKeepAliveIntervalSec: cs.TCPKeepAliveIntervalSec,
		ConnectTimeoutSec:       cs.ConnectTimeoutSec,
		TCPFastOpen:             *cs.TCPFastOpen,
		DestinationDNS:          dnsCopy,
		ServerName:              cfg.ServerName,
		HandshakeHost:           cfg.HandshakeHost,
		HandshakePort:           cfg.HandshakePort,
		ProbeURL:                cfg.ProbeURL,
		TunnelPort:              cfg.TunnelPort,
		LoopbackDev:             cfg.LoopbackDev,
	}
}

func (s *server) getCoreSettings(w http.ResponseWriter, _ *http.Request) {
	send(w, 200, s.coreSettingsPayload())
}

func (s *server) putCoreSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		LogLevel                string       `json:"logLevel"`
		AllowUDP                bool         `json:"allowUdp"`
		DNSCacheCapacity        int          `json:"dnsCacheCapacity"`
		TCPKeepAliveSec         int          `json:"tcpKeepAliveSec"`
		TCPKeepAliveIntervalSec int          `json:"tcpKeepAliveIntervalSec"`
		ConnectTimeoutSec       int          `json:"connectTimeoutSec"`
		TCPFastOpen             *bool        `json:"tcpFastOpen"`
		DestinationDNS          *dnsResolver `json:"destinationDns"`
		ServerName              string       `json:"serverName"`
		HandshakeHost           string       `json:"handshakeHost"`
		HandshakePort           int          `json:"handshakePort"`
		ProbeURL                string       `json:"probeUrl"`
	}
	if !decode(w, r, &in) {
		return
	}

	nextCore := normalizedCoreSettings(&coreSettings{
		LogLevel:                in.LogLevel,
		AllowUDP:                in.AllowUDP,
		DNSCacheCapacity:        in.DNSCacheCapacity,
		TCPKeepAliveSec:         in.TCPKeepAliveSec,
		TCPKeepAliveIntervalSec: in.TCPKeepAliveIntervalSec,
		ConnectTimeoutSec:       in.ConnectTimeoutSec,
		TCPFastOpen:             in.TCPFastOpen,
	})
	if err := validateCoreSettings(&nextCore); err != nil {
		fail(w, 400, err.Error())
		return
	}

	serverName := strings.TrimSpace(in.ServerName)
	handshakeHost := strings.TrimSpace(in.HandshakeHost)
	handshakePort := in.HandshakePort
	probeURL := strings.TrimSpace(in.ProbeURL)
	if !validHost(serverName) || !validHost(handshakeHost) || !validPort(handshakePort) {
		fail(w, 400, "invalid_reality_handshake")
		return
	}
	probeParsed, err := url.Parse(probeURL)
	if err != nil || probeParsed.Host == "" || probeParsed.User != nil {
		fail(w, 400, "invalid_probe_url")
		return
	}

	s.write.Lock()
	defer s.write.Unlock()

	s.cfgMu.RLock()
	prevCfg := s.cfg
	s.cfgMu.RUnlock()

	if prevCfg.LoopbackDev {
		if !isLoopback(handshakeHost) {
			fail(w, 400, "loopback_handshake_required")
			return
		}
		if probeParsed.Scheme != "https" && !(probeParsed.Scheme == "http" && isLoopback(probeParsed.Hostname())) {
			fail(w, 400, "invalid_probe_url")
			return
		}
	} else if probeParsed.Scheme != "https" {
		fail(w, 400, "https_probe_required")
		return
	}

	var nextDNS *dnsResolver
	if in.DestinationDNS != nil && (strings.TrimSpace(in.DestinationDNS.Address) != "" || strings.TrimSpace(in.DestinationDNS.ServerName) != "") {
		addr := strings.TrimSpace(in.DestinationDNS.Address)
		tlsName := strings.TrimSpace(in.DestinationDNS.ServerName)
		ip := net.ParseIP(addr)
		if prevCfg.LoopbackDev || ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || !validHost(tlsName) {
			fail(w, 400, "invalid_destination_dns")
			return
		}
		nextDNS = &dnsResolver{Address: addr, ServerName: tlsName}
	}

	candidate := prevCfg
	candidate.Core = &nextCore
	candidate.DestinationDNS = nextDNS
	candidate.ServerName = serverName
	candidate.HandshakeHost = handshakeHost
	candidate.HandshakePort = handshakePort
	candidate.ProbeURL = probeURL

	s.cfgMu.Lock()
	s.cfg = candidate
	s.cfgMu.Unlock()

	nextBytes, err := s.coreConfig(s.db)
	if err == nil {
		err = s.core.replace(nextBytes)
	}
	if err != nil {
		s.cfgMu.Lock()
		s.cfg = prevCfg
		s.cfgMu.Unlock()
		fail(w, 400, "core_config_rejected")
		return
	}

	if s.cfgPath != "" {
		if err := saveServerConfig(s.cfgPath, func(raw map[string]any) error {
			raw["core"] = nextCore
			if nextDNS != nil {
				raw["destinationDns"] = nextDNS
			} else {
				raw["destinationDns"] = nil
			}
			raw["serverName"] = serverName
			raw["handshakeHost"] = handshakeHost
			raw["handshakePort"] = handshakePort
			raw["probeUrl"] = probeURL
			return nil
		}); err != nil {
			s.cfgMu.Lock()
			s.cfg = prevCfg
			s.cfgMu.Unlock()
			if prevBytes, revErr := s.coreConfig(s.db); revErr == nil {
				_ = s.core.replace(prevBytes)
			}
			internal(w, err)
			return
		}
	}

	if serverName != prevCfg.ServerName || probeURL != prevCfg.ProbeURL {
		tx, err := s.db.Begin()
		if err == nil {
			if rev, revErr := revision(tx); revErr == nil {
				_, _ = tx.Exec("UPDATE state SET revision=?", rev+1)
				_, _ = tx.Exec("INSERT INTO audit(revision,event,time) VALUES(?,?,?)", rev+1, "core.settings", time.Now().Unix())
				_ = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
		}
	}

	send(w, 200, s.coreSettingsPayload())
}
