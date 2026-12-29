package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClassifyProxyProbeError(t *testing.T) {
	if got := classifyProxyProbeError(context.DeadlineExceeded); got != "TCP timeout" {
		t.Fatalf("expected TCP timeout, got %q", got)
	}
	if got := classifyProxyProbeError(errors.New("unexpected EOF")); got != "TLS handshake error / EOF" {
		t.Fatalf("expected TLS handshake error / EOF, got %q", got)
	}
	if got := classifyProxyProbeError(errors.New("proxyconnect tcp: dial tcp 127.0.0.1:8080: connectex")); got != "CONNECT fail" {
		t.Fatalf("expected CONNECT fail, got %q", got)
	}
}

func TestProbeProxyRejectsConnectThenTLSClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || strings.TrimSpace(line) == "" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				// Immediately close before TLS handshake to simulate CONNECT-ok / TLS-EOF node.
			}(conn)
		}
	}()
	host, rawPort, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(rawPort)
	s := &server{cfg: settings{ProbeURL: "https://cp.cloudflare.com/generate_204"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := s.probeProxyDetailed(ctx, proxyInfo{Host: host, Port: port})
	if res.Reachable {
		t.Fatal("expected probeProxyDetailed to reject proxy that closes connection before TLS handshake")
	}
	if res.Stage == "" || res.Stage == "ok" || res.LatencyMs <= 0 {
		t.Fatalf("expected detailed failure stage and latencyMs, got %+v", res)
	}
	_ = http.MethodHead
}
