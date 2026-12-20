package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// startMockSOCKS5 starts a minimal RFC 1928/1929 SOCKS5 server that records how many connections it served.
func startMockSOCKS5(t *testing.T, wantUser, wantPass string, hits *atomic.Int64) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if wantUser != "" {
					_, _ = conn.Write([]byte{0x05, 0x02})
					var ah [2]byte
					if _, err := io.ReadFull(conn, ah[:]); err != nil {
						return
					}
					ub := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(conn, ub); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(conn, pl[:]); err != nil {
						return
					}
					pb := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(conn, pb); err != nil {
						return
					}
					if string(ub) != wantUser || string(pb) != wantPass {
						_, _ = conn.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					host = net.IP(ip[:]).String()
				case 0x03:
					var lb [1]byte
					_, _ = io.ReadFull(conn, lb[:])
					hb := make([]byte, int(lb[0]))
					_, _ = io.ReadFull(conn, hb)
					host = string(hb)
				default:
					return
				}
				var pbuf [2]byte
				_, _ = io.ReadFull(conn, pbuf[:])
				port := int(binary.BigEndian.Uint16(pbuf[:]))
				dst, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				hits.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				relayBidirectional(conn, nil, dst)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestLocalProxyForwarderRotationFailoverAndFailClosed(t *testing.T) {
	// Target HTTP server
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer target.Close()

	var hits1, hits2 atomic.Int64
	addr1, close1 := startMockSOCKS5(t, "u1", "p1", &hits1)
	defer close1()
	addr2, close2 := startMockSOCKS5(t, "u2", "p2", &hits2)
	defer close2()

	// Include one dead upstream + two live upstreams
	fwd, err := NewLocalProxyForwarder([]string{
		"socks5h://u1:p1@" + addr1,
		"socks5h://u2:p2@" + addr2,
		"socks5h://dead:dead@127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("NewLocalProxyForwarder: %v", err)
	}
	defer fwd.Close()

	proxyURL, _ := url.Parse(fwd.HTTPProxyURL())
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	for i := 0; i < 6; i++ {
		resp, err := cli.Get(target.URL)
		if err != nil {
			t.Fatalf("req %d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "proxied-ok" {
			t.Fatalf("unexpected response %d %q", resp.StatusCode, string(body))
		}
	}
	if hits1.Load() == 0 || hits2.Load() == 0 {
		t.Fatalf("expected round-robin across both live upstreams, got hits1=%d hits2=%d", hits1.Load(), hits2.Load())
	}

	// Now kill all live upstreams and verify strict fail-closed (never direct to target.URL!)
	close1()
	close2()
	resp, err := cli.Get(target.URL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatalf("expected fail-closed (502 or error), but request succeeded directly with 200")
		}
	}
}

func TestWorkerInjectsLocalProxyEnvWithoutCredentials(t *testing.T) {
	w := NewWorker(LoadConfig())
	defer w.Stop()
	w.ApplyProxies([]string{"socks5h://secretuser:secretpass@127.0.0.1:1"})

	res := w.RunJob(JobPayload{
		Script:     `echo "HTTP=$HTTP_PROXY ALL=$ALL_PROXY"`,
		TimeoutSec: 10,
	})
	if !res.OK {
		t.Fatalf("RunJob failed: %+v", res)
	}
	if !strings.Contains(res.Output, "HTTP=http://127.0.0.1:") || !strings.Contains(res.Output, "ALL=socks5h://127.0.0.1:") {
		t.Fatalf("expected loopback proxy env vars, got %q", res.Output)
	}
	if strings.Contains(res.Output, "secretuser") || strings.Contains(res.Output, "secretpass") {
		t.Fatalf("upstream proxy credentials leaked into child env: %q", res.Output)
	}
}
