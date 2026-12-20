package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	upstreamDialTimeout = 10 * time.Second
	upstreamCooldown    = 30 * time.Second
)

type upstreamProxy struct {
	addr     string
	username string
	password string

	mu            sync.Mutex
	cooldownUntil time.Time
}

func parseUpstreamProxy(raw string) (*upstreamProxy, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return nil, fmt.Errorf("proxy url missing host or port")
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if len(user) > 255 || len(pass) > 255 {
		return nil, errors.New("SOCKS5 credentials exceed 255 bytes")
	}
	return &upstreamProxy{
		addr:     net.JoinHostPort(host, port),
		username: user,
		password: pass,
	}, nil
}

func (u *upstreamProxy) isCooledDown(now time.Time) bool {
	u.mu.Lock()
	cd := u.cooldownUntil
	u.mu.Unlock()
	return now.Before(cd)
}

func (u *upstreamProxy) markFailed(now time.Time) {
	u.mu.Lock()
	u.cooldownUntil = now.Add(upstreamCooldown)
	u.mu.Unlock()
}

func (u *upstreamProxy) markOK() {
	u.mu.Lock()
	u.cooldownUntil = time.Time{}
	u.mu.Unlock()
}

// dialUpstreamSOCKS5 connects to destHost:destPort via an RFC 1928/1929 SOCKS5 upstream (socks5h remote DNS).
func dialUpstreamSOCKS5(ctx context.Context, p *upstreamProxy, destHost string, destPort int) (net.Conn, error) {
	if destHost == "" || destPort <= 0 || destPort > 65535 {
		return nil, errors.New("invalid destination host or port")
	}
	dialer := &net.Dialer{Timeout: upstreamDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	cleanup := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(upstreamDialTimeout)
	}
	_ = conn.SetDeadline(deadline)

	// 1. Greeting
	var greeting []byte
	if p.username != "" || p.password != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return cleanup(err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return cleanup(err)
	}
	if methodResp[0] != 0x05 {
		return cleanup(fmt.Errorf("invalid SOCKS5 version 0x%02x", methodResp[0]))
	}
	switch methodResp[1] {
	case 0x00:
		// No auth
	case 0x02:
		if p.username == "" && p.password == "" {
			return cleanup(errors.New("SOCKS5 upstream requires username/password"))
		}
		authReq := make([]byte, 0, 3+len(p.username)+len(p.password))
		authReq = append(authReq, 0x01, byte(len(p.username)))
		authReq = append(authReq, p.username...)
		authReq = append(authReq, byte(len(p.password)))
		authReq = append(authReq, p.password...)
		if _, err := conn.Write(authReq); err != nil {
			return cleanup(err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return cleanup(err)
		}
		if authResp[1] != 0x00 {
			return cleanup(fmt.Errorf("SOCKS5 auth failed 0x%02x", authResp[1]))
		}
	default:
		return cleanup(fmt.Errorf("SOCKS5 auth method rejected 0x%02x", methodResp[1]))
	}

	// 2. CONNECT request
	req := make([]byte, 0, 7+len(destHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(destHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(destHost) > 255 {
			return cleanup(errors.New("destination hostname exceeds 255 bytes"))
		}
		req = append(req, 0x03, byte(len(destHost)))
		req = append(req, destHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(destPort))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return cleanup(err)
	}

	// 3. CONNECT reply
	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return cleanup(err)
	}
	if repHdr[0] != 0x05 {
		return cleanup(fmt.Errorf("invalid SOCKS5 reply version 0x%02x", repHdr[0]))
	}
	if repHdr[1] != 0x00 {
		return cleanup(fmt.Errorf("SOCKS5 connect failed 0x%02x", repHdr[1]))
	}
	var addrLen int
	switch repHdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return cleanup(err)
		}
		addrLen = int(lb[0])
	default:
		return cleanup(fmt.Errorf("unsupported SOCKS5 reply ATYP 0x%02x", repHdr[3]))
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return cleanup(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// LocalProxyForwarder runs loopback HTTP/CONNECT + SOCKS5 listeners backed by an upstream
// SOCKS5 pool with round-robin rotation, failover, and strict fail-closed semantics.
type LocalProxyForwarder struct {
	mu        sync.RWMutex
	upstreams []*upstreamProxy
	rr        atomic.Uint64

	httpLn   net.Listener
	socksLn  net.Listener
	httpSrv  *http.Server
	httpAddr string
	socksAddr string

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewLocalProxyForwarder(urls []string) (*LocalProxyForwarder, error) {
	f := &LocalProxyForwarder{
		stopCh: make(chan struct{}),
	}
	if err := f.UpdateUpstreams(urls); err != nil {
		return nil, err
	}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpLn.Close()
		return nil, err
	}
	f.httpLn = httpLn
	f.socksLn = socksLn
	f.httpAddr = httpLn.Addr().String()
	f.socksAddr = socksLn.Addr().String()

	f.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(f.handleHTTP),
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() { _ = f.httpSrv.Serve(httpLn) }()
	go f.serveSOCKS5()
	return f, nil
}

func (f *LocalProxyForwarder) UpdateUpstreams(urls []string) error {
	parsed := make([]*upstreamProxy, 0, len(urls))
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := parseUpstreamProxy(raw)
		if err != nil {
			continue
		}
		parsed = append(parsed, p)
	}
	f.mu.Lock()
	f.upstreams = parsed
	f.mu.Unlock()
	return nil
}

func (f *LocalProxyForwarder) HTTPProxyURL() string {
	return "http://" + f.httpAddr
}

func (f *LocalProxyForwarder) SOCKS5ProxyURL() string {
	return "socks5h://" + f.socksAddr
}

func (f *LocalProxyForwarder) Close() {
	f.stopOnce.Do(func() {
		close(f.stopCh)
		if f.httpSrv != nil {
			_ = f.httpSrv.Close()
		}
		if f.httpLn != nil {
			_ = f.httpLn.Close()
		}
		if f.socksLn != nil {
			_ = f.socksLn.Close()
		}
	})
}

// dialViaUpstreams strictly dials through configured SOCKS5 upstreams (never direct).
func (f *LocalProxyForwarder) dialViaUpstreams(ctx context.Context, destHost string, destPort int) (net.Conn, error) {
	f.mu.RLock()
	list := f.upstreams
	f.mu.RUnlock()
	if len(list) == 0 {
		return nil, errors.New("fail-closed: no upstream proxies configured")
	}

	n := len(list)
	start := int((f.rr.Add(1) - 1) % uint64(n))
	now := time.Now()

	// Try healthy upstreams first, then cooled-down upstreams as last resort; NEVER direct.
	healthy := make([]*upstreamProxy, 0, n)
	cooled := make([]*upstreamProxy, 0, n)
	for i := 0; i < n; i++ {
		p := list[(start+i)%n]
		if p.isCooledDown(now) {
			cooled = append(cooled, p)
		} else {
			healthy = append(healthy, p)
		}
	}
	order := append(healthy, cooled...)

	var lastErr error
	for _, p := range order {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		dialCtx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
		conn, err := dialUpstreamSOCKS5(dialCtx, p, destHost, destPort)
		cancel()
		if err == nil {
			p.markOK()
			return conn, nil
		}
		p.markFailed(time.Now())
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream proxies failed")
	}
	return nil, fmt.Errorf("fail-closed: all %d upstream proxies failed: %w", len(order), lastErr)
}

func parseHostPort(hostport string, defaultPort int) (string, int, error) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		pn, err := strconv.Atoi(p)
		if err != nil || pn <= 0 || pn > 65535 {
			return "", 0, errors.New("invalid port")
		}
		return h, pn, nil
	}
	return strings.Trim(hostport, "[]"), defaultPort, nil
}

func (f *LocalProxyForwarder) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		host, port, err := parseHostPort(r.Host, 443)
		if err != nil || host == "" {
			http.Error(w, "bad target host", http.StatusBadRequest)
			return
		}
		upConn, err := f.dialViaUpstreams(r.Context(), host, port)
		if err != nil {
			http.Error(w, "upstream proxy unavailable", http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = upConn.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		relayBidirectional(clientConn, bufRW.Reader, upConn)
		return
	}

	// Plain HTTP proxy request
	targetURL := r.URL
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}
	if targetURL.Host == "" {
		targetURL.Host = r.Host
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := parseHostPort(addr, 80)
			if err != nil {
				return nil, err
			}
			return f.dialViaUpstreams(ctx, h, p)
		},
		DisableKeepAlives: true,
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream proxy unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (f *LocalProxyForwarder) serveSOCKS5() {
	for {
		conn, err := f.socksLn.Accept()
		if err != nil {
			select {
			case <-f.stopCh:
				return
			default:
				continue
			}
		}
		go f.handleSOCKS5Conn(conn)
	}
}

func (f *LocalProxyForwarder) handleSOCKS5Conn(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	// Accept no-auth on loopback
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(client, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var destHost string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		destHost = net.IP(ip[:]).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(client, lb[:]); err != nil {
			return
		}
		hostBytes := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(client, hostBytes); err != nil {
			return
		}
		destHost = string(hostBytes)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		destHost = net.IP(ip[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	destPort := int(binary.BigEndian.Uint16(portBuf[:]))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	upConn, err := f.dialViaUpstreams(ctx, destHost, destPort)
	cancel()
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = upConn.Close()
		return
	}
	_ = client.SetDeadline(time.Time{})
	relayBidirectional(client, nil, upConn)
}

func relayBidirectional(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() {
		var r io.Reader = client
		if clientReader != nil {
			r = clientReader
		}
		_, _ = io.Copy(upstream, r)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}
