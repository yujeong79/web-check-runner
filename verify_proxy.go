package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

type verifyRPCResult struct {
	Status int
	Body   json.RawMessage
}

type LocalVerifyProxy struct {
	worker *Worker
	ln     net.Listener
	srv    *http.Server
	url    string

	mu      sync.Mutex
	pending map[string]chan verifyRPCResult
}

func NewLocalVerifyProxy(w *Worker) (*LocalVerifyProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &LocalVerifyProxy{
		worker:  w,
		ln:      ln,
		url:     "http://" + ln.Addr().String(),
		pending: make(map[string]chan verifyRPCResult),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/verify", p.handleForward)
	mux.HandleFunc("/v1/verify/batch", p.handleForward)
	p.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

func (p *LocalVerifyProxy) URL() string {
	if p == nil {
		return ""
	}
	return p.url
}

func (p *LocalVerifyProxy) Close() {
	if p == nil {
		return
	}
	_ = p.srv.Close()
	_ = p.ln.Close()
	p.mu.Lock()
	for id, ch := range p.pending {
		select {
		case ch <- verifyRPCResult{Status: http.StatusServiceUnavailable, Body: json.RawMessage(`{"error":"worker shutting down"}`)}:
		default:
		}
		delete(p.pending, id)
	}
	p.mu.Unlock()
}

func (p *LocalVerifyProxy) Resolve(reqID string, status int, body json.RawMessage) {
	if p == nil || reqID == "" {
		return
	}
	p.mu.Lock()
	ch, ok := p.pending[reqID]
	if ok {
		delete(p.pending, reqID)
	}
	p.mu.Unlock()
	if !ok {
		return
	}
	if status == 0 {
		status = http.StatusOK
	}
	select {
	case ch <- verifyRPCResult{Status: status, Body: body}:
	default:
	}
}

func newVerifyReqID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (p *LocalVerifyProxy) handleForward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil || !json.Valid(raw) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid JSON payload"}`))
		return
	}

	p.worker.connMu.Lock()
	sess := p.worker.curConn
	p.worker.connMu.Unlock()
	if sess == nil || sess.isClosed() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"hub websocket disconnected"}`))
		return
	}

	reqID := newVerifyReqID()
	ch := make(chan verifyRPCResult, 1)
	p.mu.Lock()
	p.pending[reqID] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, reqID)
		p.mu.Unlock()
	}()

	if !sess.sendJSON(map[string]any{
		"type":    "verify_cred",
		"reqId":   reqID,
		"path":    r.URL.Path,
		"payload": json.RawMessage(raw),
	}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"failed to send verify_cred over websocket"}`))
		return
	}

	select {
	case res := <-ch:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.Status)
		if len(res.Body) > 0 {
			_, _ = w.Write(res.Body)
		} else {
			_, _ = w.Write([]byte(`{}`))
		}
	case <-time.After(95 * time.Second):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte(`{"error":"verify_cred RPC timed out"}`))
	case <-r.Context().Done():
	}
}
