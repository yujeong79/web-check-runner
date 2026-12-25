package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestLocalVerifyProxyOverReverseWS(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg struct {
				Type    string          `json:"type"`
				ReqID   string          `json:"reqId"`
				Path    string          `json:"path"`
				Payload json.RawMessage `json:"payload"`
			}
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			if msg.Type == "verify_cred" {
				resp := map[string]any{
					"type":   "verify_cred_result",
					"reqId":  msg.ReqID,
					"status": 200,
					"body": map[string]any{
						"valid":    true,
						"billable": true,
						"provider": "anthropic",
						"cached":   false,
						"path":     msg.Path,
					},
				}
				b, _ := json.Marshal(resp)
				_ = conn.WriteMessage(websocket.TextMessage, b)
			}
		}
	}))
	defer hubSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(hubSrv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := NewWorker(WorkerConfig{Quiet: true})
	defer w.Stop()
	sess := newWSSession(conn)
	w.connMu.Lock()
	w.curConn = sess
	w.connMu.Unlock()
	go sess.writeLoop()
	go func() {
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg wsInboundMsg
			if json.Unmarshal(data, &msg) == nil && msg.Type == "verify_cred_result" {
				w.verifyProxy.Resolve(msg.ReqID, msg.Status, msg.Body)
			}
		}
	}()

	hc := &http.Client{Timeout: 5 * time.Second}
	resp, err := hc.Post(w.verifyProxy.URL()+"/v1/verify", "application/json", bytes.NewBufferString(`{"provider":"anthropic","credential":"sk-ant-api03-test"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["valid"] != true || out["billable"] != true || out["path"] != "/v1/verify" {
		t.Fatalf("unexpected verify response: %+v", out)
	}
}
