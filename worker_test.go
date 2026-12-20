package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestComputeHMACTokenAndResolve(t *testing.T) {
	tok := ComputeHMACToken("super-secret", "gh-acct1-light-01", "deadbeef")
	if len(tok) != 64 {
		t.Fatalf("expected 64-char hex sha256 hmac, got %d (%q)", len(tok), tok)
	}
	cfg := WorkerConfig{
		Secret:     "super-secret",
		RunnerName: "gh-acct1-light-01",
		Nonce:      "deadbeef",
	}
	if got := ResolveAuthToken(cfg); got != tok {
		t.Fatalf("expected %s, got %s", tok, got)
	}
	cfg.Token = "explicit-token"
	if got := ResolveAuthToken(cfg); got != "explicit-token" {
		t.Fatalf("expected explicit token to take precedence, got %s", got)
	}
}

func TestSanitizeEnv(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"WORKER_SECRET=leak",
		"WORKER_TOKEN=leak2",
		"WORKER_HUB_URL=wss://secret",
		"GITHUB_TOKEN=ghp_leak",
		"ACTIONS_RUNTIME_TOKEN=act_leak",
		"MODAL_TOKEN_ID=ak_leak",
		"SAFE_VAR=keep",
	}
	out := sanitizeEnv(base, map[string]string{"WORK_DIR": "/tmp/job1"})
	joined := strings.Join(out, "\n")
	for _, forbidden := range []string{"WORKER_SECRET", "WORKER_TOKEN", "WORKER_HUB_URL", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "MODAL_TOKEN_ID"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("expected %s to be stripped from job env", forbidden)
		}
	}
	if !strings.Contains(joined, "SAFE_VAR=keep") || !strings.Contains(joined, "WORK_DIR=/tmp/job1") {
		t.Fatalf("expected safe vars and overrides to be preserved: %s", joined)
	}
}

func TestCappedBufferTruncation(t *testing.T) {
	buf := NewCappedBuffer(2048)
	head := strings.Repeat("A", 1500)
	mid := strings.Repeat("M", 5000)
	tail := strings.Repeat("Z", 1500)
	_, _ = buf.Write([]byte(head))
	_, _ = buf.Write([]byte(mid))
	_, _ = buf.Write([]byte(tail))

	text, total, truncated := buf.Finalize(1024)
	if !truncated {
		t.Fatalf("expected truncated=true")
	}
	if total != 8000 {
		t.Fatalf("expected total=8000, got %d", total)
	}
	if !strings.HasPrefix(text, "AAAA") || !strings.HasSuffix(text, "ZZZZ") || !strings.Contains(text, "[TRUNCATED:") {
		t.Fatalf("expected head+notice+tail, got %q", text)
	}
}

func TestRunJobSuccessFilesItemAndTimeout(t *testing.T) {
	w := NewWorker(WorkerConfig{
		MaxConcurrency:    4,
		DefaultTimeoutSec: 30,
		DefaultMaxBytes:   65536,
		TmpRoot:           t.TempDir(),
		Persistent:        true,
		Quiet:             true,
	})

	res := w.RunJob(JobPayload{
		Script:  `echo "item=$1 idx=$2 file=$(cat "$INPUT_DIR/hello.txt")"`,
		Files:   map[string]string{"../hello.txt": "world"},
		Item:    "target.example",
		ItemIdx: 3,
	})
	if !res.OK || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("expected ok exit 0, got %+v", res)
	}
	if !strings.Contains(res.Output, "item=target.example idx=3 file=world") {
		t.Fatalf("unexpected output: %q", res.Output)
	}

	// Timeout test with background sleep child to verify process-group SIGKILL
	start := time.Now()
	resTO := w.RunJob(JobPayload{
		Script:     `sleep 30 & wait`,
		TimeoutSec: 5,
	})
	if resTO.OK || !resTO.TimedOut || resTO.ExitCode == nil || *resTO.ExitCode != 124 {
		t.Fatalf("expected timeout exit 124, got %+v", resTO)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}
}

func TestReverseWSFullLifecycle(t *testing.T) {
	secret := "test-hmac-secret"
	runner := "gh-acct1-light-01"
	nonce := "0123456789abcdef"
	expectedToken := ComputeHMACToken(secret, runner, nonce)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	resultCh := make(chan map[string]any, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		// Read hello
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var hello map[string]any
		_ = json.Unmarshal(data, &hello)
		if hello["type"] != "hello" {
			return
		}

		// Dispatch exec
		_ = conn.WriteJSON(map[string]any{
			"type":  "exec",
			"jobId": "job-1",
			"payload": map[string]any{
				"script": "echo ok-from-go-worker",
			},
		})

		// Read result
		_, resBytes, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var resMsg map[string]any
		_ = json.Unmarshal(resBytes, &resMsg)
		resultCh <- resMsg

		// Send shutdown
		_ = conn.WriteJSON(map[string]any{"type": "shutdown"})
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	w := NewWorker(WorkerConfig{
		HubURL:            wsURL,
		Secret:            secret,
		RunnerName:        runner,
		Nonce:             nonce,
		MaxConcurrency:    4,
		IdleSec:           30,
		DrainSec:          60,
		HardSec:           90,
		DefaultTimeoutSec: 30,
		DefaultMaxBytes:   65536,
		TmpRoot:           t.TempDir(),
		Quiet:             true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- w.Run(ctx)
	}()

	select {
	case res := <-resultCh:
		if res["type"] != "result" || res["jobId"] != "job-1" {
			t.Fatalf("unexpected result frame: %+v", res)
		}
		dataMap, _ := res["data"].(map[string]any)
		if ok, _ := dataMap["ok"].(bool); !ok {
			t.Fatalf("expected job ok=true, got %+v", res)
		}
		if out, _ := dataMap["output"].(string); !strings.Contains(out, "ok-from-go-worker") {
			t.Fatalf("unexpected job output: %q", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for worker result")
	}

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("expected clean exit after shutdown, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not exit after shutdown")
	}
}
