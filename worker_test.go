package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestRunJobIntentWorkspaceReuseAndSanitization(t *testing.T) {
	tmpRoot := t.TempDir()
	w := NewWorker(WorkerConfig{
		MaxConcurrency:    4,
		DefaultTimeoutSec: 30,
		DefaultMaxBytes:   65536,
		TmpRoot:           tmpRoot,
		TmpMaxAge:         2 * time.Second,
		IntentTmpMaxAge:   30 * time.Minute,
		Persistent:        true,
		Quiet:             true,
	})

	// First call: fresh intent dir
	res1 := w.RunJob(JobPayload{
		IntentID: "intent-42_test",
		Script:   `pwd; echo "INTENT_DIR=$INTENT_DIR"; echo "WORK_DIR=$WORK_DIR"; echo "cached-token" > state.txt`,
	})
	if !res1.OK {
		t.Fatalf("expected first call ok, got %+v", res1)
	}
	wantDir := filepath.Join(tmpRoot, "intent-intent-42_test")
	if res1.WorkspaceDir != wantDir || res1.WorkspaceReused {
		t.Fatalf("expected fresh workspace %q reused=false, got dir=%q reused=%v", wantDir, res1.WorkspaceDir, res1.WorkspaceReused)
	}
	if !strings.Contains(res1.Output, "INTENT_DIR="+wantDir) || !strings.Contains(res1.Output, "WORK_DIR="+wantDir) {
		t.Fatalf("expected env vars pointing to intent dir, got: %q", res1.Output)
	}

	// Second call: reuses same intent dir and sees state.txt
	res2 := w.RunJob(JobPayload{
		IntentID: "intent-42_test",
		Script:   `cat state.txt`,
	})
	if !res2.OK || !res2.WorkspaceReused || res2.WorkspaceDir != wantDir {
		t.Fatalf("expected reused workspace %q, got %+v", wantDir, res2)
	}
	if strings.TrimSpace(res2.Output) != "cached-token" {
		t.Fatalf("expected cached-token, got %q", res2.Output)
	}

	// Traversal / invalid intent IDs must fall back to stateless isolated jobDir
	for _, bad := range []string{"../escape", "a/b", "bad space", strings.Repeat("a", 65)} {
		resBad := w.RunJob(JobPayload{
			IntentID: bad,
			Script:   `echo "INTENT_DIR=${INTENT_DIR:-}"`,
		})
		if !resBad.OK || resBad.WorkspaceDir != "" || resBad.WorkspaceReused {
			t.Fatalf("expected invalid intentId %q to be ignored, got %+v", bad, resBad)
		}
	}

	// Sweeper preserves intent-* older than TmpMaxAge (2s) but younger than IntentTmpMaxAge (30m)
	oldScratch := filepath.Join(tmpRoot, "scratch-old")
	_ = os.WriteFile(oldScratch, []byte("old"), 0o644)
	past := time.Now().Add(-5 * time.Minute)
	_ = os.Chtimes(oldScratch, past, past)
	_ = os.Chtimes(wantDir, past, past)

	w.sweepTmpOnce()
	if _, err := os.Stat(oldScratch); !os.IsNotExist(err) {
		t.Fatalf("expected old scratch file to be swept")
	}
	if _, err := os.Stat(wantDir); err != nil {
		t.Fatalf("expected intent dir to survive 5m age (< 30m IntentTmpMaxAge): %v", err)
	}

	// Sweeper removes intent-* older than IntentTmpMaxAge
	veryOld := time.Now().Add(-45 * time.Minute)
	_ = os.Chtimes(wantDir, veryOld, veryOld)
	w.sweepTmpOnce()
	if _, err := os.Stat(wantDir); !os.IsNotExist(err) {
		t.Fatalf("expected 45m old intent dir to be swept")
	}
}

func TestRunJobOutputSpoolingWorkspaceFilesAndEnv(t *testing.T) {
	tmpRoot := t.TempDir()
	w := NewWorker(WorkerConfig{
		MaxConcurrency:    4,
		DefaultTimeoutSec: 30,
		DefaultMaxBytes:   4096,
		MaxSpoolBytes:     1048576,
		TmpRoot:           tmpRoot,
		TmpMaxAge:         2 * time.Second,
		IntentTmpMaxAge:   30 * time.Minute,
		Persistent:        true,
		Quiet:             true,
	})

	// 1. Small output: no _out_*.txt created, OOB env injected, reserved env blocked
	resSmall := w.RunJob(JobPayload{
		IntentID:       "spool-1",
		MaxResultBytes: 4096,
		Env: map[string]string{
			"OOB_DOMAIN":   "w-abc.oob.test",
			"OOB_URL":      "https://w-abc.oob.test",
			"WORKER_TOKEN": "should-be-blocked",
			"PATH":         "/bad/path",
		},
		Script: `echo "OOB=$OOB_URL DOMAIN=$OOB_DOMAIN WT=${WORKER_TOKEN:-}"`,
	})
	if !resSmall.OK {
		t.Fatalf("expected small job ok, got %+v", resSmall)
	}
	if resSmall.OutputFile != "" || resSmall.Truncated {
		t.Fatalf("expected no spool file for small output, got file=%q truncated=%v", resSmall.OutputFile, resSmall.Truncated)
	}
	if !strings.Contains(resSmall.Output, "OOB=https://w-abc.oob.test DOMAIN=w-abc.oob.test WT=") {
		t.Fatalf("unexpected env output: %q", resSmall.Output)
	}
	if len(resSmall.WorkspaceFiles) != 0 {
		t.Fatalf("expected empty workspaceFiles when dir has no files, got %+v", resSmall.WorkspaceFiles)
	}

	// 2. Large output (> 4096 bytes): auto-spooled to _out_1.txt with full content preserved on disk
	resBig := w.RunJob(JobPayload{
		IntentID:       "spool-1",
		MaxResultBytes: 4096,
		Script:         `python3 -c 'print("A"*5000 + "MIDDLE_MARKER" + "B"*5000)'`,
	})
	if !resBig.OK || !resBig.Truncated {
		t.Fatalf("expected truncated big job ok, got ok=%v truncated=%v", resBig.OK, resBig.Truncated)
	}
	if resBig.OutputFile != "_out_1.txt" {
		t.Fatalf("expected outputFile=_out_1.txt, got %q", resBig.OutputFile)
	}
	if len(resBig.WorkspaceFiles) != 1 || resBig.WorkspaceFiles[0].Name != "_out_1.txt" || resBig.WorkspaceFiles[0].Bytes < 10000 {
		t.Fatalf("unexpected workspaceFiles: %+v", resBig.WorkspaceFiles)
	}

	// 3. Follow-up turn reads MIDDLE_MARKER directly from _out_1.txt without re-fetching
	resRead := w.RunJob(JobPayload{
		IntentID:       "spool-1",
		MaxResultBytes: 4096,
		Script:         `grep -o MIDDLE_MARKER _out_1.txt`,
	})
	if !resRead.OK || strings.TrimSpace(resRead.Output) != "MIDDLE_MARKER" {
		t.Fatalf("expected MIDDLE_MARKER from _out_1.txt, got %+v", resRead)
	}
}
