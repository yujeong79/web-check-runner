package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

const (
	wsPingInterval   = 20 * time.Second
	wsPongWait       = 75 * time.Second
	wsWriteTimeout   = 15 * time.Second
	wsDialTimeout    = 20 * time.Second
	wsMaxMessageSize = 16 * 1024 * 1024
	wsSendQueueSize  = 256
)

type WorkerConfig struct {
	HubURL             string
	Token              string
	Secret             string
	RunnerName         string
	Nonce              string
	MaxConcurrency     int
	IdleSec            int
	DrainSec           int
	HardSec            int
	Persistent         bool
	Quiet              bool
	DefaultTimeoutSec  int
	DefaultMaxBytes    int
	MaxSpoolBytes      int64
	TmpSweepInterval   time.Duration
	TmpMaxAge          time.Duration
	IntentTmpMaxAge    time.Duration
	TmpHighWaterPct    float64
	TmpLowWaterPct     float64
	TmpRoot            string
	NucleiTemplatesDir string
}

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return strings.TrimSpace(v)
	}
	return def
}

func envInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}

func envFloat(key string, def float64) float64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	return v
}

func envBool(key string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return def
	}
	return raw == "1" || raw == "true" || raw == "yes"
}

func ComputeHMACToken(secret, runnerName, nonce string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(runnerName))
	mac.Write([]byte(":"))
	mac.Write([]byte(nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

func ResolveAuthToken(cfg WorkerConfig) string {
	if cfg.Token != "" {
		return cfg.Token
	}
	if cfg.Secret != "" && cfg.RunnerName != "" && cfg.Nonce != "" {
		return ComputeHMACToken(cfg.Secret, cfg.RunnerName, cfg.Nonce)
	}
	return cfg.Secret
}

func LoadConfig() WorkerConfig {
	return WorkerConfig{
		HubURL:             envStr("WORKER_HUB_URL", ""),
		Token:              envStr("WORKER_TOKEN", ""),
		Secret:             envStr("WORKER_SECRET", ""),
		RunnerName:         envStr("WORKER_RUNNER", ""),
		Nonce:              envStr("WORKER_NONCE", ""),
		MaxConcurrency:     max(1, envInt("WORKER_CONCURRENCY", 64)),
		IdleSec:            envInt("WORKER_IDLE_SEC", 120),
		DrainSec:           envInt("WORKER_DRAIN_SEC", 19800),
		HardSec:            envInt("WORKER_HARD_SEC", 20700),
		Persistent:         envBool("WORKER_PERSISTENT", false),
		Quiet:              envBool("WORKER_QUIET", true),
		DefaultTimeoutSec:  max(5, envInt("ITEM_TIMEOUT_SEC", 180)),
		DefaultMaxBytes:    max(4096, envInt("MAX_RESULT_BYTES", 262144)),
		MaxSpoolBytes:      int64(max(1048576, envInt("WORKER_MAX_SPOOL_BYTES", 104857600))),
		TmpSweepInterval:   time.Duration(max(5, envInt("WORKER_TMP_SWEEP_INTERVAL_SEC", 30))) * time.Second,
		TmpMaxAge:          time.Duration(max(30, envInt("WORKER_TMP_MAX_AGE_SEC", 120))) * time.Second,
		IntentTmpMaxAge:    time.Duration(max(60, envInt("WORKER_INTENT_TMP_MAX_AGE_SEC", 1800))) * time.Second,
		TmpHighWaterPct:    envFloat("WORKER_TMP_HIGH_WATER_PCT", 70),
		TmpLowWaterPct:     envFloat("WORKER_TMP_LOW_WATER_PCT", 45),
		TmpRoot:            envStr("WORKER_TMP_ROOT", "/tmp"),
		NucleiTemplatesDir: envStr("NUCLEI_TEMPLATES_DIR", "/opt/nuclei-templates"),
	}
}

type JobPayload struct {
	Script         string            `json:"script"`
	Files          map[string]string `json:"files"`
	Env            map[string]string `json:"env,omitempty"`
	Item           any               `json:"item"`
	ItemIdx        any               `json:"itemIdx"`
	IntentID       string            `json:"intentId,omitempty"`
	TimeoutSec     int               `json:"timeoutSec"`
	MaxResultBytes int               `json:"maxResultBytes"`
}

type WorkspaceFile struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

type JobResult struct {
	OK              bool            `json:"ok"`
	ExitCode        *int            `json:"exitCode,omitempty"`
	TimedOut        bool            `json:"timedOut"`
	Output          string          `json:"output"`
	OutputBytes     *int            `json:"outputBytes,omitempty"`
	Truncated       bool            `json:"truncated"`
	OutputFile      string          `json:"outputFile,omitempty"`
	WorkspaceDir    string          `json:"workspaceDir,omitempty"`
	WorkspaceReused bool            `json:"workspaceReused,omitempty"`
	WorkspaceFiles  []WorkspaceFile `json:"workspaceFiles,omitempty"`
	Status          string          `json:"status,omitempty"`
	Error           string          `json:"error,omitempty"`
	Retryable       bool            `json:"retryable,omitempty"`
}

type wsInboundMsg struct {
	Type    string          `json:"type"`
	JobID   string          `json:"jobId"`
	Payload json.RawMessage `json:"payload"`
	Proxies []string        `json:"proxies"`
	ReqID   string          `json:"reqId"`
	Status  int             `json:"status"`
	Body    json.RawMessage `json:"body"`
}

type wsOutboundItem struct {
	msgType int
	payload []byte
	close   bool
}

type Worker struct {
	cfg       WorkerConfig
	startedAt time.Time
	stopCh    chan struct{}
	stopOnce  sync.Once

	stateMu        sync.Mutex
	activeJobs     int
	totalJobs      int
	draining       bool
	drainingSent   bool
	lastActivity   time.Time
	activeJobDirs    map[string]struct{}
	activeIntentDirs map[string]int
	activeJobPGIDs   map[int]struct{}

	connMu  sync.Mutex
	curConn *wsSession

	proxyMu     sync.RWMutex
	proxy       *LocalProxyForwarder
	verifyProxy *LocalVerifyProxy
}

type wsSession struct {
	conn     *websocket.Conn
	sendCh   chan wsOutboundItem
	closedCh chan struct{}
	once     sync.Once
}

func newWSSession(conn *websocket.Conn) *wsSession {
	conn.SetReadLimit(wsMaxMessageSize)
	_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		return nil
	})
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		_ = conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(wsWriteTimeout))
		return nil
	})
	return &wsSession{
		conn:     conn,
		sendCh:   make(chan wsOutboundItem, wsSendQueueSize),
		closedCh: make(chan struct{}),
	}
}

func (s *wsSession) isClosed() bool {
	select {
	case <-s.closedCh:
		return true
	default:
		return false
	}
}

func (s *wsSession) sendJSON(v any) bool {
	if s.isClosed() {
		return false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	select {
	case <-s.closedCh:
		return false
	case s.sendCh <- wsOutboundItem{msgType: websocket.TextMessage, payload: b}:
		return true
	default:
		s.closeNow()
		return false
	}
}

func (s *wsSession) closeGraceful(code int, reason string) {
	if s.isClosed() {
		return
	}
	payload := websocket.FormatCloseMessage(code, reason)
	select {
	case s.sendCh <- wsOutboundItem{msgType: websocket.CloseMessage, payload: payload, close: true}:
	default:
	}
	s.closeNow()
}

func (s *wsSession) closeNow() {
	s.once.Do(func() {
		close(s.closedCh)
		_ = s.conn.Close()
	})
}

func (s *wsSession) writeLoop() {
	ticker := time.NewTicker(wsPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case item := <-s.sendCh:
			_ = s.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := s.conn.WriteMessage(item.msgType, item.payload); err != nil {
				s.closeNow()
				return
			}
			if item.close {
				s.closeNow()
				return
			}
		case <-ticker.C:
			_ = s.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := s.conn.WriteMessage(websocket.PingMessage, []byte("hb")); err != nil {
				s.closeNow()
				return
			}
		}
	}
}

func NewWorker(cfg WorkerConfig) *Worker {
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = 64
	}
	if cfg.DefaultTimeoutSec <= 0 {
		cfg.DefaultTimeoutSec = 180
	}
	if cfg.DefaultMaxBytes <= 0 {
		cfg.DefaultMaxBytes = 262144
	}
	if cfg.TmpSweepInterval <= 0 {
		cfg.TmpSweepInterval = 30 * time.Second
	}
	if cfg.TmpMaxAge <= 0 {
		cfg.TmpMaxAge = 120 * time.Second
	}
	if cfg.IntentTmpMaxAge <= 0 {
		cfg.IntentTmpMaxAge = 1800 * time.Second
	}
	if cfg.TmpHighWaterPct <= 0 {
		cfg.TmpHighWaterPct = 70
	}
	if cfg.TmpLowWaterPct <= 0 {
		cfg.TmpLowWaterPct = 45
	}
	if cfg.TmpRoot == "" {
		cfg.TmpRoot = "/tmp"
	}
	now := time.Now()
	w := &Worker{
		cfg:              cfg,
		startedAt:        now,
		stopCh:           make(chan struct{}),
		lastActivity:     now,
		activeJobDirs:    make(map[string]struct{}),
		activeIntentDirs: make(map[string]int),
		activeJobPGIDs:   make(map[int]struct{}),
	}
	if vp, err := NewLocalVerifyProxy(w); err == nil {
		w.verifyProxy = vp
	}
	return w
}

func (w *Worker) logf(format string, args ...any) {
	if w.cfg.Quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "[sw-worker] "+format+"\n", args...)
}

func (w *Worker) ApplyProxies(urls []string) {
	if len(urls) == 0 {
		return
	}
	w.proxyMu.Lock()
	defer w.proxyMu.Unlock()
	if w.proxy != nil {
		_ = w.proxy.UpdateUpstreams(urls)
		return
	}
	fwd, err := NewLocalProxyForwarder(urls)
	if err != nil {
		w.logf("proxy forwarder init failed: %v", err)
		return
	}
	w.proxy = fwd
}

func (w *Worker) proxyEnvOverrides() map[string]string {
	w.proxyMu.RLock()
	fwd := w.proxy
	w.proxyMu.RUnlock()
	if fwd == nil {
		return nil
	}
	httpURL := fwd.HTTPProxyURL()
	socksURL := fwd.SOCKS5ProxyURL()
	return map[string]string{
		"HTTP_PROXY":  httpURL,
		"http_proxy":  httpURL,
		"HTTPS_PROXY": httpURL,
		"https_proxy": httpURL,
		"ALL_PROXY":   socksURL,
		"all_proxy":   socksURL,
		"NO_PROXY":    "127.0.0.1,localhost,::1",
		"no_proxy":    "127.0.0.1,localhost,::1",
	}
}

func (w *Worker) Stop() {
	w.stopOnce.Do(func() {
		close(w.stopCh)
	})
	w.connMu.Lock()
	s := w.curConn
	w.connMu.Unlock()
	if s != nil {
		s.closeGraceful(websocket.CloseNormalClosure, "stopping")
	}
	w.proxyMu.Lock()
	fwd := w.proxy
	w.proxy = nil
	w.proxyMu.Unlock()
	if fwd != nil {
		fwd.Close()
	}
	if w.verifyProxy != nil {
		w.verifyProxy.Close()
	}
}

func (w *Worker) notifyDraining() {
	w.stateMu.Lock()
	if w.drainingSent {
		w.stateMu.Unlock()
		return
	}
	w.drainingSent = true
	w.stateMu.Unlock()

	w.connMu.Lock()
	s := w.curConn
	w.connMu.Unlock()
	if s != nil {
		s.sendJSON(map[string]any{"type": "draining"})
	}
}

func (w *Worker) killAllActiveJobs() {
	w.stateMu.Lock()
	pgids := make([]int, 0, len(w.activeJobPGIDs))
	for pgid := range w.activeJobPGIDs {
		pgids = append(pgids, pgid)
	}
	w.stateMu.Unlock()
	for _, pgid := range pgids {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
}

func (w *Worker) watchdogLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case now := <-ticker.C:
			elapsed := now.Sub(w.startedAt).Seconds()
			var sendDrain, shouldStop, hardKill bool
			w.stateMu.Lock()
			if w.cfg.HardSec > 0 && elapsed >= float64(w.cfg.HardSec) {
				w.draining = true
				sendDrain = true
				shouldStop = true
				hardKill = true
			} else if w.cfg.DrainSec > 0 && elapsed >= float64(w.cfg.DrainSec) {
				w.draining = true
				sendDrain = true
				if w.activeJobs == 0 {
					shouldStop = true
				}
			} else if w.draining && w.activeJobs == 0 {
				shouldStop = true
			} else if w.cfg.IdleSec > 0 && w.activeJobs == 0 && now.Sub(w.lastActivity).Seconds() >= float64(w.cfg.IdleSec) {
				w.draining = true
				sendDrain = true
				shouldStop = true
			}
			w.stateMu.Unlock()

			if sendDrain {
				w.notifyDraining()
			}
			if hardKill {
				w.killAllActiveJobs()
			}
			if shouldStop {
				w.Stop()
				return
			}
		}
	}
}

var tmpProtected = map[string]struct{}{
	".X11-unix":  {},
	".ICE-unix":  {},
	".font-unix": {},
	".XIM-unix":  {},
	".Test-unix": {},
}

func (w *Worker) tmpUsagePct() float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(w.cfg.TmpRoot, &st); err != nil || st.Blocks == 0 {
		return 0
	}
	used := float64(st.Blocks-st.Bavail) / float64(st.Blocks) * 100.0
	if used < 0 {
		return 0
	}
	return used
}

func (w *Worker) sweepTmpOnce() {
	entries, err := os.ReadDir(w.cfg.TmpRoot)
	if err != nil {
		return
	}
	w.stateMu.Lock()
	active := make(map[string]struct{}, len(w.activeJobDirs)+len(w.activeIntentDirs))
	for d := range w.activeJobDirs {
		active[filepath.Base(d)] = struct{}{}
	}
	for d, cnt := range w.activeIntentDirs {
		if cnt > 0 {
			active[filepath.Base(d)] = struct{}{}
		}
	}
	w.stateMu.Unlock()

	type cand struct {
		path  string
		mtime time.Time
	}
	now := time.Now()
	var cands []cand
	for _, e := range entries {
		name := e.Name()
		if _, ok := tmpProtected[name]; ok || strings.HasPrefix(name, "systemd-private-") {
			continue
		}
		if _, ok := active[name]; ok {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(w.cfg.TmpRoot, name)
		maxAge := w.cfg.TmpMaxAge
		if strings.HasPrefix(name, "intent-") {
			maxAge = w.cfg.IntentTmpMaxAge
		}
		if now.Sub(info.ModTime()) >= maxAge {
			_ = os.RemoveAll(full)
			continue
		}
		cands = append(cands, cand{path: full, mtime: info.ModTime()})
	}

	if w.tmpUsagePct() >= w.cfg.TmpHighWaterPct {
		sort.Slice(cands, func(i, j int) bool { return cands[i].mtime.Before(cands[j].mtime) })
		for _, c := range cands {
			if w.tmpUsagePct() <= w.cfg.TmpLowWaterPct {
				break
			}
			_ = os.RemoveAll(c.path)
		}
	}
}

func (w *Worker) tmpSweeperLoop() {
	ticker := time.NewTicker(w.cfg.TmpSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.sweepTmpOnce()
		}
	}
}

// CappedBuffer bounds captured process output in memory while preserving both head (65%) and tail (35%).
type CappedBuffer struct {
	limit   int
	headCap int
	tailCap int
	head    []byte
	tail    []byte
	total   int
}

func NewCappedBuffer(limit int) *CappedBuffer {
	if limit < 1024 {
		limit = 1024
	}
	headCap := int(float64(limit) * 0.65)
	tailCap := max(256, limit-headCap)
	return &CappedBuffer{
		limit:   limit,
		headCap: headCap,
		tailCap: tailCap,
	}
}

func (b *CappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	b.total += n
	if len(b.head) < b.headCap {
		need := b.headCap - len(b.head)
		if len(p) <= need {
			b.head = append(b.head, p...)
			return n, nil
		}
		b.head = append(b.head, p[:need]...)
		p = p[need:]
	}
	if len(p) >= b.tailCap {
		b.tail = append(b.tail[:0], p[len(p)-b.tailCap:]...)
	} else {
		b.tail = append(b.tail, p...)
		if len(b.tail) > b.tailCap {
			overflow := len(b.tail) - b.tailCap
			copy(b.tail, b.tail[overflow:])
			b.tail = b.tail[:b.tailCap]
		}
	}
	return n, nil
}

func (b *CappedBuffer) Finalize(maxResultBytes int) (text string, totalBytes int, truncated bool) {
	totalBytes = b.total
	if b.total <= b.limit {
		combined := make([]byte, 0, len(b.head)+len(b.tail))
		combined = append(combined, b.head...)
		combined = append(combined, b.tail...)
		return TruncateBytes(combined, maxResultBytes, b.total)
	}
	notice := fmt.Sprintf("\n... [TRUNCATED: total %d bytes > cap %d bytes; filter output remotely] ...\n", b.total, maxResultBytes)
	keep := max(0, maxResultBytes-len(notice))
	headKeep := min(len(b.head), int(float64(keep)*0.65))
	tailKeep := min(len(b.tail), keep-headKeep)
	var out bytes.Buffer
	out.Grow(headKeep + len(notice) + tailKeep)
	out.Write(b.head[:headKeep])
	out.WriteString(notice)
	if tailKeep > 0 {
		out.Write(b.tail[len(b.tail)-tailKeep:])
	}
	return out.String(), b.total, true
}

func TruncateBytes(raw []byte, maxBytes int, reportedTotal int) (string, int, bool) {
	if reportedTotal < len(raw) {
		reportedTotal = len(raw)
	}
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return string(raw), reportedTotal, false
	}
	notice := fmt.Sprintf("\n... [TRUNCATED: total %d bytes > cap %d bytes; filter output remotely] ...\n", reportedTotal, maxBytes)
	keep := max(0, maxBytes-len(notice))
	headLen := int(float64(keep) * 0.65)
	tailLen := keep - headLen
	var out bytes.Buffer
	out.Grow(headLen + len(notice) + tailLen)
	out.Write(raw[:headLen])
	out.WriteString(notice)
	if tailLen > 0 {
		out.Write(raw[len(raw)-tailLen:])
	}
	return out.String(), reportedTotal, true
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sanitizeEnv(base []string, overrides map[string]string) []string {
	blockedExact := map[string]struct{}{
		"WORKER_TOKEN":         {},
		"WORKER_SECRET":        {},
		"WORKER_HUB_URL":       {},
		"WORKER_NONCE":         {},
		"WORKER_CONTROL_STDIN": {},
		"MODAL_TRIGGER_SECRET": {},
		"GITHUB_TOKEN":         {},
		"GH_TOKEN":             {},
		"ACTIONS_RUNTIME_TOKEN": {},
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		if _, blocked := blockedExact[k]; blocked {
			continue
		}
		if strings.HasPrefix(k, "MODAL_TOKEN_") || strings.HasPrefix(k, "ACTIONS_ID_TOKEN_") {
			continue
		}
		if _, overridden := overrides[k]; overridden {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func sanitizeIntentID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return ""
	}
	if strings.Contains(s, "..") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return ""
		}
	}
	return s
}

func isAllowedJobEnvKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	u := strings.ToUpper(k)
	if strings.HasPrefix(u, "WORKER_") || strings.HasPrefix(u, "MODAL_") || strings.HasPrefix(u, "ACTIONS_") || strings.HasPrefix(u, "LD_") {
		return false
	}
	switch u {
	case "PATH", "HOME", "WORK_DIR", "INTENT_DIR", "INPUT_DIR", "TMPDIR", "TEMP", "TMP",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "GITHUB_TOKEN", "GH_TOKEN", "SW_VERIFY_URL":
		return false
	}
	return true
}

type spoolingWriter struct {
	preview        *CappedBuffer
	intentDir      string
	spillThreshold int
	maxSpoolBytes  int64
	preBuf         bytes.Buffer
	file           *os.File
	fileName       string
	spooled        int64
	spoolFailed    bool
}

func newSpoolingWriter(captureLimit int, intentDir string, spillThreshold int, maxSpoolBytes int64) *spoolingWriter {
	return &spoolingWriter{
		preview:        NewCappedBuffer(captureLimit),
		intentDir:      intentDir,
		spillThreshold: spillThreshold,
		maxSpoolBytes:  maxSpoolBytes,
	}
}

func openNextOutputFile(intentDir string) (*os.File, string, error) {
	for seq := 1; seq <= 10000; seq++ {
		name := fmt.Sprintf("_out_%d.txt", seq)
		path := filepath.Join(intentDir, name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			return f, name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("too many _out_*.txt files in %s", intentDir)
}

func (s *spoolingWriter) Write(p []byte) (int, error) {
	_, _ = s.preview.Write(p)
	if s.intentDir == "" || s.spillThreshold <= 0 || s.maxSpoolBytes <= 0 || s.spoolFailed {
		return len(p), nil
	}
	if s.file == nil {
		if s.preBuf.Len()+len(p) <= s.spillThreshold {
			_, _ = s.preBuf.Write(p)
			return len(p), nil
		}
		f, name, err := openNextOutputFile(s.intentDir)
		if err != nil {
			s.spoolFailed = true
			s.preBuf.Reset()
			return len(p), nil
		}
		s.file = f
		s.fileName = name
		if s.preBuf.Len() > 0 {
			pre := s.preBuf.Bytes()
			if int64(len(pre)) > s.maxSpoolBytes {
				pre = pre[:s.maxSpoolBytes]
			}
			n, werr := s.file.Write(pre)
			s.spooled += int64(n)
			s.preBuf.Reset()
			if werr != nil {
				s.spoolFailed = true
				return len(p), nil
			}
		}
	}
	if s.file != nil && s.spooled < s.maxSpoolBytes {
		rem := s.maxSpoolBytes - s.spooled
		chunk := p
		if int64(len(chunk)) > rem {
			chunk = chunk[:rem]
		}
		n, werr := s.file.Write(chunk)
		s.spooled += int64(n)
		if werr != nil {
			s.spoolFailed = true
		}
	}
	return len(p), nil
}

func (s *spoolingWriter) Close() string {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	return s.fileName
}

func listWorkspaceFiles(dir string, limit int) []WorkspaceFile {
	if dir == "" || limit <= 0 {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type fileEntry struct {
		name  string
		bytes int64
		mtime time.Time
	}
	var found []fileEntry
	for _, e := range entries {
		name := e.Name()
		if name == "" || strings.HasPrefix(name, ".") || e.IsDir() {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			continue
		}
		found = append(found, fileEntry{
			name:  name,
			bytes: info.Size(),
			mtime: info.ModTime(),
		})
	}
	if len(found) == 0 {
		return nil
	}
	sort.Slice(found, func(i, j int) bool {
		if !found[i].mtime.Equal(found[j].mtime) {
			return found[i].mtime.After(found[j].mtime)
		}
		return found[i].name < found[j].name
	})
	if len(found) > limit {
		found = found[:limit]
	}
	out := make([]WorkspaceFile, len(found))
	for i, f := range found {
		out[i] = WorkspaceFile{Name: f.name, Bytes: f.bytes}
	}
	return out
}

func (w *Worker) RunJob(payload JobPayload) JobResult {
	if strings.TrimSpace(payload.Script) == "" {
		return JobResult{OK: false, Status: "bad_request", Error: "Missing required field: script"}
	}
	reqTimeout := payload.TimeoutSec
	if reqTimeout <= 0 {
		reqTimeout = w.cfg.DefaultTimeoutSec
	}
	maxResultBytes := payload.MaxResultBytes
	if maxResultBytes <= 0 {
		maxResultBytes = w.cfg.DefaultMaxBytes
	}

	effTimeout := max(5, reqTimeout)
	if !w.cfg.Persistent && w.cfg.HardSec > 0 {
		elapsed := time.Since(w.startedAt).Seconds()
		remHard := max(10, int(float64(w.cfg.HardSec)-elapsed-5))
		if remHard < effTimeout {
			effTimeout = max(5, remHard)
		}
	}

	jobDir, err := os.MkdirTemp(w.cfg.TmpRoot, "job-"+randomHex(4)+"-")
	if err != nil {
		return JobResult{OK: false, Error: "mkdtemp failed: " + err.Error()}
	}
	w.stateMu.Lock()
	w.activeJobDirs[jobDir] = struct{}{}
	w.stateMu.Unlock()
	defer func() {
		w.stateMu.Lock()
		delete(w.activeJobDirs, jobDir)
		w.stateMu.Unlock()
		_ = os.RemoveAll(jobDir)
	}()

	inDir := filepath.Join(jobDir, "in")
	tmpDir := filepath.Join(jobDir, "tmp")
	homeDir := filepath.Join(jobDir, "home")
	_ = os.MkdirAll(inDir, 0o755)
	_ = os.MkdirAll(tmpDir, 0o755)
	_ = os.MkdirAll(homeDir, 0o755)
	if w.cfg.NucleiTemplatesDir != "" {
		if st, err := os.Stat(w.cfg.NucleiTemplatesDir); err == nil && st.IsDir() {
			_ = os.Symlink(w.cfg.NucleiTemplatesDir, filepath.Join(homeDir, "nuclei-templates"))
		}
	}

	for relName, content := range payload.Files {
		safe := filepath.Base(relName)
		if safe == "" || safe == "." || safe == ".." {
			continue
		}
		_ = os.WriteFile(filepath.Join(inDir, safe), []byte(content), 0o600)
	}

	scriptPath := filepath.Join(jobDir, "job.sh")
	if err := os.WriteFile(scriptPath, []byte(payload.Script), 0o755); err != nil {
		return JobResult{OK: false, Error: "write script failed: " + err.Error()}
	}

	workDir := jobDir
	intentDir := ""
	workspaceReused := false
	if safeIntent := sanitizeIntentID(payload.IntentID); safeIntent != "" {
		candDir := filepath.Join(w.cfg.TmpRoot, "intent-"+safeIntent)
		w.stateMu.Lock()
		if st, statErr := os.Stat(candDir); statErr == nil && st.IsDir() {
			workspaceReused = true
		}
		if mkErr := os.MkdirAll(candDir, 0o755); mkErr == nil {
			now := time.Now()
			_ = os.Chtimes(candDir, now, now)
			w.activeIntentDirs[candDir]++
			intentDir = candDir
			workDir = candDir
		}
		w.stateMu.Unlock()
		if intentDir != "" {
			defer func(dir string) {
				now := time.Now()
				_ = os.Chtimes(dir, now, now)
				w.stateMu.Lock()
				if w.activeIntentDirs[dir] <= 1 {
					delete(w.activeIntentDirs, dir)
				} else {
					w.activeIntentDirs[dir]--
				}
				w.stateMu.Unlock()
			}(intentDir)
		}
	}

	overrides := map[string]string{}
	for k, v := range payload.Env {
		if isAllowedJobEnvKey(k) {
			overrides[k] = v
		}
	}
	overrides["WORK_DIR"] = workDir
	overrides["INPUT_DIR"] = inDir
	overrides["HOME"] = homeDir
	overrides["XDG_CACHE_HOME"] = filepath.Join(homeDir, ".cache")
	overrides["XDG_CONFIG_HOME"] = filepath.Join(homeDir, ".config")
	overrides["TMPDIR"] = tmpDir
	overrides["TEMP"] = tmpDir
	overrides["TMP"] = tmpDir
	overrides["SOFT_DEADLINE_SEC"] = strconv.Itoa(effTimeout)
	overrides["ITEM_TIMEOUT_SEC"] = strconv.Itoa(effTimeout)
	if intentDir != "" {
		overrides["INTENT_DIR"] = intentDir
	}
	for k, v := range w.proxyEnvOverrides() {
		overrides[k] = v
	}
	if w.verifyProxy != nil && w.verifyProxy.URL() != "" {
		overrides["SW_VERIFY_URL"] = w.verifyProxy.URL()
	}
	args := []string{scriptPath}
	if payload.Item != nil {
		itemStr := fmt.Sprint(payload.Item)
		idxStr := "0"
		if payload.ItemIdx != nil {
			idxStr = fmt.Sprint(payload.ItemIdx)
		}
		overrides["ITEM"] = itemStr
		overrides["ITEM_IDX"] = idxStr
		args = append(args, itemStr, idxStr)
	}

	cmd := exec.Command("bash", args...)
	cmd.Dir = workDir
	cmd.Env = sanitizeEnv(os.Environ(), overrides)
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	pr, pw, err := os.Pipe()
	if err != nil {
		return JobResult{OK: false, Error: "pipe failed: " + err.Error()}
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return JobResult{OK: false, Error: "start failed: " + err.Error()}
	}
	_ = pw.Close()

	pgid := cmd.Process.Pid
	w.stateMu.Lock()
	w.activeJobPGIDs[pgid] = struct{}{}
	w.stateMu.Unlock()

	captureLimit := max(maxResultBytes*2, 524288)
	maxSpool := w.cfg.MaxSpoolBytes
	if maxSpool <= 0 {
		maxSpool = 104857600
	}
	spool := newSpoolingWriter(captureLimit, intentDir, maxResultBytes, maxSpool)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer pr.Close()
		_, _ = io.Copy(spool, pr)
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	timer := time.NewTimer(time.Duration(effTimeout) * time.Second)
	defer timer.Stop()

	timedOut := false
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		timedOut = true
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		select {
		case waitErr = <-waitCh:
		case <-time.After(5 * time.Second):
		}
	}

	// Ensure any lingering grandchildren in the process group are reaped/killed
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	w.stateMu.Lock()
	delete(w.activeJobPGIDs, pgid)
	w.stateMu.Unlock()

	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		_ = pr.Close()
	}

	exitCode := 0
	if timedOut {
		exitCode = 124
	} else if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	outputFile := spool.Close()
	text, rawLen, truncated := spool.preview.Finalize(maxResultBytes)
	var wsFiles []WorkspaceFile
	if intentDir != "" {
		wsFiles = listWorkspaceFiles(intentDir, 5)
	}
	return JobResult{
		OK:              exitCode == 0 && !timedOut,
		ExitCode:        &exitCode,
		TimedOut:        timedOut,
		Output:          text,
		OutputBytes:     &rawLen,
		Truncated:       truncated,
		OutputFile:      outputFile,
		WorkspaceDir:    intentDir,
		WorkspaceReused: workspaceReused,
		WorkspaceFiles:  wsFiles,
	}
}

func (w *Worker) handleExec(sess *wsSession, jobID string, rawPayload json.RawMessage) {
	w.stateMu.Lock()
	now := time.Now()
	if w.draining || (!w.cfg.Persistent && w.cfg.DrainSec > 0 && now.Sub(w.startedAt).Seconds() >= float64(w.cfg.DrainSec)) {
		w.draining = true
		w.stateMu.Unlock()
		sess.sendJSON(map[string]any{
			"type":   "result",
			"jobId":  jobID,
			"status": 503,
			"data":   JobResult{OK: false, Status: "draining", Retryable: true},
		})
		return
	}
	if w.activeJobs >= w.cfg.MaxConcurrency {
		w.stateMu.Unlock()
		sess.sendJSON(map[string]any{
			"type":   "result",
			"jobId":  jobID,
			"status": 429,
			"data":   JobResult{OK: false, Status: "busy", Retryable: true},
		})
		return
	}
	w.activeJobs++
	w.totalJobs++
	w.lastActivity = now
	w.stateMu.Unlock()

	defer func() {
		w.stateMu.Lock()
		if w.activeJobs > 0 {
			w.activeJobs--
		}
		w.lastActivity = time.Now()
		shouldStop := w.draining && w.activeJobs == 0 && !w.cfg.Persistent
		w.stateMu.Unlock()
		if shouldStop {
			w.Stop()
		}
	}()

	var payload JobPayload
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		sess.sendJSON(map[string]any{
			"type":   "result",
			"jobId":  jobID,
			"status": 400,
			"data":   JobResult{OK: false, Status: "bad_request", Error: "invalid payload"},
		})
		return
	}

	res := w.RunJob(payload)
	status := 200
	if res.Status == "bad_request" {
		status = 400
	}
	sess.sendJSON(map[string]any{
		"type":   "result",
		"jobId":  jobID,
		"status": status,
		"data":   res,
	})
}

func (w *Worker) Run(ctx context.Context) error {
	if w.cfg.HubURL == "" {
		return errors.New("WORKER_HUB_URL is required")
	}
	authToken := ResolveAuthToken(w.cfg)
	if authToken == "" {
		return errors.New("WORKER_TOKEN or WORKER_SECRET is required")
	}

	go func() {
		<-ctx.Done()
		w.stateMu.Lock()
		w.draining = true
		active := w.activeJobs
		w.stateMu.Unlock()
		w.notifyDraining()
		if active == 0 {
			w.Stop()
		}
	}()

	if !w.cfg.Persistent {
		go w.watchdogLoop()
	}
	go w.tmpSweeperLoop()

	dialer := websocket.Dialer{
		HandshakeTimeout:  wsDialTimeout,
		ReadBufferSize:    32768,
		WriteBufferSize:   32768,
		EnableCompression: false,
	}

	backoff := 500 * time.Millisecond
	for {
		select {
		case <-w.stopCh:
			return nil
		default:
		}

		headers := http.Header{}
		headers.Set("Authorization", "Bearer "+authToken)
		if w.cfg.RunnerName != "" {
			headers.Set("X-Worker-Runner", w.cfg.RunnerName)
		}

		dialCtx, dialCancel := context.WithTimeout(ctx, wsDialTimeout)
		conn, resp, err := dialer.DialContext(dialCtx, w.cfg.HubURL, headers)
		dialCancel()
		if resp != nil && resp.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		if err != nil {
			if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
				return fmt.Errorf("hub rejected worker auth (HTTP %d)", resp.StatusCode)
			}
			w.logf("dial failed: %v", err)
			select {
			case <-w.stopCh:
				return nil
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 10*time.Second)
			continue
		}

		backoff = 500 * time.Millisecond
		sess := newWSSession(conn)
		w.connMu.Lock()
		w.curConn = sess
		w.connMu.Unlock()

		go sess.writeLoop()
		sess.sendJSON(map[string]any{
			"type":           "hello",
			"maxConcurrency": w.cfg.MaxConcurrency,
			"uptimeSec":      int(time.Since(w.startedAt).Seconds()),
		})

		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				break
			}
			_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
			if msgType != websocket.TextMessage {
				continue
			}
			var msg wsInboundMsg
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			switch msg.Type {
			case "config":
				w.ApplyProxies(msg.Proxies)
			case "exec":
				if msg.JobID != "" {
					go w.handleExec(sess, msg.JobID, msg.Payload)
				}
			case "verify_cred_result":
				if w.verifyProxy != nil && msg.ReqID != "" {
					w.verifyProxy.Resolve(msg.ReqID, msg.Status, msg.Body)
				}
			case "shutdown":
				w.stateMu.Lock()
				w.draining = true
				noActive := w.activeJobs == 0
				w.stateMu.Unlock()
				if noActive {
					w.Stop()
				}
			}
		}

		sess.closeNow()
		w.connMu.Lock()
		if w.curConn == sess {
			w.curConn = nil
		}
		w.connMu.Unlock()

		select {
		case <-w.stopCh:
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 10*time.Second)
	}
}

func main() {
	cfg := LoadConfig()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	w := NewWorker(cfg)
	if err := w.Run(ctx); err != nil {
		if !cfg.Quiet {
			fmt.Fprintf(os.Stderr, "[sw-worker] fatal: %v\n", err)
		}
		os.Exit(1)
	}
}
