package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/intel"
	"github.com/mrmegatronix/sys-defend/internal/ledger"
	"github.com/mrmegatronix/sys-defend/internal/processes"
	"github.com/mrmegatronix/sys-defend/internal/remote"
	"github.com/mrmegatronix/sys-defend/internal/storage"
	"github.com/mrmegatronix/sys-defend/internal/triage"
)

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed icon.svg
var iconSVG []byte

//go:embed manifest.json
var manifestJSON []byte

type Config struct {
	Addr       string
	DataDir    string
	IntelPath  string
	LedgerDir  string
	Checks     []engine.Check
}

type StoredScan struct {
	ID             string             `json:"id"`
	DeviceID       string             `json:"device_id,omitempty"`
	Mode           string             `json:"mode"` // local | ip | ssh | adb
	Target         string             `json:"target"`
	Timestamp      time.Time          `json:"timestamp"`
	HardeningIndex int                `json:"hardening_index"`
	ScoreDelta     *int               `json:"score_delta,omitempty"`
	Critical       int                `json:"critical"`
	Warnings       int                `json:"warnings"`
	DurationMs     int64              `json:"duration_ms"`
	Report         *engine.ScanReport `json:"report,omitempty"`
}

type DeviceTreeNode struct {
	DeviceID       string       `json:"device_id"`
	Label          string       `json:"label"`
	PrimaryMode    string       `json:"primary_mode"`
	LatestScore    int          `json:"latest_score"`
	LatestScanID   string       `json:"latest_scan_id"`
	LastTimestamp  time.Time    `json:"last_timestamp"`
	ScanCount      int          `json:"scan_count"`
	Scans          []StoredScan `json:"scans"`
}

type ScanProgress struct {
	Active        bool   `json:"active"`
	Mode          string `json:"mode"`
	Target        string `json:"target"`
	Phase         string `json:"phase"`
	CurrentModule string `json:"current_module"`
	Completed     int    `json:"completed"`
	Total         int    `json:"total"`
	Percent       int    `json:"percent"`
	ElapsedMs     int64  `json:"elapsed_ms"`
}

type Server struct {
	cfg       Config
	scansDir  string
	mu        sync.RWMutex
	progMu    sync.RWMutex
	progress  ScanProgress
	progStart time.Time
	console   consoleManager
	triage    *triage.SecondOpinionRunner
}

func New(cfg Config) (*Server, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8765"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "."
	}
	scansDir := filepath.Join(cfg.DataDir, "scans")
	if err := os.MkdirAll(scansDir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, scansDir: scansDir, triage: triage.NewRunner()}
	s.importExistingReport()
	return s, nil
}

func (s *Server) importExistingReport() {
	existing, _ := s.listScans()
	if len(existing) > 0 {
		return
	}
	repPath := filepath.Join(s.cfg.DataDir, "report.json")
	raw, err := os.ReadFile(repPath)
	if err != nil {
		return
	}
	var rep engine.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return
	}
	_, _ = s.saveScan("local", rep.Host.Hostname, &rep)
}

func (s *Server) saveScan(mode, target string, rep *engine.ScanReport) (*StoredScan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeTarget := sanitizeID(target)
	id := fmt.Sprintf("%s_%s_%s", rep.Timestamp.UTC().Format("20060102-150405"), mode, safeTarget)
	rec := &StoredScan{
		ID:             id,
		DeviceID:       safeTarget,
		Mode:           mode,
		Target:         target,
		Timestamp:      rep.Timestamp.UTC(),
		HardeningIndex: rep.HardeningIndex,
		Critical:       rep.Summary.Critical,
		Warnings:       rep.Summary.Warnings,
		DurationMs:     rep.DurationMs,
		Report:         rep,
	}
	if err := s.writeScanRecordLocked(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *Server) writeScanRecordLocked(rec *StoredScan) error {
	devSlug := rec.DeviceID
	if devSlug == "" {
		devSlug = sanitizeID(rec.Target)
		rec.DeviceID = devSlug
	}
	devDir := filepath.Join(s.scansDir, devSlug)
	if err := os.MkdirAll(devDir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(devDir, filepath.Base(rec.ID)+".json"), b, 0o600)
}

func (s *Server) scanFilePathsLocked() []string {
	var paths []string
	entries, err := os.ReadDir(s.scansDir)
	if err != nil {
		return paths
	}
	for _, e := range entries {
		full := filepath.Join(s.scansDir, e.Name())
		if e.IsDir() {
			sub, err := os.ReadDir(full)
			if err != nil {
				continue
			}
			for _, se := range sub {
				if !se.IsDir() && strings.HasSuffix(se.Name(), ".json") {
					paths = append(paths, filepath.Join(full, se.Name()))
				}
			}
		} else if strings.HasSuffix(e.Name(), ".json") {
			// Legacy flat file support
			paths = append(paths, full)
		}
	}
	return paths
}

func (s *Server) listScans() ([]StoredScan, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	seen := map[string]bool{}
	var out []StoredScan
	for _, p := range s.scanFilePathsLocked() {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec StoredScan
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		if rec.ID == "" || seen[rec.ID] {
			continue
		}
		seen[rec.ID] = true
		if rec.DeviceID == "" {
			rec.DeviceID = sanitizeID(rec.Target)
		}
		rec.Report = nil // lightweight summary for list
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out, nil
}

func (s *Server) buildDeviceTree() ([]DeviceTreeNode, error) {
	scans, err := s.listScans()
	if err != nil {
		return nil, err
	}
	byDev := map[string]*DeviceTreeNode{}
	for _, sc := range scans {
		devID := sc.DeviceID
		if devID == "" {
			devID = sanitizeID(sc.Target)
		}
		node, ok := byDev[devID]
		if !ok {
			node = &DeviceTreeNode{
				DeviceID:      devID,
				Label:         sc.Target,
				PrimaryMode:   sc.Mode,
				LatestScore:   sc.HardeningIndex,
				LatestScanID:  sc.ID,
				LastTimestamp: sc.Timestamp,
			}
			byDev[devID] = node
		}
		node.Scans = append(node.Scans, sc)
	}
	var tree []DeviceTreeNode
	for _, node := range byDev {
		sort.Slice(node.Scans, func(i, j int) bool {
			return node.Scans[i].Timestamp.After(node.Scans[j].Timestamp)
		})
		for i := 0; i < len(node.Scans)-1; i++ {
			delta := node.Scans[i].HardeningIndex - node.Scans[i+1].HardeningIndex
			node.Scans[i].ScoreDelta = &delta
		}
		node.ScanCount = len(node.Scans)
		if node.ScanCount > 0 {
			node.LatestScore = node.Scans[0].HardeningIndex
			node.LatestScanID = node.Scans[0].ID
			node.LastTimestamp = node.Scans[0].Timestamp
			node.Label = node.Scans[0].Target
			node.PrimaryMode = node.Scans[0].Mode
		}
		tree = append(tree, *node)
	}
	sort.Slice(tree, func(i, j int) bool {
		return tree[i].LastTimestamp.After(tree[j].LastTimestamp)
	})
	return tree, nil
}

func (s *Server) findScanPathLocked(id string) (string, error) {
	clean := filepath.Base(id) + ".json"
	for _, p := range s.scanFilePathsLocked() {
		if filepath.Base(p) == clean {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

func (s *Server) getScan(id string) (*StoredScan, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	p, err := s.findScanPathLocked(id)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var rec StoredScan
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	if rec.DeviceID == "" {
		rec.DeviceID = sanitizeID(rec.Target)
	}
	return &rec, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/icon.svg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write(iconSVG)
	})
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/manifest+json")
		_, _ = w.Write(manifestJSON)
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": engine.ToolVersion})
	})
	mux.HandleFunc("/api/scans", s.handleListScans)
	mux.HandleFunc("/api/scans/tree", s.handleScansTree)
	mux.HandleFunc("/api/scans/", s.handleScanByID)
	mux.HandleFunc("/api/agent/send", s.handleAgentSend)
	mux.HandleFunc("/api/packages/apply", s.handlePackagesApply)
	mux.HandleFunc("/api/console/exec", s.handleConsoleExec)
	mux.HandleFunc("/api/console/cancel", s.handleConsoleCancel)
	mux.HandleFunc("/api/progress", s.handleProgress)
	mux.HandleFunc("/api/scan/local", s.handleScanLocal)
	mux.HandleFunc("/api/scan/ip", s.handleScanIP)
	mux.HandleFunc("/api/scan/ssh", s.handleScanSSH)
	mux.HandleFunc("/api/devices", s.handleDevices)
	mux.HandleFunc("/api/scan/device", s.handleScanDevice)
	mux.HandleFunc("/api/storage/analyze", s.handleStorageAnalyze)
	mux.HandleFunc("/api/storage/clean", s.handleStorageClean)
	mux.HandleFunc("/api/processes", s.handleProcesses)
	mux.HandleFunc("/api/intel/update", s.handleIntelUpdate)
	mux.HandleFunc("/api/intel/status", s.handleIntelStatus)
	return mux
}

func (s *Server) Start() error {
	fmt.Printf("sys-defend Dashboard listening on http://%s\n", s.cfg.Addr)
	return http.ListenAndServe(s.cfg.Addr, s.Handler())
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" && r.URL.Path != "/report.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(dashboardHTML)
}

func (s *Server) handleListScans(w http.ResponseWriter, _ *http.Request) {
	scans, err := s.listScans()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

func (s *Server) handleScansTree(w http.ResponseWriter, _ *http.Request) {
	tree, err := s.buildDeviceTree()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": tree})
}

func (s *Server) handleScanByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	if rest == "" {
		writeErr(w, http.StatusBadRequest, "missing scan id")
		return
	}
	if strings.HasSuffix(rest, "/triage") {
		scanID := strings.TrimSuffix(rest, "/triage")
		s.handleTriageFinding(w, r, scanID)
		return
	}
	rec, err := s.getScan(rest)
	if err != nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleTriageFinding(w http.ResponseWriter, r *http.Request, scanID string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.FindingID) == "" {
		writeErr(w, http.StatusBadRequest, "finding_id is required")
		return
	}
	rec, err := s.getScan(scanID)
	if err != nil || rec.Report == nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	idx := -1
	for i := range rec.Report.Findings {
		if rec.Report.Findings[i].ID == req.FindingID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "finding not found in scan")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	verdict, err := s.triage.VerifyFinding(ctx, rec.Report.Findings[idx], rec.Report.Host)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	s.mu.Lock()
	rec.Report.Findings[idx].AITriage = verdict
	_ = s.writeScanRecordLocked(rec)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"finding_id": req.FindingID,
		"ai_triage":  verdict,
	})
}

func (s *Server) handleAgentSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Prompt string `json:"prompt"`
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Prompt) == "" {
		writeErr(w, http.StatusBadRequest, "prompt is required")
		return
	}
	res := triage.DispatchToAgent(s.cfg.DataDir, req.Prompt, req.Target)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) setProgress(active bool, mode, target, phase, mod string, done, total, pct int) {
	s.progMu.Lock()
	defer s.progMu.Unlock()
	if active && !s.progress.Active {
		s.progStart = time.Now()
	}
	var elapsed int64
	if !s.progStart.IsZero() {
		elapsed = time.Since(s.progStart).Milliseconds()
	}
	s.progress = ScanProgress{
		Active:        active,
		Mode:          mode,
		Target:        target,
		Phase:         phase,
		CurrentModule: mod,
		Completed:     done,
		Total:         total,
		Percent:       pct,
		ElapsedMs:     elapsed,
	}
}

func (s *Server) handleProgress(w http.ResponseWriter, _ *http.Request) {
	s.progMu.RLock()
	p := s.progress
	if p.Active && !s.progStart.IsZero() {
		p.ElapsedMs = time.Since(s.progStart).Milliseconds()
	}
	s.progMu.RUnlock()
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleScanLocal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		ActiveProbe bool `json:"active_probe"`
		NoElevate   bool `json:"no_elevate"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	ctx, cancel := context.WithTimeout(r.Context(), 65*time.Second)
	defer cancel()

	total := len(s.cfg.Checks)
	s.setProgress(true, "local", "Local Host", "Collecting HostFacts (packages, sockets, firewall)...", "facts", 0, total, 8)
	defer s.setProgress(false, "local", "Local Host", "Complete", "", total, total, 100)

	intelDir := s.cfg.LedgerDir
	if intelDir == "" {
		intelDir = ledger.DefaultDir()
	}

	if !req.NoElevate && canNonInteractiveSudo(ctx) {
		s.setProgress(true, "local", "Local Host", "Running elevated (sudo) full host audit (firewall, procs, logs, KEV)...", "elevated", 0, total, 35)
		if rep, ok := tryElevatedLocalScan(ctx, intelDir, s.cfg.IntelPath, req.ActiveProbe); ok {
			s.setProgress(true, "local", rep.Host.Hostname, "Signing Ed25519 + Merkle audit ledger...", "ledger", total, total, 97)
			if ref, err := ledger.Append(s.cfg.LedgerDir, rep); err == nil {
				rep.Ledger = ref
			}
			rec, err := s.saveScan("local", rep.Host.Hostname, rep)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, rec)
			return
		}
	}

	hf := facts.Collect(ctx)
	s.setProgress(true, "local", hf.Host.Hostname, "Loading offline threat-intel bundle...", "intel", 0, total, 15)
	store := intel.LoadDefault(s.cfg.IntelPath, intelDir)

	sc := &engine.ScanContext{
		Options: engine.ScanOptions{
			ActiveProbe:     req.ActiveProbe,
			IntelBundlePath: s.cfg.IntelPath,
			LedgerDir:       s.cfg.LedgerDir,
		},
		Privilege: hf.Privilege,
		Facts:     hf,
		Intel:     store,
		OnProgress: func(done, tot int, cat, name string) {
			pct := 15
			if tot > 0 {
				pct = 15 + int((float64(done)/float64(tot))*80.0)
			}
			s.setProgress(true, "local", hf.Host.Hostname, fmt.Sprintf("Completed %s (%s)", strings.ToUpper(cat), name), cat, done, tot, pct)
		},
	}
	runner := engine.NewRunner(s.cfg.Checks...)
	rep := runner.Execute(ctx, hf.Host, sc, store.Meta)
	s.setProgress(true, "local", hf.Host.Hostname, "Signing Ed25519 + Merkle audit ledger...", "ledger", total, total, 97)
	if ref, err := ledger.Append(s.cfg.LedgerDir, rep); err == nil {
		rep.Ledger = ref
	}

	rec, err := s.saveScan("local", rep.Host.Hostname, rep)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleScanIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Target string `json:"target"`
		Ports  string `json:"ports"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Target) == "" {
		writeErr(w, http.StatusBadRequest, "target IP or hostname is required")
		return
	}

	var customPorts []int
	if strings.TrimSpace(req.Ports) != "" {
		for _, tok := range strings.Split(req.Ports, ",") {
			if p, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil && p > 0 && p <= 65535 {
				customPorts = append(customPorts, p)
			}
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	s.setProgress(true, "ip", req.Target, "Probing TCP ports, banners & TLS/PQC handshakes...", "network", 0, 3, 35)
	defer s.setProgress(false, "ip", req.Target, "Complete", "", 3, 3, 100)

	rep := remote.ScanIP(ctx, req.Target, customPorts)
	rec, err := s.saveScan("ip", req.Target, rep)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleScanSSH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var opts remote.SSHOptions
	if err := json.NewDecoder(r.Body).Decode(&opts); err != nil || strings.TrimSpace(opts.Host) == "" {
		writeErr(w, http.StatusBadRequest, "SSH host is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	s.setProgress(true, "ssh", opts.Host, "Running agentless SSH security & PQC audit...", "ssh", 0, 6, 40)
	defer s.setProgress(false, "ssh", opts.Host, "Complete", "", 6, 6, 100)

	rep, err := remote.ScanSSH(ctx, opts)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	rec, err := s.saveScan("ssh", rep.Host.Hostname, rep)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	devs := remote.DiscoverDevices(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
}

func (s *Server) handleScanDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Kind    string `json:"kind"` // "adb" | "lan"
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Address) == "" {
		writeErr(w, http.StatusBadRequest, "device kind and address required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var rep *engine.ScanReport
	var err error
	mode := "ip"
	if strings.EqualFold(req.Kind, "adb") {
		mode = "adb"
		rep, err = remote.ScanADBDevice(ctx, req.Address)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
	} else {
		rep = remote.ScanIP(ctx, req.Address, nil)
	}

	rec, err := s.saveScan(mode, req.Address, rep)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleStorageAnalyze(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, storage.Analyze())
}

func (s *Server) handleProcesses(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, processes.Scan())
}

func (s *Server) handleStorageClean(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req storage.CleanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.TargetIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "select at least one allowlisted target_id")
		return
	}
	res := storage.Clean(req)
	writeJSON(w, http.StatusOK, res)
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "target"
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) handleIntelStatus(w http.ResponseWriter, _ *http.Request) {
	intelDir := s.cfg.LedgerDir
	if intelDir == "" {
		intelDir = ledger.DefaultDir()
	}
	store := intel.LoadDefault(s.cfg.IntelPath, intelDir)
	writeJSON(w, http.StatusOK, store.Meta)
}

func (s *Server) handleIntelUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	intelDir := s.cfg.LedgerDir
	if intelDir == "" {
		intelDir = ledger.DefaultDir()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := intel.FetchAndInstallKEV(ctx, intelDir)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
