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
	"github.com/mrmegatronix/sys-defend/internal/remote"
	"github.com/mrmegatronix/sys-defend/internal/storage"
)

//go:embed dashboard.html
var dashboardHTML []byte

type Config struct {
	Addr       string
	DataDir    string
	IntelPath  string
	LedgerDir  string
	Checks     []engine.Check
}

type StoredScan struct {
	ID             string             `json:"id"`
	Mode           string             `json:"mode"` // local | ip | ssh | adb
	Target         string             `json:"target"`
	Timestamp      time.Time          `json:"timestamp"`
	HardeningIndex int                `json:"hardening_index"`
	Critical       int                `json:"critical"`
	Warnings       int                `json:"warnings"`
	DurationMs     int64              `json:"duration_ms"`
	Report         *engine.ScanReport `json:"report,omitempty"`
}

type Server struct {
	cfg      Config
	scansDir string
	mu       sync.RWMutex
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
	s := &Server{cfg: cfg, scansDir: scansDir}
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
		Mode:           mode,
		Target:         target,
		Timestamp:      rep.Timestamp.UTC(),
		HardeningIndex: rep.HardeningIndex,
		Critical:       rep.Summary.Critical,
		Warnings:       rep.Summary.Warnings,
		DurationMs:     rep.DurationMs,
		Report:         rep,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.scansDir, id+".json"), b, 0o600); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *Server) listScans() ([]StoredScan, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.scansDir)
	if err != nil {
		return nil, err
	}
	var out []StoredScan
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.scansDir, e.Name()))
		if err != nil {
			continue
		}
		var rec StoredScan
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		rec.Report = nil // lightweight summary for list
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out, nil
}

func (s *Server) getScan(id string) (*StoredScan, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	clean := filepath.Base(id)
	raw, err := os.ReadFile(filepath.Join(s.scansDir, clean+".json"))
	if err != nil {
		return nil, err
	}
	var rec StoredScan
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/scans", s.handleListScans)
	mux.HandleFunc("/api/scans/", s.handleGetScan)
	mux.HandleFunc("/api/scan/local", s.handleScanLocal)
	mux.HandleFunc("/api/scan/ip", s.handleScanIP)
	mux.HandleFunc("/api/scan/ssh", s.handleScanSSH)
	mux.HandleFunc("/api/devices", s.handleDevices)
	mux.HandleFunc("/api/scan/device", s.handleScanDevice)
	mux.HandleFunc("/api/storage/analyze", s.handleStorageAnalyze)
	mux.HandleFunc("/api/storage/clean", s.handleStorageClean)

	fmt.Printf("sys-defend Dashboard listening on http://%s\n", s.cfg.Addr)
	return http.ListenAndServe(s.cfg.Addr, mux)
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

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing scan id")
		return
	}
	rec, err := s.getScan(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleScanLocal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		ActiveProbe bool `json:"active_probe"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	hf := facts.Collect(ctx)
	store := intel.Load(s.cfg.IntelPath)
	sc := &engine.ScanContext{
		Options: engine.ScanOptions{
			ActiveProbe:     req.ActiveProbe,
			IntelBundlePath: s.cfg.IntelPath,
			LedgerDir:       s.cfg.LedgerDir,
		},
		Privilege: hf.Privilege,
		Facts:     hf,
		Intel:     store,
	}
	runner := engine.NewRunner(s.cfg.Checks...)
	rep := runner.Execute(ctx, hf.Host, sc, store.Meta)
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
