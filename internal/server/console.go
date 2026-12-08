package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/pkgmgr"
)

type consoleManager struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	active bool
}

func (cm *consoleManager) start(parent context.Context) (context.Context, bool) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.active {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	cm.cancel = cancel
	cm.active = true
	return ctx, true
}

func (cm *consoleManager) finish() {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.cancel != nil {
		cm.cancel()
		cm.cancel = nil
	}
	cm.active = false
}

func (cm *consoleManager) kill() bool {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if !cm.active || cm.cancel == nil {
		return false
	}
	cm.cancel()
	return true
}

func (s *Server) handleConsoleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	killed := s.console.kill()
	writeJSON(w, http.StatusOK, map[string]any{"killed": killed})
}

func (s *Server) handleConsoleExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Command string `json:"command"`
		Cwd     string `json:"cwd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Command) == "" {
		writeErr(w, http.StatusBadRequest, "command is required")
		return
	}

	ctx, ok := s.console.start(r.Context())
	if !ok {
		writeErr(w, http.StatusConflict, "another console command is currently running")
		return
	}
	defer s.console.finish()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-Command", req.Command)
	} else {
		cmd = exec.CommandContext(ctx, "bash", "-lc", req.Command)
	}
	if strings.TrimSpace(req.Cwd) != "" {
		if st, err := os.Stat(req.Cwd); err == nil && st.IsDir() {
			cmd.Dir = req.Cwd
		}
	}

	s.streamCommand(w, cmd, "$ "+req.Command)
}

func (s *Server) handlePackagesApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Items []pkgmgr.Item `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Items) == 0 {
		writeErr(w, http.StatusBadRequest, "select at least one package item")
		return
	}
	for _, it := range req.Items {
		if err := pkgmgr.ValidateItem(it); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ctx, ok := s.console.start(r.Context())
	if !ok {
		writeErr(w, http.StatusConflict, "another console/package job is currently running")
		return
	}
	defer s.console.finish()

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	writeLine := func(line string) {
		_, _ = io.WriteString(w, line+"\n")
		if flusher != nil {
			flusher.Flush()
		}
	}

	startAll := time.Now()
	okCount, failCount := 0, 0
	for i, it := range req.Items {
		if ctx.Err() != nil {
			writeLine("[CANCELED] Stopped remaining package operations.")
			break
		}
		bin, args, err := pkgmgr.BuildCommand(it)
		if err != nil {
			writeLine(fmt.Sprintf("[%d/%d] ERROR: %v", i+1, len(req.Items), err))
			failCount++
			continue
		}
		writeLine(fmt.Sprintf("[%d/%d] $ %s %s", i+1, len(req.Items), bin, strings.Join(args, " ")))
		cmd := exec.CommandContext(ctx, bin, args...)
		if err := pipeToWriter(cmd, w, flusher); err != nil {
			writeLine(fmt.Sprintf("[%d/%d] FAILED (%s %s): %v", i+1, len(req.Items), it.Action, it.PackageID, err))
			failCount++
		} else {
			writeLine(fmt.Sprintf("[%d/%d] OK (%s %s)", i+1, len(req.Items), it.Action, it.PackageID))
			okCount++
		}
	}
	writeLine(fmt.Sprintf("\n--- Package Batch Complete: %d succeeded, %d failed (%.1fs) ---", okCount, failCount, time.Since(startAll).Seconds()))
}

func (s *Server) streamCommand(w http.ResponseWriter, cmd *exec.Cmd, header string) {
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	start := time.Now()
	_, _ = io.WriteString(w, header+"\n")
	if flusher != nil {
		flusher.Flush()
	}

	err := pipeToWriter(cmd, w, flusher)
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
			_, _ = io.WriteString(w, "[error] "+err.Error()+"\n")
		}
	}
	_, _ = fmt.Fprintf(w, "\n[exit %d • %.2fs]\n", exitCode, time.Since(start).Seconds())
	if flusher != nil {
		flusher.Flush()
	}
}

func pipeToWriter(cmd *exec.Cmd, w io.Writer, flusher http.Flusher) error {
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
		for sc.Scan() {
			_, _ = io.WriteString(w, sc.Text()+"\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	}()
	waitErr := cmd.Wait()
	_ = pw.Close()
	<-done
	_ = pr.Close()
	return waitErr
}
