package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

// canNonInteractiveSudo returns true on Unix if `sudo -n true` succeeds without prompting.
func canNonInteractiveSudo(ctx context.Context) bool {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return false
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return exec.CommandContext(cctx, "sudo", "-n", "true").Run() == nil
}

// tryElevatedLocalScan executes the current sys-defend binary under `sudo -n` to obtain
// full system-level coverage (host firewall rules, /proc exe paths, auth logs, auditd)
// while preserving the invoking user's HOME and ~/.sys-defend intel/ledger directory.
func tryElevatedLocalScan(ctx context.Context, intelDir, intelPath string, activeProbe bool) (*engine.ScanReport, bool) {
	if !canNonInteractiveSudo(ctx) {
		return nil, false
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return nil, false
	}
	home, _ := os.UserHomeDir()
	tmpPath := filepath.Join(os.TempDir(), "sysdefend-elev-"+time.Now().UTC().Format("20060102-150405.000")+".json")
	defer func() {
		_ = exec.Command("sudo", "-n", "rm", "-f", tmpPath).Run()
	}()

	args := []string{"-n"}
	if home != "" {
		args = append(args, "HOME="+home)
	}
	args = append(args, exe, "scan", "--no-ledger", "--quiet", "--json", tmpPath)
	if intelDir != "" {
		args = append(args, "--ledger-dir", intelDir)
	}
	if intelPath != "" {
		args = append(args, "--intel", intelPath)
	}
	if activeProbe {
		args = append(args, "--active-probe")
	}

	cmd := exec.CommandContext(ctx, "sudo", args...)
	// Note: sys-defend scan may exit 0 or 2 (policy); we only care if valid JSON was written.
	_ = cmd.Run()

	raw, err := exec.CommandContext(ctx, "sudo", "-n", "cat", tmpPath).Output()
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	var rep engine.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil || rep.SchemaVersion == "" {
		return nil, false
	}
	return &rep, true
}
