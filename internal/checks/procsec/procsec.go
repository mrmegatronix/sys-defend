package procsec

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
	"github.com/mrmegatronix/sys-defend/internal/virustotal"
)

type ProcessSecurityCheck struct{}

func New() engine.Check { return &ProcessSecurityCheck{} }

func (c *ProcessSecurityCheck) ID() string                               { return "PROC-001" }
func (c *ProcessSecurityCheck) Name() string                             { return "Process Security, LOLBin & Runtime Anomaly Scanner" }
func (c *ProcessSecurityCheck) Category() string                         { return "procsec" }
func (c *ProcessSecurityCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *ProcessSecurityCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *ProcessSecurityCheck) Timeout() time.Duration                   { return 12 * time.Second }

var (
	reSuspiciousCmd = regexp.MustCompile(`(?i)(/dev/tcp/|bash\s+-i\s+>&|nc(\.traditional|\.openbsd)?\s+[^\n]*-e\s+|python3?\s+-c\s+[^\n]*socket|curl\s+[^\n|]*\|\s*(sh|bash|zsh)|wget\s+[^\n|]*\|\s*(sh|bash)|base64\s+-d\s*\|\s*(sh|bash)|powershell(\.exe)?\s+[^\n]*-(enc|encodedcommand)\b|certutil(\.exe)?\s+[^\n]*-urlcache|mshta(\.exe)?\s+https?://|rundll32(\.exe)?\s+javascript:)`)
	reOffensiveProc = regexp.MustCompile(`(?i)\b(xmrig|minerd|cgminer|nbminer|mimikatz|linpeas|winpeas|chisel|ligolo|sliver-client|meterpreter)\b`)
	reSecretValue   = regexp.MustCompile(`(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|(password|token|secret|api[_-]?key)=[^\s]+)`)
)

func (c *ProcessSecurityCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	hf, ok := sc.Facts.(*facts.HostFacts)
	if !ok || hf == nil {
		return nil
	}
	var vtClient *virustotal.Client
	if sc.Options.VTEnabled && sc.Options.VTAPIKey != "" {
		vtClient = virustotal.NewClient(sc.Options.VTAPIKey)
	}
	return AuditProcesses(ctx, hf, vtClient)
}

// AuditProcesses evaluates running processes for staging execution, masquerading,
// suspicious LOLBin/reverse-shell command lines, offensive/miner tools, and LD_PRELOAD injection.
func AuditProcesses(ctx context.Context, hf *facts.HostFacts, vtClient *virustotal.Client) []engine.Finding {
	selfPID := os.Getpid()
	var (
		stagingHits    []string
		cmdHits        []string
		masqueradeHits []string
		offensiveHits  []string
		preloadHits    []string
		vtHits         []string
		vtChecked      = map[string]bool{}
		vtCount        = 0
	)

	const maxVTLookups = 4

	for _, p := range hf.Processes {
		if ctx.Err() != nil {
			break
		}
		if p.PID == selfPID {
			continue
		}

		exeLow := strings.ToLower(strings.TrimSuffix(p.ExePath, " (deleted)"))
		nameLow := strings.ToLower(strings.TrimSpace(p.Name))
		cmd := strings.TrimSpace(p.Cmdline)

		// 1. Execution directly from temporary/world-writable staging directories
		if isStagingExePath(exeLow) {
			stagingHits = append(stagingHits, fmt.Sprintf("%s (pid %d: %s)", p.Name, p.PID, p.ExePath))
			if vtClient != nil && vtClient.Enabled() && vtCount < maxVTLookups && p.ExePath != "" && !vtChecked[p.ExePath] {
				vtChecked[p.ExePath] = true
				vtCount++
				if v, err := vtClient.HashFileAndLookup(ctx, p.ExePath); err == nil && v != nil && v.Malicious > 0 {
					vtHits = append(vtHits, fmt.Sprintf("%s (pid %d: %d malicious on VT)", p.Name, p.PID, v.Malicious))
				}
			}
		}

		// 2. Process name masquerading: kernel-thread bracket spoofing ("[kworker...]") with a real userspace ExePath, or hidden dot-prefixed binary
		if (strings.HasPrefix(p.Name, "[") && strings.HasSuffix(p.Name, "]") && p.ExePath != "") ||
			(strings.HasPrefix(p.Name, ".") && len(p.Name) > 1 && !isKnownLegitDotBinary(exeLow, cmd)) {
			masqueradeHits = append(masqueradeHits, fmt.Sprintf("%s (pid %d, exe=%s)", p.Name, p.PID, p.ExePath))
		}

		// 3. Suspicious LOLBin / reverse shell / encoded execution command lines
		if cmd != "" && reSuspiciousCmd.MatchString(cmd) {
			redacted := reSecretValue.ReplaceAllString(cmd, "[REDACTED]")
			if len(redacted) > 120 {
				redacted = redacted[:120] + "..."
			}
			cmdHits = append(cmdHits, fmt.Sprintf("%s (pid %d: %s)", p.Name, p.PID, redacted))
		}

		// 4. Known cryptominer / offensive tooling signatures
		if reOffensiveProc.MatchString(nameLow) || (cmd != "" && reOffensiveProc.MatchString(cmd)) {
			offensiveHits = append(offensiveHits, fmt.Sprintf("%s (pid %d)", p.Name, p.PID))
		}

		// 5. Linux per-process LD_PRELOAD pointing into temp/shm staging paths
		if runtime.GOOS == "linux" && p.PID > 0 {
			if badPreload := checkProcSuspiciousPreload(p.PID); badPreload != "" {
				preloadHits = append(preloadHits, fmt.Sprintf("%s (pid %d: %s)", p.Name, p.PID, badPreload))
			}
		}
	}

	var findings []engine.Finding

	if len(vtHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "PROC-VT-MALICIOUS",
			CheckID:      "PROC-001",
			Category:     "procsec",
			Title:        "Running Process Executable Flagged Malicious by VirusTotal",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityCritical,
			Evidence:     fmt.Sprintf("VirusTotal flagged %d running process(es): %s", len(vtHits), safeexec.SummarizeList(vtHits, 4)),
			Remediation:  "Terminate and isolate the flagged process(es) immediately and initiate incident response.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, CIS: []string{"CIS-10"}, NIST: []string{"SI-3", "IR-4"}},
			ScorePenalty: 25,
		})
	}

	if len(masqueradeHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "PROC-MASQUERADE",
			CheckID:      "PROC-001",
			Category:     "procsec",
			Title:        "Potential Process Masquerading or Hidden Binary Execution",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Detected %d masquerading/hidden process(es): %s", len(masqueradeHits), safeexec.SummarizeList(masqueradeHits, 4)),
			Remediation:  "Inspect `/proc/<pid>/exe` and parent process tree for unauthorized or rootkit-masked binaries.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, NIST: []string{"SI-3", "SI-4"}},
			ScorePenalty: 15,
		})
	}

	if len(offensiveHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "PROC-OFFENSIVE-TOOL",
			CheckID:      "PROC-001",
			Category:     "procsec",
			Title:        "Known Cryptominer or Offensive Security Tool Running",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Matched %d high-risk process(es): %s", len(offensiveHits), safeexec.SummarizeList(offensiveHits, 5)),
			Remediation:  "Confirm whether these processes are authorized red-team activity; otherwise terminate and investigate.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, CIS: []string{"CIS-10"}, NIST: []string{"SI-3"}},
			ScorePenalty: 15,
		})
	}

	if len(cmdHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "PROC-SUSPICIOUS-CMDLINE",
			CheckID:      "PROC-001",
			Category:     "procsec",
			Title:        "Suspicious Reverse-Shell, Encoded, or Download-Exec Command Line",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Matched %d suspicious command line(s): %s", len(cmdHits), safeexec.SummarizeList(cmdHits, 3)),
			Remediation:  "Audit the process ancestry (`PPID`) and command arguments to verify legitimacy.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-78"}, NIST: []string{"SI-4", "CM-7"}},
			ScorePenalty: 10,
		})
	}

	if len(preloadHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "PROC-LD-PRELOAD",
			CheckID:      "PROC-001",
			Category:     "procsec",
			Title:        "Process Running with LD_PRELOAD from Staging Directory",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Suspicious LD_PRELOAD detected in %d process(es): %s", len(preloadHits), safeexec.SummarizeList(preloadHits, 4)),
			Remediation:  "Investigate shared library injection from temp/shm paths immediately.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-427"}, NIST: []string{"SI-3", "SI-7"}},
			ScorePenalty: 15,
		})
	}

	if len(stagingHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "PROC-STAGING-EXEC",
			CheckID:      "PROC-001",
			Category:     "procsec",
			Title:        "Running Process(es) Executing from Temp / Staging Directory",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("%d process(es) executing from temp/shm staging paths: %s", len(stagingHits), safeexec.SummarizeList(stagingHits, 4)),
			Remediation:  "Verify whether these are transient installers/updaters or unauthorized staged payloads; mount `/tmp` and `/dev/shm` with `noexec` where feasible.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-427"}, CIS: []string{"CIS-1.1.2"}, NIST: []string{"CM-7", "SI-3"}},
			ScorePenalty: 6,
		})
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "PROC-OK",
			CheckID:    "PROC-001",
			Category:   "procsec",
			Title:      "Running Process Security Posture",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Audited %d running process(es): no staging-dir executions, masquerading, suspicious LOLBin cmdlines, or miner/offensive signatures detected.", len(hf.Processes)),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-10"}, NIST: []string{"SI-3", "SI-4"}},
		})
	}
	return findings
}

func isStagingExePath(exeLow string) bool {
	if exeLow == "" {
		return false
	}
	return strings.HasPrefix(exeLow, "/tmp/") ||
		strings.HasPrefix(exeLow, "/var/tmp/") ||
		strings.HasPrefix(exeLow, "/dev/shm/") ||
		strings.Contains(exeLow, `\appdata\local\temp\`) ||
		strings.Contains(exeLow, `\users\public\`)
}

// isKnownLegitDotBinary excludes known legitimate dot-prefixed wrappers such as
// Bitwarden's Flatpak/Chrome NativeMessagingHosts proxy (.bitwarden_desktop_proxy)
// and NixOS/Flatpak .*-wrapped binaries.
func isKnownLegitDotBinary(exeLow, cmd string) bool {
	if strings.Contains(exeLow, "/nativemessaginghosts/.bitwarden_desktop_proxy") &&
		(cmd == "" || strings.Contains(strings.ToLower(cmd), "chrome-extension://") || strings.Contains(strings.ToLower(cmd), "moz-extension://")) {
		return true
	}
	if strings.HasSuffix(exeLow, "-wrapped") && (strings.HasPrefix(exeLow, "/nix/store/") || strings.HasPrefix(exeLow, "/app/")) {
		return true
	}
	return false
}

func checkProcSuspiciousPreload(pid int) string {
	raw, err := os.ReadFile(filepath.Join("/proc", fmt.Sprintf("%d", pid), "environ"))
	if err != nil || len(raw) == 0 {
		return ""
	}
	for _, entry := range strings.Split(string(raw), "\x00") {
		if strings.HasPrefix(entry, "LD_PRELOAD=") {
			val := strings.TrimPrefix(entry, "LD_PRELOAD=")
			low := strings.ToLower(val)
			if strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/") || strings.Contains(low, "/var/tmp/") {
				return val
			}
		}
	}
	return ""
}
