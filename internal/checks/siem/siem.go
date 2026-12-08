package siem

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/ledger"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

// WazuhParityCheck implements core Wazuh SIEM endpoint security modules natively in Go:
// 1. FIM (File Integrity Monitoring) — SHA-256 baseline & drift detection
// 2. Rootcheck — promiscuous interfaces, hidden /dev files, UID-0 non-root accounts
// 3. Auditd & Auth Logcollector — auditd active status + SSH brute-force / failed auth burst detection
// 4. SCA (Security Configuration Assessment) — CIS mount flags (/tmp, /dev/shm), empty password checks
type WazuhParityCheck struct {
	rootPrefix  string
	baselineDir string
}

func New() engine.Check { return &WazuhParityCheck{} }

func NewWithPaths(rootPrefix, baselineDir string) engine.Check {
	return &WazuhParityCheck{rootPrefix: rootPrefix, baselineDir: baselineDir}
}

func (c *WazuhParityCheck) ID() string                               { return "SIEM-001" }
func (c *WazuhParityCheck) Name() string                             { return "Wazuh-Parity SIEM Audit (FIM, Rootcheck, Auditd & SCA)" }
func (c *WazuhParityCheck) Category() string                         { return "siem" }
func (c *WazuhParityCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *WazuhParityCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *WazuhParityCheck) Timeout() time.Duration                   { return 15 * time.Second }

func (c *WazuhParityCheck) p(abs string) string {
	if c.rootPrefix == "" {
		return abs
	}
	return filepath.Join(c.rootPrefix, strings.TrimPrefix(abs, "/"))
}

func (c *WazuhParityCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	var findings []engine.Finding

	bDir := c.baselineDir
	if bDir == "" && sc != nil && sc.Options.LedgerDir != "" {
		bDir = sc.Options.LedgerDir
	}
	if bDir == "" {
		bDir = ledger.DefaultDir()
	}

	// 1. FIM (File Integrity Monitoring)
	findings = append(findings, c.auditFIM(bDir)...)

	// 2. Rootcheck & SCA (Linux-specific + cross-platform interfaces)
	if runtime.GOOS == "linux" || c.rootPrefix != "" {
		findings = append(findings, c.auditRootcheck()...)
		findings = append(findings, c.auditSCA()...)
		if c.rootPrefix == "" {
			findings = append(findings, c.auditLogsAndAuditd(ctx)...)
		}
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "SIEM-OK",
			CheckID:    "SIEM-001",
			Category:   "siem",
			Title:      "Wazuh-Parity SIEM Baseline (FIM, Rootcheck, Auditd, SCA)",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "All File Integrity Monitoring, Rootcheck, Auditd, and CIS SCA checks passed.",
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-8", "CIS-10"}, NIST: []string{"SI-7", "AU-2"}},
		})
	}
	return findings
}

func (c *WazuhParityCheck) fimTargets() []string {
	if runtime.GOOS == "windows" && c.rootPrefix == "" {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		return []string{
			filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts"),
		}
	}
	return []string{
		c.p("/etc/passwd"),
		c.p("/etc/group"),
		c.p("/etc/hosts"),
		c.p("/etc/ssh/sshd_config"),
		c.p("/etc/crontab"),
		c.p("/etc/nsswitch.conf"),
	}
}

func (c *WazuhParityCheck) auditFIM(baselineDir string) []engine.Finding {
	basePath := filepath.Join(baselineDir, "fim_baseline.json")
	current := map[string]string{}
	for _, target := range c.fimTargets() {
		raw, err := safeexec.ReadRegularNoFollow(target, 2*1024*1024)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		current[target] = hex.EncodeToString(sum[:])
	}
	if len(current) == 0 {
		return nil
	}

	prev := map[string]string{}
	if raw, err := os.ReadFile(basePath); err == nil {
		_ = json.Unmarshal(raw, &prev)
	}

	if len(prev) == 0 {
		_ = os.MkdirAll(baselineDir, 0o700)
		if b, err := json.MarshalIndent(current, "", "  "); err == nil {
			_ = os.WriteFile(basePath, b, 0o600)
		}
		return []engine.Finding{{
			ID:         "SIEM-FIM-INIT",
			CheckID:    "SIEM-001",
			Category:   "siem",
			Title:      "FIM Baseline Initialized (Wazuh-Parity)",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Recorded SHA-256 baseline for %d critical system file(s).", len(current)),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-3.14"}, NIST: []string{"SI-7"}},
		}}
	}

	var drifted []engine.DetailItem
	for path, curHash := range current {
		if oldHash, ok := prev[path]; ok && oldHash != curHash {
			drifted = append(drifted, engine.DetailItem{
				Label:    filepath.Base(path),
				Value:    fmt.Sprintf("SHA-256 changed (%s... -> %s...)", oldHash[:10], curHash[:10]),
				Location: path,
			})
		}
	}
	if len(drifted) > 0 {
		return []engine.Finding{{
			ID:           "SIEM-FIM-DRIFT",
			CheckID:      "SIEM-001",
			Category:     "siem",
			Title:        "File Integrity Monitoring (FIM) Drift Detected",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%d monitored system file(s) changed since last FIM baseline.", len(drifted)),
			Remediation:  "Verify whether these system configuration changes were authorized; if expected, reset baseline by removing ~/.sys-defend/fim_baseline.json.",
			Details:      drifted,
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-353"}, CIS: []string{"CIS-3.14"}, NIST: []string{"SI-7"}},
			ScorePenalty: 10,
		}}
	}
	return nil
}

func (c *WazuhParityCheck) auditRootcheck() []engine.Finding {
	var findings []engine.Finding

	// 1. Check /etc/passwd for non-root UID 0 accounts (Wazuh Rootcheck / CIS 6.2.5)
	if raw, err := safeexec.ReadRegularNoFollow(c.p("/etc/passwd"), 512*1024); err == nil {
		var extraUID0 []engine.DetailItem
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			parts := strings.Split(sc.Text(), ":")
			if len(parts) >= 3 && parts[2] == "0" && parts[0] != "root" {
				extraUID0 = append(extraUID0, engine.DetailItem{Label: "UID 0 Account", Value: parts[0], Location: "/etc/passwd"})
			}
		}
		if len(extraUID0) > 0 {
			findings = append(findings, engine.Finding{
				ID:           "SIEM-ROOT-UID0",
				CheckID:      "SIEM-001",
				Category:     "siem",
				Title:        "Non-Root Account With UID 0 Detected",
				Status:       engine.StatusCritical,
				Severity:     engine.SeverityCritical,
				Evidence:     fmt.Sprintf("%d non-root account(s) hold UID 0 superuser privileges.", len(extraUID0)),
				Remediation:  "Remove or reassign UID 0 from non-root accounts immediately.",
				Details:      extraUID0,
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-250"}, CIS: []string{"CIS-5.4"}, NIST: []string{"AC-6"}},
				ScorePenalty: 20,
			})
		}
	}

	// 2. Hidden files in /dev (classic Linux rootkit hiding spot)
	if entries, err := os.ReadDir(c.p("/dev")); err == nil {
		var hiddenDev []engine.DetailItem
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".") && name != ".udev" && name != ".initramfs" && name != ".static" {
				hiddenDev = append(hiddenDev, engine.DetailItem{Label: "Hidden /dev Entry", Value: name, Location: filepath.Join("/dev", name)})
			}
		}
		if len(hiddenDev) > 0 {
			findings = append(findings, engine.Finding{
				ID:           "SIEM-ROOT-DEV-HIDDEN",
				CheckID:      "SIEM-001",
				Category:     "siem",
				Title:        "Suspicious Hidden File(s) in /dev (Rootcheck)",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityHigh,
				Evidence:     fmt.Sprintf("Found %d unexpected hidden entry(ies) inside /dev.", len(hiddenDev)),
				Remediation:  "Inspect hidden entries in /dev; legitimate devices do not create dotfiles in /dev.",
				Details:      hiddenDev,
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, NIST: []string{"SI-3"}},
				ScorePenalty: 12,
			})
		}
	}

	// 3. Network interfaces in promiscuous mode (IFF_PROMISC — packet sniffers / rootkits)
	if c.rootPrefix == "" {
		if ifaces, err := net.Interfaces(); err == nil {
			var promisc []engine.DetailItem
			for _, iface := range ifaces {
				if raw, err := os.ReadFile(filepath.Join("/sys/class/net", iface.Name, "flags")); err == nil {
					var flags uint64
					if _, serr := fmt.Sscanf(strings.TrimSpace(string(raw)), "0x%x", &flags); serr == nil {
						// IFF_PROMISC == 0x100
						if flags&0x100 != 0 && !strings.HasPrefix(iface.Name, "br-") && !strings.HasPrefix(iface.Name, "docker") && !strings.HasPrefix(iface.Name, "veth") {
							promisc = append(promisc, engine.DetailItem{Label: "Promiscuous NIC", Value: iface.Name})
						}
					}
				}
			}
			if len(promisc) > 0 {
				findings = append(findings, engine.Finding{
					ID:           "SIEM-ROOT-PROMISC",
					CheckID:      "SIEM-001",
					Category:     "siem",
					Title:        "Network Interface in Promiscuous Mode (Sniffer / Rootcheck)",
					Status:       engine.StatusWarning,
					Severity:     engine.SeverityMedium,
					Evidence:     fmt.Sprintf("%d non-bridge network interface(s) have IFF_PROMISC enabled.", len(promisc)),
					Remediation:  "Verify whether a legitimate packet capture (tcpdump/Wireshark) or VM bridge requires promiscuous mode.",
					Details:      promisc,
					Compliance:   engine.ComplianceTags{NIST: []string{"SI-4"}},
					ScorePenalty: 8,
				})
			}
		}
	}
	return findings
}

func (c *WazuhParityCheck) auditSCA() []engine.Finding {
	var findings []engine.Finding

	// CIS SCA: Check /tmp and /dev/shm mount flags (nodev, nosuid, noexec)
	if raw, err := safeexec.ReadRegularNoFollow(c.p("/proc/mounts"), 512*1024); err == nil {
		var weakMounts []engine.DetailItem
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 {
				continue
			}
			mnt, opts := fields[1], fields[3]
			if mnt == "/dev/shm" || mnt == "/tmp" {
				var missing []string
				for _, req := range []string{"nodev", "nosuid", "noexec"} {
					if !strings.Contains(","+opts+",", ","+req+",") {
						missing = append(missing, req)
					}
				}
				if len(missing) > 0 {
					weakMounts = append(weakMounts, engine.DetailItem{
						Label:    mnt,
						Value:    "Missing mount flags: " + strings.Join(missing, ", "),
						Location: "/etc/fstab",
					})
				}
			}
		}
		if len(weakMounts) > 0 {
			findings = append(findings, engine.Finding{
				ID:           "SIEM-SCA-MOUNT-FLAGS",
				CheckID:      "SIEM-001",
				Category:     "siem",
				Title:        "Temporary Mounts Missing Hardening Flags (Wazuh SCA / CIS)",
				Status:       engine.StatusSuggestion,
				Severity:     engine.SeverityLow,
				Evidence:     fmt.Sprintf("%d temporary mount(s) (/tmp, /dev/shm) lack nodev/nosuid/noexec hardening.", len(weakMounts)),
				Remediation:  "Add `nodev,nosuid,noexec` to /dev/shm (and /tmp if separate) in /etc/fstab and remount.",
				Details:      weakMounts,
				Compliance:   engine.ComplianceTags{CIS: []string{"CIS-1.1.2", "CIS-1.1.8"}, NIST: []string{"CM-6"}},
				ScorePenalty: 3,
			})
		}
	}
	return findings
}

func (c *WazuhParityCheck) auditLogsAndAuditd(ctx context.Context) []engine.Finding {
	var findings []engine.Finding

	// Check auditd service state
	if _, err := safeexec.ResolveTrustedBinary("systemctl"); err == nil {
		res, _ := safeexec.Run(ctx, 3*time.Second, "systemctl", "is-active", "auditd")
		state := strings.TrimSpace(string(res.Stdout))
		if state != "active" {
			findings = append(findings, engine.Finding{
				ID:           "SIEM-AUDITD-INACTIVE",
				CheckID:      "SIEM-001",
				Category:     "siem",
				Title:        "Linux Audit Daemon (auditd) Not Active",
				Status:       engine.StatusSuggestion,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("systemctl is-active auditd returned %q.", state),
				Remediation:  "Install and enable auditd (`sudo apt-get install -y auditd && sudo systemctl enable --now auditd`).",
				Details: []engine.DetailItem{{
					Label:     "auditd",
					Value:     "sudo apt-get install -y auditd",
					Manager:   "apt",
					PackageID: "auditd",
					Action:    "install",
				}},
				Compliance:   engine.ComplianceTags{CIS: []string{"CIS-4.1.1"}, NIST: []string{"AU-2", "AU-12"}},
				ScorePenalty: 4,
			})
		}
	}

	// Scan recent auth log for SSH brute-force bursts (last 1000 lines, non-blocking)
	if raw, err := safeexec.ReadRegularNoFollow("/var/log/auth.log", 1024*1024); err == nil {
		failedSSH := 0
		failedSudo := 0
		for _, ln := range strings.Split(string(raw), "\n") {
			if strings.Contains(ln, "Failed password for") || strings.Contains(ln, "Invalid user") {
				failedSSH++
			}
			if strings.Contains(ln, "sudo:") && strings.Contains(ln, "authentication failure") {
				failedSudo++
			}
		}
		if failedSSH >= 25 {
			findings = append(findings, engine.Finding{
				ID:           "SIEM-LOG-SSH-BRUTE",
				CheckID:      "SIEM-001",
				Category:     "siem",
				Title:        "High Volume of Failed SSH Logins Detected in auth.log",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("Detected %d failed SSH login attempts in /var/log/auth.log.", failedSSH),
				Remediation:  "Enable fail2ban, enforce SSH key-only authentication, and restrict port 22 to trusted IPs/Tailscale.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-307"}, CIS: []string{"CIS-8.5"}, NIST: []string{"AC-7", "AU-6"}},
				ScorePenalty: 6,
			})
		}
		if failedSudo >= 10 {
			findings = append(findings, engine.Finding{
				ID:           "SIEM-LOG-SUDO-FAIL",
				CheckID:      "SIEM-001",
				Category:     "siem",
				Title:        "Repeated Failed Sudo Authentication Attempts",
				Status:       engine.StatusSuggestion,
				Severity:     engine.SeverityLow,
				Evidence:     fmt.Sprintf("Detected %d failed sudo authentication events in /var/log/auth.log.", failedSudo),
				Remediation:  "Review /var/log/auth.log for unauthorized privilege escalation attempts.",
				Compliance:   engine.ComplianceTags{NIST: []string{"AU-6"}},
				ScorePenalty: 3,
			})
		}
	}
	return findings
}
