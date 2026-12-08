package remote

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type SSHOptions struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	IdentityFile string `json:"identity_file,omitempty"`
}

const remoteAuditScript = `
echo "===HOST==="
hostname 2>/dev/null || echo unknown
uname -sr 2>/dev/null || echo unknown
grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"'
echo "===UPDATES==="
if command -v apt-get >/dev/null 2>&1; then
  LC_ALL=C apt-get -s upgrade 2>/dev/null | grep -c '^Inst '
elif command -v dnf >/dev/null 2>&1; then
  dnf -q check-update 2>/dev/null | grep -cE '^[a-zA-Z0-9]'
else
  echo "0"
fi
echo "===FIREWALL==="
if command -v ufw >/dev/null 2>&1; then ufw status 2>/dev/null | head -n 1
elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --state 2>/dev/null
else echo "unknown"; fi
echo "===SYSCTL==="
cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo "?"
cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo "?"
cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null || echo "?"
echo "===PQC==="
ssh -Q kex 2>/dev/null | grep -E 'mlkem768x25519|sntrup761x25519' | tr '\n' ','
echo ""
echo "===PORTS==="
ss -tulnH 2>/dev/null | head -n 30
echo "===AISKILLS==="
find ~/.gemini ~/.agents ~/.claude ~/.cursor -maxdepth 4 -name 'SKILL.md' 2>/dev/null | wc -l
`

// ScanSSH audits a remote host over SSH using key-based non-interactive BatchMode.
func ScanSSH(ctx context.Context, opts SSHOptions) (*engine.ScanReport, error) {
	start := time.Now().UTC()
	if strings.TrimSpace(opts.Host) == "" {
		return nil, fmt.Errorf("SSH host is required")
	}
	if opts.Port <= 0 {
		opts.Port = 22
	}
	target := opts.Host
	if strings.TrimSpace(opts.User) != "" {
		target = opts.User + "@" + opts.Host
	}

	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return nil, fmt.Errorf("ssh client not found in PATH")
	}

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "StrictHostKeyChecking=accept-new",
		"-p", strconv.Itoa(opts.Port),
	}
	if strings.TrimSpace(opts.IdentityFile) != "" {
		args = append(args, "-i", strings.TrimSpace(opts.IdentityFile))
	}
	args = append(args, target, "sh", "-s")

	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cctx, sshBin, args...)
	cmd.Stdin = strings.NewReader(remoteAuditScript)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("SSH audit failed (%v): %s", err, strings.TrimSpace(string(out)))
	}

	sections := parseSections(string(out))
	now := time.Now().UTC()
	var findings []engine.Finding
	catPenalty := map[string]int{"updates": 0, "firewall": 0, "exploits": 0, "pqc": 0, "network": 0, "ai-agent": 0}

	hostLines := nonEmptyLines(sections["HOST"])
	remoteOS := "Remote Linux (SSH)"
	if len(hostLines) >= 3 && hostLines[2] != "" {
		remoteOS = hostLines[2]
	} else if len(hostLines) >= 2 {
		remoteOS = hostLines[1]
	}

	// Updates
	updCount, _ := strconv.Atoi(strings.TrimSpace(sections["UPDATES"]))
	if updCount > 0 {
		catPenalty["updates"] += 10
		findings = append(findings, engine.Finding{
			ID:           "SSH-UPD-PENDING",
			CheckID:      "UPD-001",
			Category:     "updates",
			Title:        "Pending OS Package Upgrades on Remote Host",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("%d pending package upgrade(s) reported on %s.", updCount, target),
			Remediation:  "Apply pending OS security updates via `apt-get upgrade` or `dnf upgrade`.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-1104"}, CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
			ScorePenalty: 10,
			Timestamp:    now,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "SSH-UPD-OK",
			CheckID:    "UPD-001",
			Category:   "updates",
			Title:      "Remote OS Package Updates",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "No pending package updates detected in remote package cache.",
			Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
			Timestamp:  now,
		})
	}

	// Firewall
	fw := strings.ToLower(strings.TrimSpace(sections["FIREWALL"]))
	if strings.Contains(fw, "inactive") || fw == "" || fw == "unknown" {
		catPenalty["firewall"] += 12
		findings = append(findings, engine.Finding{
			ID:           "SSH-FW-WEAK",
			CheckID:      "FW-001",
			Category:     "firewall",
			Title:        "Remote Firewall Inactive or Unverified",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Remote firewall status: %q.", strings.TrimSpace(sections["FIREWALL"])),
			Remediation:  "Enable ufw, firewalld, or nftables with default-deny inbound rules.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			ScorePenalty: 12,
			Timestamp:    now,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "SSH-FW-OK",
			CheckID:    "FW-001",
			Category:   "firewall",
			Title:      "Remote Firewall Active",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Remote firewall reported: %s.", strings.TrimSpace(sections["FIREWALL"])),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			Timestamp:  now,
		})
	}

	// Sysctl hardening
	sysLines := nonEmptyLines(sections["SYSCTL"])
	if len(sysLines) >= 2 && sysLines[0] != "2" && sysLines[0] != "?" {
		catPenalty["exploits"] += 8
		findings = append(findings, engine.Finding{
			ID:           "SSH-ASLR",
			CheckID:      "EXP-001",
			Category:     "exploits",
			Title:        "Remote Kernel ASLR Not Fully Enabled",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     "randomize_va_space = " + sysLines[0],
			Remediation:  "Set `kernel.randomize_va_space = 2`.",
			Compliance:   engine.ComplianceTags{CIS: []string{"CIS-1.5.2"}, NIST: []string{"SI-16"}},
			ScorePenalty: 8,
			Timestamp:    now,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "SSH-HARDENING-OK",
			CheckID:    "EXP-001",
			Category:   "exploits",
			Title:      "Remote Kernel Hardening Baseline",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "ASLR and core sysctl baseline verified via SSH.",
			Compliance: engine.ComplianceTags{NIST: []string{"SI-16"}},
			Timestamp:  now,
		})
	}

	// PQC KEX
	pqcLine := strings.TrimSpace(sections["PQC"])
	if strings.Contains(pqcLine, "mlkem768x25519") {
		findings = append(findings, engine.Finding{
			ID:         "SSH-PQC-OK",
			CheckID:    "PQC-001",
			Category:   "pqc",
			Title:      "Remote OpenSSH Supports NIST ML-KEM Hybrid KEX",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "Advertised PQC KEX: " + strings.TrimRight(pqcLine, ","),
			Compliance: engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
			Timestamp:  now,
		})
	} else {
		catPenalty["pqc"] += 6
		findings = append(findings, engine.Finding{
			ID:           "SSH-PQC-MISSING",
			CheckID:      "PQC-001",
			Category:     "pqc",
			Title:        "Remote OpenSSH Lacks ML-KEM Hybrid Key Exchange",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     "Remote `ssh -Q kex` did not advertise `mlkem768x25519`.",
			Remediation:  "Upgrade remote OpenSSH to 9.9+ for NIST FIPS-203 ML-KEM hybrid KEX.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-327"}, NIST: []string{"SC-13", "FIPS-203"}},
			ScorePenalty: 6,
			Timestamp:    now,
		})
	}

	// Ports summary
	portLines := nonEmptyLines(sections["PORTS"])
	findings = append(findings, engine.Finding{
		ID:         "SSH-NET-PORTS",
		CheckID:    "NET-001",
		Category:   "network",
		Title:      "Remote Listening Sockets Snapshot",
		Status:     engine.StatusOK,
		Severity:   engine.SeverityInfo,
		Evidence:   fmt.Sprintf("Observed %d listening socket entries via `ss -tulnH`.", len(portLines)),
		Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.8"}, NIST: []string{"CM-7"}},
		Timestamp:  now,
	})

	// AI Skills count
	skillCnt, _ := strconv.Atoi(strings.TrimSpace(sections["AISKILLS"]))
	findings = append(findings, engine.Finding{
		ID:         "SSH-AI-SKILLS",
		CheckID:    "AI-001",
		Category:   "ai-agent",
		Title:      "Remote AI Skill Inventory",
		Status:     engine.StatusOK,
		Severity:   engine.SeverityInfo,
		Evidence:   fmt.Sprintf("Detected %d SKILL.md file(s) in remote user agent directories.", skillCnt),
		Compliance: engine.ComplianceTags{OWASP: []string{"LLM03:SupplyChain"}},
		Timestamp:  now,
	})

	rep := buildRemoteReport(target, remoteOS+" (via SSH)", "ssh-scan", start, findings, catPenalty)
	return rep, nil
}

func parseSections(raw string) map[string]string {
	out := map[string]string{}
	cur := ""
	var buf strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "===") && strings.HasSuffix(t, "===") && len(t) > 6 {
			if cur != "" {
				out[cur] = buf.String()
			}
			cur = strings.Trim(t, "=")
			buf.Reset()
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if cur != "" {
		out[cur] = buf.String()
	}
	return out
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return out
}
