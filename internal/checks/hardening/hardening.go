package hardening

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

type HardeningCheck struct {
	rootPrefix string // optional DI seam for unit tests (defaults to "")
}

func New() engine.Check { return &HardeningCheck{} }

func NewWithRoot(root string) engine.Check {
	return &HardeningCheck{rootPrefix: root}
}

func (c *HardeningCheck) ID() string                               { return "HARD-001" }
func (c *HardeningCheck) Name() string                             { return "Lynis-Parity Host Hardening, Auth, Services & Upgrades Audit" }
func (c *HardeningCheck) Category() string                         { return "hardening" }
func (c *HardeningCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *HardeningCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *HardeningCheck) Timeout() time.Duration                   { return 12 * time.Second }

func (c *HardeningCheck) p(abs string) string {
	if c.rootPrefix == "" {
		return abs
	}
	return filepath.Join(c.rootPrefix, strings.TrimPrefix(abs, "/"))
}

func (c *HardeningCheck) Run(_ context.Context, sc *engine.ScanContext) []engine.Finding {
	if runtime.GOOS != "linux" && c.rootPrefix == "" {
		return []engine.Finding{{
			ID:         "HARD-WIN-BASE",
			CheckID:    "HARD-001",
			Category:   "hardening",
			Title:      "Host Hardening Baseline (Windows)",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "Windows core hardening controls are evaluated by EXP-001 and FW-001.",
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-18"}, NIST: []string{"CM-6"}},
		}}
	}

	hf, _ := sc.Facts.(*facts.HostFacts)
	var findings []engine.Finding

	// 1. SSH Hardening (Lynis SSH-7408)
	findings = append(findings, c.auditSSHHardening()...)

	// 2. Redis Security (Lynis DBS-1884, DBS-1886)
	findings = append(findings, c.auditRedis()...)

	// 3. Auth & Login Defs (Lynis AUTH-9230, AUTH-9286, AUTH-9328)
	findings = append(findings, c.auditLoginDefs()...)

	// 4. Home Directory Permissions (Lynis HOME-9304)
	findings = append(findings, c.auditHomeDirs()...)

	// 5. Kernel Network Protocols Blacklisting (Lynis NETW-3200)
	findings = append(findings, c.auditKernelNetProtocols()...)

	// 6. Boot / GRUB Password (Lynis BOOT-5122)
	findings = append(findings, c.auditGrubPassword()...)

	// 7. Filesystem Partitioning (Lynis FILE-6310)
	findings = append(findings, c.auditPartitions()...)

	// 8. Legal Banners (Lynis BANN-7126, BANN-7130)
	findings = append(findings, c.auditBanners()...)

	// 9. Security Tooling, Accounting & File Integrity (Lynis DEB-0280/0810/0811/0880, PKGS-7370/7394, ACCT-9622/9628, FINT-4350)
	findings = append(findings, c.auditSecurityPackages(hf)...)

	// 10. Residual Removed Packages (Lynis PKGS-7346)
	findings = append(findings, c.auditResidualDpkg()...)

	// 11. CUPS & Apache Webserver Hardening (Lynis PRNT-2307, HTTP-6640/6643)
	findings = append(findings, c.auditServices(hf)...)

	// 12. Compiler Permissions (Lynis HRDN-7222)
	findings = append(findings, c.auditCompilers()...)

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "HARD-OK",
			CheckID:    "HARD-001",
			Category:   "hardening",
			Title:      "Lynis-Parity Host Hardening Controls",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "All Lynis-parity SSH, Redis, Auth, Kernel, Boot, Banner, Integrity, and Service hardening controls passed.",
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-1", "CIS-5"}, NIST: []string{"CM-6"}},
		})
	}
	return findings
}

func (c *HardeningCheck) auditSSHHardening() []engine.Finding {
	mainPath := c.p("/etc/ssh/sshd_config")
	if _, err := os.Stat(mainPath); err != nil {
		return nil
	}
	files := []string{}
	if entries, err := os.ReadDir(c.p("/etc/ssh/sshd_config.d")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".conf") {
				files = append(files, filepath.Join(c.p("/etc/ssh/sshd_config.d"), e.Name()))
			}
		}
	}
	files = append(files, mainPath)

	directives := map[string]string{}
	for _, fp := range files {
		raw, err := os.ReadFile(fp)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = line[:idx]
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			k := strings.ToLower(fields[0])
			if _, exists := directives[k]; !exists {
				directives[k] = strings.ToLower(fields[1])
			}
		}
	}

	var gaps []string
	checkNo := func(key, label string) {
		if v, ok := directives[key]; !ok || v != "no" {
			gaps = append(gaps, label+" (set to no)")
		}
	}
	checkNo("allowtcpforwarding", "AllowTcpForwarding")
	checkNo("allowagentforwarding", "AllowAgentForwarding")
	checkNo("x11forwarding", "X11Forwarding")
	checkNo("tcpkeepalive", "TCPKeepAlive")

	if v, err := strconv.Atoi(directives["maxauthtries"]); err != nil || v > 3 {
		gaps = append(gaps, "MaxAuthTries (<=3)")
	}
	if v, err := strconv.Atoi(directives["maxsessions"]); err != nil || v > 2 {
		gaps = append(gaps, "MaxSessions (<=2)")
	}
	if v, err := strconv.Atoi(directives["clientalivecountmax"]); err != nil || v > 2 {
		gaps = append(gaps, "ClientAliveCountMax (<=2)")
	}
	if directives["loglevel"] != "verbose" {
		gaps = append(gaps, "LogLevel (VERBOSE)")
	}

	if len(gaps) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:           "HARD-SSH-7408",
		CheckID:      "HARD-001",
		Category:     "hardening",
		Title:        "Harden OpenSSH Daemon Configuration (SSH-7408)",
		Status:       engine.StatusSuggestion,
		Severity:     engine.SeverityMedium,
		Evidence:     fmt.Sprintf("%d SSH hardening directive(s) at permissive/default values: %s", len(gaps), strings.Join(gaps, ", ")),
		Remediation:  "Add hardened drop-in `/etc/ssh/sshd_config.d/99-hardening.conf` setting AllowTcpForwarding no, AllowAgentForwarding no, X11Forwarding no, TCPKeepAlive no, MaxAuthTries 3, MaxSessions 2, ClientAliveCountMax 2, LogLevel VERBOSE.",
		Compliance:   engine.ComplianceTags{CIS: []string{"CIS-5.2"}, NIST: []string{"AC-17", "CM-6"}},
		ScorePenalty: 3,
	}}
}

func (c *HardeningCheck) auditRedis() []engine.Finding {
	cfgPath := c.p("/etc/redis/redis.conf")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil
	}
	hasPass := false
	hasRenameConfig := false
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "requirepass ") {
			hasPass = true
		}
		if strings.HasPrefix(low, "rename-command config") {
			hasRenameConfig = true
		}
	}
	var findings []engine.Finding
	if !hasPass {
		findings = append(findings, engine.Finding{
			ID:           "HARD-DBS-1884",
			CheckID:      "HARD-001",
			Category:     "hardening",
			Title:        "Redis Missing requirepass Authentication (DBS-1884)",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityMedium,
			Evidence:     "/etc/redis/redis.conf does not configure `requirepass`.",
			Remediation:  "Set a strong `requirepass` (or Redis ACL user) in `/etc/redis/redis.conf` and restart redis-server.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-306"}, NIST: []string{"IA-2"}},
			ScorePenalty: 3,
		})
	}
	if !hasRenameConfig {
		findings = append(findings, engine.Finding{
			ID:           "HARD-DBS-1886",
			CheckID:      "HARD-001",
			Category:     "hardening",
			Title:        "Redis CONFIG Command Not Renamed/Disabled (DBS-1886)",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     "/etc/redis/redis.conf does not set `rename-command CONFIG`.",
			Remediation:  "Add `rename-command CONFIG \"\"` in `/etc/redis/redis.conf` to prevent runtime config abuse.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, NIST: []string{"CM-7"}},
			ScorePenalty: 2,
		})
	}
	return findings
}

func (c *HardeningCheck) auditLoginDefs() []engine.Finding {
	raw, err := os.ReadFile(c.p("/etc/login.defs"))
	if err != nil {
		return nil
	}
	vals := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) >= 2 {
			vals[strings.ToUpper(fields[0])] = fields[1]
		}
	}

	var gaps []string
	if vals["SHA_CRYPT_MIN_ROUNDS"] == "" && vals["SHA_CRYPT_MAX_ROUNDS"] == "" {
		gaps = append(gaps, "SHA_CRYPT_MIN_ROUNDS (AUTH-9230)")
	}
	if v, err := strconv.Atoi(vals["PASS_MIN_DAYS"]); err != nil || v <= 0 {
		gaps = append(gaps, "PASS_MIN_DAYS (AUTH-9286)")
	}
	if v, err := strconv.Atoi(vals["PASS_MAX_DAYS"]); err != nil || v <= 0 || v >= 99999 {
		gaps = append(gaps, "PASS_MAX_DAYS (AUTH-9286)")
	}
	if umask := vals["UMASK"]; umask == "" || umask == "022" || umask == "002" {
		gaps = append(gaps, "UMASK=027 (AUTH-9328)")
	}
	if len(gaps) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:           "HARD-AUTH-DEFS",
		CheckID:      "HARD-001",
		Category:     "hardening",
		Title:        "Harden /etc/login.defs Password Policy & Default Umask",
		Status:       engine.StatusSuggestion,
		Severity:     engine.SeverityLow,
		Evidence:     fmt.Sprintf("Weak or unset /etc/login.defs parameters: %s", strings.Join(gaps, ", ")),
		Remediation:  "Configure SHA_CRYPT_MIN_ROUNDS, PASS_MIN_DAYS >= 1, PASS_MAX_DAYS <= 365, and UMASK 027 in `/etc/login.defs`.",
		Compliance:   engine.ComplianceTags{CIS: []string{"CIS-5.4"}, NIST: []string{"IA-5", "AC-6"}},
		ScorePenalty: 2,
	}}
}

func (c *HardeningCheck) auditHomeDirs() []engine.Finding {
	entries, err := os.ReadDir(c.p("/home"))
	if err != nil {
		return nil
	}
	var loose []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().Perm()&0o027 != 0 {
			loose = append(loose, fmt.Sprintf("/home/%s (%04o)", e.Name(), info.Mode().Perm()))
		}
	}
	if len(loose) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:           "HARD-HOME-9304",
		CheckID:      "HARD-001",
		Category:     "hardening",
		Title:        "Home Directory Permissions Too Permissive (HOME-9304)",
		Status:       engine.StatusSuggestion,
		Severity:     engine.SeverityLow,
		Evidence:     fmt.Sprintf("Home dir(s) readable/writable beyond 0750: %s", safeexec.SummarizeList(loose, 5)),
		Remediation:  "Tighten user home directory permissions via `chmod 750 /home/<user>` (or `0700`).",
		Compliance:   engine.ComplianceTags{CWE: []string{"CWE-732"}, CIS: []string{"CIS-6.2.7"}, NIST: []string{"AC-3"}},
		ScorePenalty: 2,
	}}
}

func (c *HardeningCheck) auditKernelNetProtocols() []engine.Finding {
	protos := []string{"dccp", "sctp", "rds", "tipc"}
	disabled := map[string]bool{}
	if entries, err := os.ReadDir(c.p("/etc/modprobe.d")); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(c.p("/etc/modprobe.d"), e.Name()))
			if err != nil {
				continue
			}
			low := strings.ToLower(string(raw))
			for _, pr := range protos {
				if strings.Contains(low, "install "+pr+" /bin/true") ||
					strings.Contains(low, "install "+pr+" /bin/false") ||
					strings.Contains(low, "blacklist "+pr) {
					disabled[pr] = true
				}
			}
		}
	}
	var unblocked []string
	for _, pr := range protos {
		if !disabled[pr] {
			unblocked = append(unblocked, pr)
		}
	}
	if len(unblocked) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:           "HARD-NETW-3200",
		CheckID:      "HARD-001",
		Category:     "hardening",
		Title:        "Unused Kernel Network Protocols Not Blacklisted (NETW-3200)",
		Status:       engine.StatusSuggestion,
		Severity:     engine.SeverityLow,
		Evidence:     fmt.Sprintf("Uncommon kernel protocols not blacklisted in /etc/modprobe.d/: %s", strings.Join(unblocked, ", ")),
		Remediation:  "Blacklist unused protocols (`install <proto> /bin/true` + `blacklist <proto>`) in `/etc/modprobe.d/disable-net-protos.conf`.",
		Compliance:   engine.ComplianceTags{CIS: []string{"CIS-3.4"}, NIST: []string{"CM-7"}},
		ScorePenalty: 1,
	}}
}

func (c *HardeningCheck) auditGrubPassword() []engine.Finding {
	cfgPath := c.p("/boot/grub/grub.cfg")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil
	}
	if strings.Contains(string(raw), "password_pbkdf2") {
		return nil
	}
	return []engine.Finding{{
		ID:           "HARD-BOOT-5122",
		CheckID:      "HARD-001",
		Category:     "hardening",
		Title:        "GRUB Bootloader Password Not Configured (BOOT-5122)",
		Status:       engine.StatusSuggestion,
		Severity:     engine.SeverityLow,
		Evidence:     "/boot/grub/grub.cfg does not contain `password_pbkdf2`.",
		Remediation:  "Generate a PBKDF2 hash with `grub-mkpasswd-pbkdf2`, add superusers to `/etc/grub.d/40_custom`, and run `update-grub`.",
		Compliance:   engine.ComplianceTags{CIS: []string{"CIS-1.4.2"}, NIST: []string{"IA-2"}},
		ScorePenalty: 1,
	}}
}

func (c *HardeningCheck) auditPartitions() []engine.Finding {
	f, err := os.Open(c.p("/proc/mounts"))
	if err != nil {
		return nil
	}
	defer f.Close()
	mounts := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 {
			mounts[fields[1]] = true
		}
	}
	var missing []string
	if !mounts["/home"] {
		missing = append(missing, "/home")
	}
	if !mounts["/var"] {
		missing = append(missing, "/var")
	}
	if len(missing) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:          "HARD-FILE-6310",
		CheckID:     "HARD-001",
		Category:    "hardening",
		Title:       "Separate Partitions Recommended for /home and /var (FILE-6310)",
		Status:      engine.StatusSuggestion,
		Severity:    engine.SeverityLow,
		Evidence:    fmt.Sprintf("Mount point(s) share root filesystem: %s", strings.Join(missing, ", ")),
		Remediation: "Place /home and /var on separate partitions/LVM volumes to isolate disk exhaustion and apply nodev/nosuid mount options.",
		Compliance:  engine.ComplianceTags{CIS: []string{"CIS-1.1"}, NIST: []string{"SC-32"}},
	}}
}

func (c *HardeningCheck) auditBanners() []engine.Finding {
	var missing []string
	for _, bpath := range []string{"/etc/issue", "/etc/issue.net"} {
		raw, err := os.ReadFile(c.p(bpath))
		if err != nil {
			missing = append(missing, bpath)
			continue
		}
		low := strings.ToLower(string(raw))
		if !strings.Contains(low, "authorized") && !strings.Contains(low, "prohibited") && !strings.Contains(low, "warning") && !strings.Contains(low, "legal") {
			missing = append(missing, bpath)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:          "HARD-BANN-7126",
		CheckID:     "HARD-001",
		Category:    "hardening",
		Title:       "Legal Warning Banner Missing in /etc/issue or /etc/issue.net",
		Status:      engine.StatusSuggestion,
		Severity:    engine.SeverityLow,
		Evidence:    fmt.Sprintf("No authorized-use warning banner detected in: %s", strings.Join(missing, ", ")),
		Remediation: "Add an authorized-use legal warning banner to `/etc/issue` and `/etc/issue.net`.",
		Compliance:  engine.ComplianceTags{CIS: []string{"CIS-1.7"}, NIST: []string{"AC-8"}},
	}}
}

func (c *HardeningCheck) auditSecurityPackages(hf *facts.HostFacts) []engine.Finding {
	if hf == nil || len(hf.Packages) == 0 {
		return nil
	}
	installed := map[string]bool{}
	for _, p := range hf.Packages {
		installed[strings.ToLower(p.Name)] = true
	}

	var findings []engine.Finding
	var missingTools []string
	recommended := []struct {
		pkg  string
		desc string
	}{
		{"fail2ban", "fail2ban (brute-force ban, DEB-0880)"},
		{"auditd", "auditd (kernel audit logging, ACCT-9628)"},
		{"aide", "AIDE (file integrity monitor, FINT-4350)"},
		{"libpam-tmpdir", "libpam-tmpdir (per-user PAM $TMPDIR, DEB-0280)"},
		{"debsums", "debsums (package hash verification, PKGS-7370)"},
		{"apt-listbugs", "apt-listbugs (APT bug warnings, DEB-0810)"},
		{"apt-listchanges", "apt-listchanges (APT changelogs, DEB-0811)"},
		{"acct", "acct (process accounting, ACCT-9622)"},
	}
	for _, r := range recommended {
		if r.pkg == "aide" && (installed["aide"] || installed["aide-common"] || installed["tripwire"] || installed["samhain"]) {
			continue
		}
		if !installed[r.pkg] {
			missingTools = append(missingTools, r.desc)
		}
	}
	if len(missingTools) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "HARD-PKG-TOOLS",
			CheckID:      "HARD-001",
			Category:     "hardening",
			Title:        "Recommended Linux Security & Integrity Packages Missing",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("%d recommended hardening tool(s) not installed: %s", len(missingTools), strings.Join(missingTools, "; ")),
			Remediation:  "Install prioritized hardening tools: `sudo apt install fail2ban auditd aide libpam-tmpdir debsums apt-listbugs apt-listchanges acct`.",
			Compliance:   engine.ComplianceTags{CIS: []string{"CIS-4.1", "CIS-6.3"}, NIST: []string{"AU-2", "SI-7"}},
			ScorePenalty: 2,
		})
	}
	return findings
}

func (c *HardeningCheck) auditResidualDpkg() []engine.Finding {
	f, err := os.Open(c.p("/var/lib/dpkg/status"))
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	residual := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Status: ") && strings.Contains(line, "config-files") {
			residual++
		}
	}
	if residual == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:          "HARD-PKGS-7346",
		CheckID:     "HARD-001",
		Category:    "hardening",
		Title:       "Purge Removed Packages with Residual Configs (PKGS-7346)",
		Status:      engine.StatusSuggestion,
		Severity:    engine.SeverityLow,
		Evidence:    fmt.Sprintf("%d removed package(s) still have residual configuration files in dpkg.", residual),
		Remediation: "Purge residual configs via `dpkg -l | awk '/^rc/{print $2}' | xargs -r sudo dpkg --purge`.",
		Compliance:  engine.ComplianceTags{CIS: []string{"CIS-2"}, NIST: []string{"CM-7"}},
	}}
}

func (c *HardeningCheck) auditServices(hf *facts.HostFacts) []engine.Finding {
	var findings []engine.Finding

	// CUPS configuration permissions (PRNT-2307)
	if info, err := os.Stat(c.p("/etc/cups/cupsd.conf")); err == nil {
		if info.Mode().Perm()&0o007 != 0 {
			findings = append(findings, engine.Finding{
				ID:          "HARD-PRNT-2307",
				CheckID:     "HARD-001",
				Category:    "hardening",
				Title:       "CUPS Configuration Permissions Too Permissive (PRNT-2307)",
				Status:      engine.StatusSuggestion,
				Severity:    engine.SeverityLow,
				Evidence:    fmt.Sprintf("/etc/cups/cupsd.conf has mode %04o (world-readable).", info.Mode().Perm()),
				Remediation: "Restrict CUPS config via `sudo chmod 640 /etc/cups/cupsd.conf`.",
				Compliance:  engine.ComplianceTags{CWE: []string{"CWE-732"}, NIST: []string{"AC-3"}},
			})
		}
	}

	// Apache mod_evasive / modsecurity (HTTP-6640, HTTP-6643)
	if hf != nil {
		hasApache, hasEvasive, hasModSec := false, false, false
		for _, p := range hf.Packages {
			n := strings.ToLower(p.Name)
			if n == "apache2" || n == "httpd" {
				hasApache = true
			}
			if strings.Contains(n, "mod-evasive") || strings.Contains(n, "mod_evasive") {
				hasEvasive = true
			}
			if strings.Contains(n, "mod-security") || strings.Contains(n, "modsecurity") {
				hasModSec = true
			}
		}
		if hasApache && (!hasEvasive || !hasModSec) {
			var missing []string
			if !hasEvasive {
				missing = append(missing, "libapache2-mod-evasive (HTTP-6640)")
			}
			if !hasModSec {
				missing = append(missing, "libapache2-mod-security2 (HTTP-6643)")
			}
			findings = append(findings, engine.Finding{
				ID:          "HARD-HTTP-MODS",
				CheckID:     "HARD-001",
				Category:    "hardening",
				Title:       "Apache Webserver Missing DoS / WAF Modules (HTTP-6640/6643)",
				Status:      engine.StatusSuggestion,
				Severity:    engine.SeverityLow,
				Evidence:    fmt.Sprintf("Apache installed without: %s", strings.Join(missing, ", ")),
				Remediation: "Install `libapache2-mod-evasive` and `libapache2-mod-security2` (or migrate public endpoints behind a hardened reverse proxy/WAF).",
				Compliance:  engine.ComplianceTags{OWASP: []string{"A05:SecurityMisconfiguration"}, NIST: []string{"SC-5"}},
			})
		}
	}
	return findings
}

func (c *HardeningCheck) auditCompilers() []engine.Finding {
	var worldExec []string
	for _, bin := range []string{"/usr/bin/gcc", "/usr/bin/g++", "/usr/bin/clang", "/usr/bin/as"} {
		if info, err := os.Stat(c.p(bin)); err == nil && info.Mode().Perm()&0o001 != 0 {
			worldExec = append(worldExec, filepath.Base(bin))
		}
	}
	if len(worldExec) == 0 {
		return nil
	}
	return []engine.Finding{{
		ID:          "HARD-HRDN-7222",
		CheckID:     "HARD-001",
		Category:    "hardening",
		Title:       "System Compilers Accessible to All Non-Root Users (HRDN-7222)",
		Status:      engine.StatusSuggestion,
		Severity:    engine.SeverityLow,
		Evidence:    fmt.Sprintf("World-executable compiler(s): %s", strings.Join(worldExec, ", ")),
		Remediation: "On production servers, restrict compiler binaries to root/dev group (`chmod o-rx /usr/bin/gcc ...`).",
		Compliance:  engine.ComplianceTags{NIST: []string{"CM-7"}},
	}}
}
