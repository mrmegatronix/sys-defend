package software

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

type SoftwareUpgradesCheck struct{}

func New() engine.Check { return &SoftwareUpgradesCheck{} }

func (c *SoftwareUpgradesCheck) ID() string                               { return "SW-001" }
func (c *SoftwareUpgradesCheck) Name() string                             { return "Software Upgrades, Missing Common Tools & Firmware/Drivers" }
func (c *SoftwareUpgradesCheck) Category() string                         { return "software-upgrades" }
func (c *SoftwareUpgradesCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *SoftwareUpgradesCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *SoftwareUpgradesCheck) Timeout() time.Duration                   { return 12 * time.Second }

type baselineTool struct {
	Name       string
	Binaries   []string
	PkgMatch   []string
	InstallCmd string
	Manager    string
	PackageID  string
	URL        string
}

func (c *SoftwareUpgradesCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	hf, _ := sc.Facts.(*facts.HostFacts)
	var findings []engine.Finding

	findings = append(findings, checkMissingCommonSoftware(hf)...)
	findings = append(findings, checkFirmwareAndDrivers(ctx, hf)...)
	return findings
}

func checkMissingCommonSoftware(hf *facts.HostFacts) []engine.Finding {
	var baseline []baselineTool
	if runtime.GOOS == "windows" {
		baseline = []baselineTool{
			{Name: "PowerShell 7 (pwsh)", Binaries: []string{"pwsh"}, PkgMatch: []string{"powershell 7"}, InstallCmd: "winget install Microsoft.PowerShell", Manager: "winget", PackageID: "Microsoft.PowerShell", URL: "https://github.com/PowerShell/PowerShell/releases"},
			{Name: "Git", Binaries: []string{"git"}, PkgMatch: []string{"git"}, InstallCmd: "winget install Git.Git", Manager: "winget", PackageID: "Git.Git", URL: "https://git-scm.com/downloads"},
			{Name: "7-Zip", Binaries: []string{"7z"}, PkgMatch: []string{"7-zip"}, InstallCmd: "winget install 7zip.7zip", Manager: "winget", PackageID: "7zip.7zip", URL: "https://www.7-zip.org/"},
			{Name: "OpenSSH Client", Binaries: []string{"ssh"}, PkgMatch: []string{"openssh"}, InstallCmd: "Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0", URL: "https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse"},
			{Name: "GitHub CLI (gh)", Binaries: []string{"gh"}, PkgMatch: []string{"github cli"}, InstallCmd: "winget install GitHub.cli", Manager: "winget", PackageID: "GitHub.cli", URL: "https://cli.github.com/"},
			{Name: "Sysinternals Suite", Binaries: []string{"procexp64", "autorunsc", "sigcheck64"}, PkgMatch: []string{"sysinternals"}, InstallCmd: "winget install Microsoft.Sysinternals.Suite", Manager: "winget", PackageID: "Microsoft.Sysinternals.Suite", URL: "https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite"},
			{Name: "YARA-X (Optional Malware Sidecar)", Binaries: []string{"yr"}, PkgMatch: []string{"yara"}, InstallCmd: "winget install VirusTotal.YARA-X", Manager: "winget", PackageID: "VirusTotal.YARA-X", URL: "https://virustotal.github.io/yara-x/"},
		}
	} else {
		baseline = []baselineTool{
			{Name: "fwupd (LVFS Firmware Updater)", Binaries: []string{"fwupdmgr"}, PkgMatch: []string{"fwupd"}, InstallCmd: "sudo apt-get install -y fwupd", Manager: "apt", PackageID: "fwupd", URL: "https://fwupd.org/"},
			{Name: "fail2ban (Intrusion Prevention)", Binaries: []string{"fail2ban-client"}, PkgMatch: []string{"fail2ban"}, InstallCmd: "sudo apt-get install -y fail2ban", Manager: "apt", PackageID: "fail2ban", URL: "https://github.com/fail2ban/fail2ban"},
			{Name: "auditd (Linux Audit Framework)", Binaries: []string{"auditctl"}, PkgMatch: []string{"auditd"}, InstallCmd: "sudo apt-get install -y auditd", Manager: "apt", PackageID: "auditd", URL: "https://github.com/linux-audit/audit-userspace"},
			{Name: "unattended-upgrades", Binaries: []string{"unattended-upgrade"}, PkgMatch: []string{"unattended-upgrades"}, InstallCmd: "sudo apt-get install -y unattended-upgrades", Manager: "apt", PackageID: "unattended-upgrades", URL: "https://wiki.debian.org/UnattendedUpgrades"},
			{Name: "YARA-X (Optional Malware Sidecar)", Binaries: []string{"yr"}, PkgMatch: []string{"yara"}, InstallCmd: "cargo install yara-x-cli", Manager: "cargo", PackageID: "yara-x-cli", URL: "https://virustotal.github.io/yara-x/"},
		}
	}

	var missing []string
	var details []engine.DetailItem
	for _, t := range baseline {
		if isToolInstalled(t, hf) {
			continue
		}
		missing = append(missing, t.Name)
		action := ""
		if t.Manager != "" && t.PackageID != "" {
			action = "install"
		}
		details = append(details, engine.DetailItem{
			Label:     t.Name,
			Value:     t.InstallCmd,
			Link:      t.URL,
			Manager:   t.Manager,
			PackageID: t.PackageID,
			Action:    action,
		})
	}

	if len(missing) > 0 {
		return []engine.Finding{{
			ID:              "SW-MISSING-COMMON",
			CheckID:         "SW-001",
			Category:        "software-upgrades",
			Title:           "Missing Recommended Security & Utility Software",
			Status:          engine.StatusSuggestion,
			Severity:        engine.SeverityLow,
			Evidence:        fmt.Sprintf("%d recommended tool(s) not detected: %s", len(missing), strings.Join(missing, ", ")),
			Remediation:     "Install needed utilities using the package manager commands in the detailed item list.",
			BreakingRiskPct: 5,
			BreakingNote:    "Minimal risk: installing standalone CLI/security tools does not alter existing system services.",
			Details:         details,
			Compliance:      engine.ComplianceTags{CIS: []string{"CIS-2.1"}, NIST: []string{"CM-8", "SI-3"}},
			ScorePenalty:    2,
		}}
	}

	return []engine.Finding{{
		ID:         "SW-COMMON-OK",
		CheckID:    "SW-001",
		Category:   "software-upgrades",
		Title:      "Recommended Common Security & Utility Software Present",
		Status:     engine.StatusOK,
		Severity:   engine.SeverityInfo,
		Evidence:   fmt.Sprintf("All %d baseline security and utility tools are installed.", len(baseline)),
		Compliance: engine.ComplianceTags{NIST: []string{"CM-8"}},
	}}
}

func isToolInstalled(t baselineTool, hf *facts.HostFacts) bool {
	for _, bin := range t.Binaries {
		if _, err := exec.LookPath(bin); err == nil {
			return true
		}
	}
	if hf != nil {
		for _, pkg := range hf.Packages {
			low := strings.ToLower(pkg.Name)
			for _, m := range t.PkgMatch {
				if strings.Contains(low, strings.ToLower(m)) {
					return true
				}
			}
		}
	}
	return false
}
