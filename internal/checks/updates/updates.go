package updates

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type PendingUpdatesCheck struct{}

func New() engine.Check { return &PendingUpdatesCheck{} }

func (c *PendingUpdatesCheck) ID() string                               { return "UPD-001" }
func (c *PendingUpdatesCheck) Name() string                             { return "Pending Software & OS Updates" }
func (c *PendingUpdatesCheck) Category() string                         { return "updates" }
func (c *PendingUpdatesCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *PendingUpdatesCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *PendingUpdatesCheck) Timeout() time.Duration                   { return 20 * time.Second }

func (c *PendingUpdatesCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	if runtime.GOOS == "windows" {
		return runWindowsUpdates(ctx)
	}
	return runLinuxUpdates(ctx)
}

func runWindowsUpdates(ctx context.Context) []engine.Finding {
	var findings []engine.Finding
	if _, err := exec.LookPath("winget"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		out, err := exec.CommandContext(cctx, "winget", "upgrade", "--disable-interactivity", "--accept-source-agreements").Output()
		cancel()
		if err == nil {
			lines := strings.Split(string(out), "\n")
			pending := 0
			inTable := false
			var details []engine.DetailItem
			for _, l := range lines {
				trimmed := strings.TrimSpace(l)
				if strings.HasPrefix(trimmed, "---") {
					inTable = true
					continue
				}
				if inTable && trimmed != "" && !strings.Contains(strings.ToLower(trimmed), "upgrades available") && !strings.Contains(strings.ToLower(trimmed), "package(s) have version") {
					pending++
					if len(details) < 30 {
						fields := strings.Fields(trimmed)
						label := trimmed
						val := "upgrade available"
						if len(fields) >= 4 {
							label = fields[0]
							val = fmt.Sprintf("%s -> %s", fields[len(fields)-3], fields[len(fields)-2])
						}
						details = append(details, engine.DetailItem{
							Label: label,
							Value: val,
							Link:  "https://winget.run/search?query=" + strings.ReplaceAll(label, " ", "+"),
						})
					}
				}
			}
			if pending > 0 {
				sev := engine.SeverityMedium
				status := engine.StatusWarning
				penalty := 8
				if pending >= 10 {
					sev = engine.SeverityHigh
					penalty = 12
				}
				findings = append(findings, engine.Finding{
					ID:           "UPD-WIN-WINGET",
					CheckID:      "UPD-001",
					Category:     "updates",
					Title:        "Pending Third-Party Application Updates (winget)",
					Status:       status,
					Severity:     sev,
					Evidence:     fmt.Sprintf("%d package upgrade(s) available via winget.", pending),
					Remediation:  "Run `winget upgrade --all` or review individual updates with `winget upgrade`.",
					Details:      details,
					Compliance:   engine.ComplianceTags{CWE: []string{"CWE-1104"}, CIS: []string{"CIS-7.2"}, NIST: []string{"SI-2"}},
					ScorePenalty: penalty,
				})
			} else {
				findings = append(findings, engine.Finding{
					ID:         "UPD-WIN-WINGET",
					CheckID:    "UPD-001",
					Category:   "updates",
					Title:      "Third-Party Application Updates (winget)",
					Status:     engine.StatusOK,
					Severity:   engine.SeverityInfo,
					Evidence:   "No pending winget package upgrades detected.",
					Compliance: engine.ComplianceTags{CIS: []string{"CIS-7.2"}, NIST: []string{"SI-2"}},
				})
			}
		}
	}
	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "UPD-WIN-001",
			CheckID:    "UPD-001",
			Category:   "updates",
			Title:      "Pending Software Updates",
			Status:     engine.StatusSuggestion,
			Severity:   engine.SeverityLow,
			Evidence:   "winget not available or timed out; unable to enumerate pending third-party updates.",
			Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
		})
	}
	return findings
}

func runLinuxUpdates(ctx context.Context) []engine.Finding {
	var findings []engine.Finding

	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		findings = append(findings, engine.Finding{
			ID:           "UPD-LIN-REBOOT",
			CheckID:      "UPD-001",
			Category:     "updates",
			Title:        "System Reboot Required for Pending Kernel/OS Patches",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     "/var/run/reboot-required is present.",
			Remediation:  "Schedule a maintenance reboot to activate newly installed kernel/library security updates.",
			Compliance:   engine.ComplianceTags{CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
			ScorePenalty: 5,
		})
	}

	if _, err := exec.LookPath("apt-get"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.CommandContext(cctx, "apt-get", "-s", "upgrade")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		cancel()
		if err == nil {
			count := bytes.Count(out, []byte("\nInst "))
			if count > 0 {
				findings = append(findings, engine.Finding{
					ID:           "UPD-LIN-APT",
					CheckID:      "UPD-001",
					Category:     "updates",
					Title:        "Pending APT Package Upgrades",
					Status:       engine.StatusWarning,
					Severity:     engine.SeverityMedium,
					Evidence:     fmt.Sprintf("%d pending APT package upgrade(s) detected in local cache.", count),
					Remediation:  "Run `sudo apt-get update && sudo apt-get upgrade`.",
					Compliance:   engine.ComplianceTags{CWE: []string{"CWE-1104"}, CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
					ScorePenalty: 10,
				})
			} else {
				findings = append(findings, engine.Finding{
					ID:         "UPD-LIN-APT",
					CheckID:    "UPD-001",
					Category:   "updates",
					Title:      "APT Package Upgrades",
					Status:     engine.StatusOK,
					Severity:   engine.SeverityInfo,
					Evidence:   "No pending APT upgrades in local package index.",
					Compliance: engine.ComplianceTags{CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
				})
			}
			return findings
		}
	}

	if _, err := exec.LookPath("dnf"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, err := exec.CommandContext(cctx, "dnf", "-q", "check-update").Output()
		cancel()
		if err != nil && len(bytes.TrimSpace(out)) > 0 {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			findings = append(findings, engine.Finding{
				ID:           "UPD-LIN-DNF",
				CheckID:      "UPD-001",
				Category:     "updates",
				Title:        "Pending DNF Package Updates",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("%d pending DNF package update(s) detected.", len(lines)),
				Remediation:  "Run `sudo dnf upgrade`.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-1104"}, CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
				ScorePenalty: 10,
			})
			return findings
		}
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "UPD-LIN-001",
			CheckID:    "UPD-001",
			Category:   "updates",
			Title:      "Linux Package Updates",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "No pending package updates detected.",
			Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
		})
	}
	return findings
}
