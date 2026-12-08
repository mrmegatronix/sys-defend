package updates

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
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
		return runWindowsUpdates(ctx, sc.Options.AllowRefresh)
	}
	return runLinuxUpdates(ctx, sc.Options.AllowRefresh)
}

func runWindowsUpdates(ctx context.Context, allowRefresh bool) []engine.Finding {
	var findings []engine.Finding
	if _, err := safeexec.ResolveTrustedBinary("winget"); err == nil {
		if allowRefresh {
			_, _ = safeexec.Run(ctx, 10*time.Second, "winget", "source", "update", "--disable-interactivity")
		}
		res, err := safeexec.Run(ctx, 12*time.Second, "winget", "upgrade", "--disable-interactivity", "--accept-source-agreements")
		if err == nil {
			pending := parseWingetUpgradeCount(res.Stdout)
			details := parseWingetUpgradeDetails(res.Stdout)
			if pending > 0 {
				sev := engine.SeverityMedium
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
					Status:       engine.StatusWarning,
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

func parseWingetUpgradeCount(out []byte) int {
	lines := strings.Split(string(out), "\n")
	pending := 0
	inTable := false
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "---") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		if trimmed == "" {
			inTable = false
			continue
		}
		low := strings.ToLower(trimmed)
		if strings.Contains(low, "upgrades available") || strings.Contains(low, "package(s) have version") {
			continue
		}
		// Require at least 4 whitespace-separated columns (Name, Id, Version, Available) to skip localized footers.
		if len(strings.Fields(trimmed)) >= 4 {
			pending++
		}
	}
	return pending
}

func parseWingetUpgradeDetails(out []byte) []engine.DetailItem {
	lines := strings.Split(string(out), "\n")
	inTable := false
	var details []engine.DetailItem
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "---") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		if trimmed == "" {
			inTable = false
			continue
		}
		low := strings.ToLower(trimmed)
		if strings.Contains(low, "upgrades available") || strings.Contains(low, "package(s) have version") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 4 && len(details) < 40 {
			// winget table columns end with: <Id> <Version> <Available> [Source]
			// Detect whether last column is a source name ("winget"/"msstore") vs Available version.
			pkgID := fields[len(fields)-3]
			curVer := fields[len(fields)-2]
			availVer := fields[len(fields)-1]
			nameEnd := len(fields) - 3
			if len(fields) >= 5 && (strings.EqualFold(fields[len(fields)-1], "winget") || strings.EqualFold(fields[len(fields)-1], "msstore")) {
				pkgID = fields[len(fields)-4]
				curVer = fields[len(fields)-3]
				availVer = fields[len(fields)-2]
				nameEnd = len(fields) - 4
			}
			label := strings.Join(fields[:nameEnd], " ")
			if label == "" {
				label = pkgID
			}
			val := fmt.Sprintf("%s -> %s", curVer, availVer)
			details = append(details, engine.DetailItem{
				Label:     label,
				Value:     val,
				Location:  pkgID,
				Link:      "https://winget.run/search?query=" + strings.ReplaceAll(pkgID, " ", "+"),
				Manager:   "winget",
				PackageID: pkgID,
				Action:    "upgrade",
			})
		}
	}
	return details
}

func runLinuxUpdates(ctx context.Context, allowRefresh bool) []engine.Finding {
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

	if _, err := safeexec.ResolveTrustedBinary("apt-get"); err == nil {
		if allowRefresh {
			_, _ = safeexec.Run(ctx, 15*time.Second, "apt-get", "update", "-qq")
		}
		// Warn if local APT cache is stale (>14 days) so stale index doesn't appear falsely clean.
		if st, err := os.Stat("/var/cache/apt/pkgcache.bin"); err == nil {
			ageDays := int(time.Since(st.ModTime()).Hours() / 24)
			if ageDays > 14 {
				findings = append(findings, engine.Finding{
					ID:           "UPD-LIN-APT-STALE",
					CheckID:      "UPD-001",
					Category:     "updates",
					Title:        "Local APT Package Cache Is Stale",
					Status:       engine.StatusSuggestion,
					Severity:     engine.SeverityLow,
					Evidence:     fmt.Sprintf("/var/cache/apt/pkgcache.bin last updated %d days ago.", ageDays),
					Remediation:  "Run `sudo apt-get update` or pass `--allow-refresh` with elevated privileges.",
					Compliance:   engine.ComplianceTags{CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
					ScorePenalty: 2,
				})
			}
		}

		if res, err := safeexec.Run(ctx, 10*time.Second, "apt-get", "-s", "upgrade"); err == nil {
			aptDetails := parseAptUpgradeDetails(res.Stdout)
			count := bytes.Count(res.Stdout, []byte("\nInst "))
			if count > 0 {
				findings = append(findings, engine.Finding{
					ID:           "UPD-LIN-APT",
					CheckID:      "UPD-001",
					Category:     "updates",
					Title:        "Pending APT Package Upgrades",
					Status:       engine.StatusWarning,
					Severity:     engine.SeverityMedium,
					Evidence:     fmt.Sprintf("%d pending APT package upgrade(s) detected in local cache.", count),
					Remediation:  "Select packages below to upgrade or run `sudo apt-get update && sudo apt-get upgrade`.",
					Details:      aptDetails,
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

	if _, err := safeexec.ResolveTrustedBinary("dnf"); err == nil {
		args := []string{"-q", "check-update"}
		if !allowRefresh {
			args = append(args, "-C")
		}
		res, _ := safeexec.Run(ctx, 10*time.Second, "dnf", args...)
		// dnf check-update specifically returns exit code 100 when updates are available (1 = error).
		if res.ExitCode == 100 && len(bytes.TrimSpace(res.Stdout)) > 0 {
			dnfDetails := parseDNFUpgradeDetails(res.Stdout)
			count := countDNFUpdateLines(res.Stdout)
			if count > 0 {
				findings = append(findings, engine.Finding{
					ID:           "UPD-LIN-DNF",
					CheckID:      "UPD-001",
					Category:     "updates",
					Title:        "Pending DNF Package Updates",
					Status:       engine.StatusWarning,
					Severity:     engine.SeverityMedium,
					Evidence:     fmt.Sprintf("%d pending DNF package update(s) detected.", count),
					Remediation:  "Select packages below to upgrade or run `sudo dnf upgrade`.",
					Details:      dnfDetails,
					Compliance:   engine.ComplianceTags{CWE: []string{"CWE-1104"}, CIS: []string{"CIS-7.3"}, NIST: []string{"SI-2"}},
					ScorePenalty: 10,
				})
				return findings
			}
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

func countDNFUpdateLines(out []byte) int {
	count := 0
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		// DNF package lines have 3 columns: <pkg.arch> <ver-rel> <repo>
		if len(fields) == 3 && strings.Contains(fields[0], ".") {
			count++
		}
	}
	return count
}

func parseAptUpgradeDetails(out []byte) []engine.DetailItem {
	var details []engine.DetailItem
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pkg := fields[1]
		verSummary := strings.TrimSpace(strings.TrimPrefix(line, "Inst "+pkg))
		if len(verSummary) > 80 {
			verSummary = verSummary[:80] + "..."
		}
		details = append(details, engine.DetailItem{
			Label:     pkg,
			Value:     verSummary,
			Manager:   "apt",
			PackageID: pkg,
			Action:    "upgrade",
		})
		if len(details) >= 50 {
			break
		}
	}
	return details
}

func parseDNFUpgradeDetails(out []byte) []engine.DetailItem {
	var details []engine.DetailItem
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && strings.Contains(fields[0], ".") {
			pkg := fields[0]
			if dot := strings.LastIndexByte(pkg, '.'); dot > 0 {
				pkg = pkg[:dot]
			}
			details = append(details, engine.DetailItem{
				Label:     pkg,
				Value:     fields[1] + " (" + fields[2] + ")",
				Manager:   "dnf",
				PackageID: pkg,
				Action:    "upgrade",
			})
			if len(details) >= 50 {
				break
			}
		}
	}
	return details
}
