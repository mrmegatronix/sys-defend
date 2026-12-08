package proccheck

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/processes"
)

type ProcessScannerCheck struct{}

func New() engine.Check { return &ProcessScannerCheck{} }

func (c *ProcessScannerCheck) ID() string                               { return "PROC-001" }
func (c *ProcessScannerCheck) Name() string                             { return "Live Process Scanner (Masquerading, Temp Paths & LOLBins)" }
func (c *ProcessScannerCheck) Category() string                         { return "processes" }
func (c *ProcessScannerCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *ProcessScannerCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *ProcessScannerCheck) Timeout() time.Duration                   { return 10 * time.Second }

func (c *ProcessScannerCheck) Run(_ context.Context, _ *engine.ScanContext) []engine.Finding {
	sum := processes.Scan()
	var findings []engine.Finding

	if len(sum.Masquerades) > 0 {
		var details []engine.DetailItem
		var names []string
		for _, p := range sum.Masquerades {
			names = append(names, fmt.Sprintf("%s (PID %d)", p.Name, p.PID))
			details = append(details, engine.DetailItem{
				Label:    fmt.Sprintf("%s (PID %d, PPID %d)", p.Name, p.PID, p.PPID),
				Value:    "System binary name running outside C:\\Windows\\",
				Location: p.ExePath,
			})
		}
		findings = append(findings, engine.Finding{
			ID:              "PROC-MASQUERADE",
			CheckID:         "PROC-001",
			Category:        "processes",
			Title:           "Potential System Process Masquerading Detected",
			Status:          engine.StatusCritical,
			Severity:        engine.SeverityCritical,
			Evidence:        fmt.Sprintf("%d core system process name(s) executing from non-system path: %s", len(sum.Masquerades), strings.Join(names, ", ")),
			Remediation:     "Inspect binary signature and parent process immediately; terminate and quarantine if unauthorized.",
			BreakingRiskPct: 25,
			BreakingNote:    "Moderate risk: verify process legitimacy before terminating.",
			Details:         details,
			Compliance:      engine.ComplianceTags{CWE: []string{"CWE-506"}, CIS: []string{"CIS-10"}, NIST: []string{"SI-3", "IR-4"}},
			ScorePenalty:    20,
		})
	}

	if len(sum.TempPaths) > 0 {
		var details []engine.DetailItem
		var names []string
		for _, p := range sum.TempPaths {
			names = append(names, fmt.Sprintf("%s (PID %d)", p.Name, p.PID))
			details = append(details, engine.DetailItem{
				Label:    fmt.Sprintf("%s (PID %d, PPID %d)", p.Name, p.PID, p.PPID),
				Value:    "Running from temp/staging/downloads path",
				Location: p.ExePath,
			})
		}
		findings = append(findings, engine.Finding{
			ID:              "PROC-TEMP-EXEC",
			CheckID:         "PROC-001",
			Category:        "processes",
			Title:           "Running Process(es) Executing from Temp or Staging Directory",
			Status:          engine.StatusWarning,
			Severity:        engine.SeverityMedium,
			Evidence:        fmt.Sprintf("%d active process(es) running from Temp/Public/Downloads: %s", len(sum.TempPaths), strings.Join(names, ", ")),
			Remediation:     "Verify whether these are legitimate temporary installers/updaters or unauthorized droppers.",
			BreakingRiskPct: 15,
			BreakingNote:    "Low-moderate risk: stopping an active app updater may require re-running the installer.",
			Details:         details,
			Compliance:      engine.ComplianceTags{CWE: []string{"CWE-426"}, CIS: []string{"CIS-10"}, NIST: []string{"SI-3"}},
			ScorePenalty:    6,
		})
	}

	if len(sum.LOLBins) > 0 {
		var details []engine.DetailItem
		var names []string
		for _, p := range sum.LOLBins {
			names = append(names, fmt.Sprintf("%s (PID %d)", p.Name, p.PID))
			details = append(details, engine.DetailItem{
				Label:    fmt.Sprintf("%s (PID %d, PPID %d)", p.Name, p.PID, p.PPID),
				Value:    "High-risk script/LOLBin interpreter active",
				Location: p.ExePath,
			})
		}
		findings = append(findings, engine.Finding{
			ID:              "PROC-LOLBIN",
			CheckID:         "PROC-001",
			Category:        "processes",
			Title:           "Living-off-the-Land (LOLBin) Interpreter Running",
			Status:          engine.StatusSuggestion,
			Severity:        engine.SeverityLow,
			Evidence:        fmt.Sprintf("Active LOLBin process(es): %s", strings.Join(names, ", ")),
			Remediation:     "Audit parent process and command line to confirm benign administrative or scheduled use.",
			BreakingRiskPct: 10,
			BreakingNote:    "Low risk: review parent process before terminating.",
			Details:         details,
			Compliance:      engine.ComplianceTags{CIS: []string{"CIS-10"}, NIST: []string{"SI-3"}},
			ScorePenalty:    2,
		})
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "PROC-OK",
			CheckID:    "PROC-001",
			Category:   "processes",
			Title:      "Live Process Integrity & Anomaly Baseline",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Audited %d live running process(es); 0 masquerades, 0 temp-staged executables, 0 LOLBin anomalies.", sum.Total),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-10"}, NIST: []string{"SI-3"}},
		})
	}
	return findings
}
