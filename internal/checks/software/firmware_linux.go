//go:build linux

package software

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

func checkFirmwareAndDrivers(ctx context.Context, _ *facts.HostFacts) []engine.Finding {
	var findings []engine.Finding

	vendor := readDMI("/sys/class/dmi/id/bios_vendor")
	ver := readDMI("/sys/class/dmi/id/bios_version")
	date := readDMI("/sys/class/dmi/id/bios_date")
	if vendor != "" || ver != "" {
		findings = append(findings, engine.Finding{
			ID:         "SW-FW-BIOS-INFO",
			CheckID:    "SW-001",
			Category:   "software-upgrades",
			Title:      "Linux System UEFI / BIOS Firmware Inventory",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("BIOS Vendor: %s | Version: %s | Date: %s", vendor, ver, date),
			Compliance: engine.ComplianceTags{NIST: []string{"CM-8", "SI-2"}},
		})
	}

	if fw, err := exec.LookPath("fwupdmgr"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		out, err := exec.CommandContext(cctx, fw, "get-updates", "--no-authenticate").CombinedOutput()
		cancel()
		s := string(out)
		if err == nil && strings.Contains(strings.ToLower(s), "upgrade available") {
			findings = append(findings, engine.Finding{
				ID:              "SW-FW-LVFS-UPDATES",
				CheckID:         "SW-001",
				Category:        "software-upgrades",
				Title:           "Pending LVFS Firmware Updates Available (fwupd)",
				Status:          engine.StatusWarning,
				Severity:        engine.SeverityMedium,
				Evidence:        "fwupdmgr reported pending firmware updates.",
				Remediation:     "Run `sudo fwupdmgr get-updates && sudo fwupdmgr update`.",
				BreakingRiskPct: 30,
				BreakingNote:    "Moderate risk: firmware updates require reboot and stable power.",
				Compliance:      engine.ComplianceTags{CIS: []string{"CIS-7.4"}, NIST: []string{"SI-2"}},
				ScorePenalty:    6,
			})
		}
	}
	return findings
}

func readDMI(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
