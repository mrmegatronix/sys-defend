//go:build windows

package software

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

func checkFirmwareAndDrivers(ctx context.Context, _ *facts.HostFacts) []engine.Finding {
	var findings []engine.Finding

	// 1. BIOS / UEFI Firmware Metadata from Registry
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE)
	if err == nil {
		vendor, _, _ := k.GetStringValue("BIOSVendor")
		ver, _, _ := k.GetStringValue("BIOSVersion")
		relDate, _, _ := k.GetStringValue("BIOSReleaseDate")
		sysMfg, _, _ := k.GetStringValue("SystemManufacturer")
		sysProd, _, _ := k.GetStringValue("SystemProductName")
		k.Close()

		supportURL := vendorFirmwareURL(sysMfg + " " + vendor + " " + sysProd)
		details := []engine.DetailItem{
			{Label: "System", Value: strings.TrimSpace(sysMfg + " " + sysProd), Link: supportURL},
			{Label: "BIOS Vendor", Value: vendor},
			{Label: "BIOS Version", Value: ver},
			{Label: "BIOS Release Date", Value: relDate},
		}

		ageMonths := parseBIOSAgeMonths(relDate)
		if ageMonths > 18 {
			st := engine.StatusSuggestion
			sev := engine.SeverityLow
			pen := 3
			if ageMonths > 36 {
				st = engine.StatusWarning
				sev = engine.SeverityMedium
				pen = 6
			}
			findings = append(findings, engine.Finding{
				ID:              "SW-FW-BIOS-AGE",
				CheckID:         "SW-001",
				Category:        "software-upgrades",
				Title:           "UEFI / BIOS Firmware May Be Outdated",
				Status:          st,
				Severity:        sev,
				Evidence:        fmt.Sprintf("%s %s BIOS %s released %s (~%d months old).", sysMfg, sysProd, ver, relDate, ageMonths),
				Remediation:     "Check manufacturer support portal for UEFI/BIOS microcode & Secure Boot security updates.",
				BreakingRiskPct: 30,
				BreakingNote:    "Moderate risk: BIOS/UEFI flashing requires uninterrupted power and may reset BitLocker/UEFI settings.",
				Details:         details,
				Compliance:      engine.ComplianceTags{CWE: []string{"CWE-1104"}, CIS: []string{"CIS-7.4"}, NIST: []string{"SI-2", "SI-7"}},
				ScorePenalty:    pen,
			})
		} else {
			findings = append(findings, engine.Finding{
				ID:         "SW-FW-BIOS-OK",
				CheckID:    "SW-001",
				Category:   "software-upgrades",
				Title:      "UEFI / BIOS Firmware Recent",
				Status:     engine.StatusOK,
				Severity:   engine.SeverityInfo,
				Evidence:   fmt.Sprintf("%s %s BIOS %s (released %s).", sysMfg, sysProd, ver, relDate),
				Details:    details,
				Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
			})
		}
	}

	// 2. Installed OEM Hardware Driver Store Audit (pnputil)
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	out, err := exec.CommandContext(cctx, "pnputil", "/enum-drivers").Output()
	cancel()
	if err == nil {
		text := string(out)
		driverCount := strings.Count(text, "Published Name:")
		oldDrivers := []engine.DetailItem{}
		blocks := strings.Split(text, "Published Name:")
		for _, blk := range blocks[1:] {
			var orig, cls, verLine string
			for _, line := range strings.Split(blk, "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "Original Name:") {
					orig = strings.TrimSpace(strings.TrimPrefix(t, "Original Name:"))
				} else if strings.HasPrefix(t, "Class Name:") {
					cls = strings.TrimSpace(strings.TrimPrefix(t, "Class Name:"))
				} else if strings.HasPrefix(t, "Driver Version:") {
					verLine = strings.TrimSpace(strings.TrimPrefix(t, "Driver Version:"))
				}
			}
			// Driver Version format: MM/DD/YYYY X.Y.Z
			if fields := strings.Fields(verLine); len(fields) >= 1 {
				if yr := parseBIOSAgeMonths(fields[0]); yr > 48 && len(oldDrivers) < 20 {
					oldDrivers = append(oldDrivers, engine.DetailItem{
						Label: fmt.Sprintf("%s (%s)", orig, cls),
						Value: fmt.Sprintf("Driver date/ver: %s (~%d mo old)", verLine, yr),
					})
				}
			}
		}

		if len(oldDrivers) > 0 {
			findings = append(findings, engine.Finding{
				ID:              "SW-DRV-STALE",
				CheckID:         "SW-001",
				Category:        "software-upgrades",
				Title:           "Aged Hardware Driver Packages in Windows Driver Store",
				Status:          engine.StatusSuggestion,
				Severity:        engine.SeverityLow,
				Evidence:        fmt.Sprintf("Audited %d OEM driver packages; %d driver(s) are >4 years old (review for chipset/NIC/GPU updates).", driverCount, len(oldDrivers)),
				Remediation:     "Check Windows Optional Updates and vendor driver utilities (Intel DSA, ASUS/AMD/NVIDIA) for updated signed drivers.",
				BreakingRiskPct: 25,
				BreakingNote:    "Moderate risk: updating kernel/GPU/network drivers can occasionally cause regressions; create a restore point first.",
				Details:         oldDrivers,
				Compliance:      engine.ComplianceTags{CIS: []string{"CIS-7.4"}, NIST: []string{"SI-2"}},
				ScorePenalty:    2,
			})
		} else {
			findings = append(findings, engine.Finding{
				ID:         "SW-DRV-OK",
				CheckID:    "SW-001",
				Category:   "software-upgrades",
				Title:      "Hardware Driver Store Baseline",
				Status:     engine.StatusOK,
				Severity:   engine.SeverityInfo,
				Evidence:   fmt.Sprintf("Audited %d OEM driver packages via pnputil; no critically aged drivers flagged.", driverCount),
				Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
			})
		}
	}

	return findings
}

func parseBIOSAgeMonths(dateStr string) int {
	dateStr = strings.TrimSpace(dateStr)
	layouts := []string{"01/02/2006", "1/2/2006", "2006-01-02"}
	for _, l := range layouts {
		if t, err := time.Parse(l, dateStr); err == nil {
			months := int(time.Since(t).Hours() / (24 * 30.44))
			if months < 0 {
				return 0
			}
			return months
		}
	}
	return 0
}

func vendorFirmwareURL(hint string) string {
	low := strings.ToLower(hint)
	switch {
	case strings.Contains(low, "asus"):
		return "https://www.asus.com/support/download-center/"
	case strings.Contains(low, "intel"):
		return "https://www.intel.com/content/www/us/en/support/detect.html"
	case strings.Contains(low, "dell"):
		return "https://www.dell.com/support/home/"
	case strings.Contains(low, "lenovo"):
		return "https://pcsupport.lenovo.com/"
	case strings.Contains(low, "hp") || strings.Contains(low, "hewlett"):
		return "https://support.hp.com/drivers"
	case strings.Contains(low, "msi"):
		return "https://www.msi.com/support/download/"
	default:
		return "https://www.intel.com/content/www/us/en/support/detect.html"
	}
}
