package storagecheck

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/storage"
)

type StorageCheck struct{}

func New() engine.Check { return &StorageCheck{} }

func (c *StorageCheck) ID() string                               { return "STR-001" }
func (c *StorageCheck) Name() string                             { return "Storage Health, Disk Space & Temp Clutter Audit" }
func (c *StorageCheck) Category() string                         { return "storage" }
func (c *StorageCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *StorageCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *StorageCheck) Timeout() time.Duration                   { return 12 * time.Second }

func (c *StorageCheck) Run(_ context.Context, _ *engine.ScanContext) []engine.Finding {
	analysis := storage.Analyze()
	var findings []engine.Finding

	// 1. Disk Space Health
	var lowDisks []string
	var diskDetails []engine.DetailItem
	critDisk := false
	for _, d := range analysis.Disks {
		freeGB := float64(d.FreeBytes) / (1024 * 1024 * 1024)
		totalGB := float64(d.TotalBytes) / (1024 * 1024 * 1024)
		diskDetails = append(diskDetails, engine.DetailItem{
			Label: fmt.Sprintf("Drive %s", d.Mount),
			Value: fmt.Sprintf("%.1f GB free / %.1f GB total (%.1f%% used)", freeGB, totalGB, d.UsedPct),
		})
		if d.FreePct < 15.0 {
			lowDisks = append(lowDisks, fmt.Sprintf("%s (%.1f GB / %.1f%% free)", d.Mount, freeGB, d.FreePct))
			if d.FreePct < 5.0 {
				critDisk = true
			}
		}
	}

	if len(lowDisks) > 0 {
		st := engine.StatusWarning
		sev := engine.SeverityHigh
		pen := 8
		if critDisk {
			st = engine.StatusCritical
			sev = engine.SeverityCritical
			pen = 14
		}
		findings = append(findings, engine.Finding{
			ID:              "STR-LOW-DISK",
			CheckID:         "STR-001",
			Category:        "storage",
			Title:           "Low Free Disk Space Detected on Local Drive(s)",
			Status:          st,
			Severity:        sev,
			Evidence:        fmt.Sprintf("Low-space drive(s): %s", strings.Join(lowDisks, "; ")),
			Remediation:     "Open the Storage & Cleaner panel to run a Safe-Mode Dry Run and reclaim temp/cache clutter.",
			BreakingRiskPct: 5,
			BreakingNote:    "Minimal risk: Safe-Mode cleaner skips files newer than 24 hours and only targets allowlisted temp/cache folders.",
			Details:         diskDetails,
			Compliance:      engine.ComplianceTags{CIS: []string{"CIS-8.3"}, NIST: []string{"SC-5", "SI-13"}},
			ScorePenalty:    pen,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "STR-DISK-OK",
			CheckID:    "STR-001",
			Category:   "storage",
			Title:      "Local Drive Free Space Healthy",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Audited %d local drive(s); all drives have >= 15%% free space.", len(analysis.Disks)),
			Details:    diskDetails,
			Compliance: engine.ComplianceTags{NIST: []string{"SC-5"}},
		})
	}

	// 2. Reclaimable Temp & Cache Clutter
	var clutterDetails []engine.DetailItem
	for _, t := range analysis.Targets {
		if !t.Exists || t.SizeBytes == 0 {
			continue
		}
		mb := float64(t.SizeBytes) / (1024 * 1024)
		clutterDetails = append(clutterDetails, engine.DetailItem{
			Label:    fmt.Sprintf("[%s] %s", t.Safety, t.Name),
			Value:    fmt.Sprintf("%.1f MB (%d files)", mb, t.FileCount),
			Location: t.Path,
		})
	}

	if analysis.TotalReclaimMB >= 250 {
		findings = append(findings, engine.Finding{
			ID:              "STR-TEMP-CLUTTER",
			CheckID:         "STR-001",
			Category:        "storage",
			Title:           "Reclaimable Temp & Build Cache Clutter Detected",
			Status:          engine.StatusSuggestion,
			Severity:        engine.SeverityLow,
			Evidence:        fmt.Sprintf("~%.1f MB (%.2f GB) reclaimable across %d allowlisted temp/cache locations.", analysis.TotalReclaimMB, analysis.TotalReclaimMB/1024, len(clutterDetails)),
			Remediation:     "Use the dashboard 'Storage & Cleaner' tool in Safe Mode (Dry Run first) to safely reclaim disk space.",
			BreakingRiskPct: 5,
			BreakingNote:    "Minimal risk: caches rebuild automatically on next build; Safe Mode preserves files modified in the last 24h.",
			Details:         clutterDetails,
			Compliance:      engine.ComplianceTags{NIST: []string{"CM-7"}},
			ScorePenalty:    2,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "STR-TEMP-OK",
			CheckID:    "STR-001",
			Category:   "storage",
			Title:      "Temp & Cache Clutter Within Healthy Threshold",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("%.1f MB across allowlisted temp/cache locations.", analysis.TotalReclaimMB),
			Details:    clutterDetails,
			Compliance: engine.ComplianceTags{NIST: []string{"CM-7"}},
		})
	}

	return findings
}
