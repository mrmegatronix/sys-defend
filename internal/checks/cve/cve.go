package cve

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/intel"
)

type CVEScanCheck struct{}

func New() engine.Check { return &CVEScanCheck{} }

func (c *CVEScanCheck) ID() string                               { return "CVE-001" }
func (c *CVEScanCheck) Name() string                             { return "Offline CVE & CISA KEV Vulnerability Correlation" }
func (c *CVEScanCheck) Category() string                         { return "cve" }
func (c *CVEScanCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *CVEScanCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *CVEScanCheck) Timeout() time.Duration                   { return 10 * time.Second }

func (c *CVEScanCheck) Run(_ context.Context, sc *engine.ScanContext) []engine.Finding {
	hf, ok := sc.Facts.(*facts.HostFacts)
	if !ok || hf == nil {
		return nil
	}
	store, _ := sc.Intel.(*intel.Store)

	var findings []engine.Finding
	if store == nil || !store.Meta.Loaded {
		findings = append(findings, engine.Finding{
			ID:          "CVE-INTEL-MISSING",
			CheckID:     "CVE-001",
			Category:    "cve",
			Title:       "Offline CVE/KEV Intel Bundle Not Loaded",
			Status:      engine.StatusSuggestion,
			Severity:    engine.SeverityLow,
			Evidence:    fmt.Sprintf("Inventoried %d installed package(s), but no offline signed intel bundle was supplied.", len(hf.Packages)),
			Remediation: "Generate or import a signed offline bundle and run `sys-defend scan --intel <bundle.json>`.",
			Compliance:  engine.ComplianceTags{CIS: []string{"CIS-7.1"}, NIST: []string{"RA-5"}},
		})
		return findings
	}

	if store.Meta.Stale {
		findings = append(findings, engine.Finding{
			ID:          "CVE-INTEL-STALE",
			CheckID:     "CVE-001",
			Category:    "cve",
			Title:       "Offline Threat-Intel Bundle Is Stale",
			Status:      engine.StatusWarning,
			Severity:    engine.SeverityLow,
			Evidence:    store.Meta.Warning,
			Remediation: "Refresh the signed offline intel bundle via `sys-defend db import <bundle.json>`.",
			Compliance:  engine.ComplianceTags{NIST: []string{"RA-5"}},
			ScorePenalty: 2,
		})
	}

	matched := 0
	for _, pkg := range hf.Packages {
		pLow := strings.ToLower(pkg.Name)
		for _, rec := range store.Bundle.CVEs {
			if rec.Ecosystem != "all" && !strings.EqualFold(rec.Ecosystem, pkg.Ecosystem) {
				continue
			}
			if !strings.Contains(pLow, strings.ToLower(rec.Package)) {
				continue
			}
			if compareSemver(pkg.Version, rec.FixedVersion) < 0 {
				matched++
				sev := engine.SeverityHigh
				status := engine.StatusWarning
				penalty := 8
				if rec.KEV || strings.EqualFold(rec.Severity, "CRITICAL") {
					sev = engine.SeverityCritical
					status = engine.StatusCritical
					penalty = 15
				}
				kevLabel := ""
				if rec.KEV {
					kevLabel = " [CISA KEV]"
				}
				findings = append(findings, engine.Finding{
					ID:           fmt.Sprintf("CVE-%s", rec.ID),
					CheckID:      "CVE-001",
					Category:     "cve",
					Title:        fmt.Sprintf("%s%s Affecting %s", rec.ID, kevLabel, pkg.Name),
					Status:       status,
					Severity:     sev,
					Evidence:     fmt.Sprintf("Installed %s %s < fixed %s (%s)", pkg.Name, pkg.Version, rec.FixedVersion, rec.Summary),
					Remediation:  fmt.Sprintf("Upgrade %s to >= %s.", pkg.Name, rec.FixedVersion),
					AssetRef:     pkg.PURL,
					Compliance:   engine.ComplianceTags{CWE: rec.CWE, OWASP: []string{"A06:VulnerableComponents"}, CIS: []string{"CIS-7.1"}, NIST: []string{"RA-5", "SI-2"}},
					ScorePenalty: penalty,
				})
			}
		}
	}

	if matched == 0 {
		findings = append(findings, engine.Finding{
			ID:         "CVE-OK",
			CheckID:    "CVE-001",
			Category:   "cve",
			Title:      "No Known CVEs/KEVs Matched Against Installed Inventory",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Checked %d installed package(s) against %d offline CVE/KEV records.", len(hf.Packages), len(store.Bundle.CVEs)),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-7.1"}, NIST: []string{"RA-5"}},
		})
	}
	return findings
}

func compareSemver(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseVersionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	raw := strings.Split(v, ".")
	out := make([]int, 0, len(raw))
	for _, r := range raw {
		n, err := strconv.Atoi(r)
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}
