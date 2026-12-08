package cve

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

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

func (c *CVEScanCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	hf, ok := sc.Facts.(*facts.HostFacts)
	if !ok || hf == nil {
		return nil
	}
	store, _ := sc.Intel.(*intel.Store)

	var findings []engine.Finding
	if store == nil || !store.Meta.Loaded {
		ev := fmt.Sprintf("Inventoried %d installed package(s), but no verified offline intel bundle was loaded.", len(hf.Packages))
		if store != nil && store.Meta.Warning != "" {
			ev += " " + store.Meta.Warning
		}
		findings = append(findings, engine.Finding{
			ID:          "CVE-INTEL-MISSING",
			CheckID:     "CVE-001",
			Category:    "cve",
			Title:       "Offline CVE/KEV Intel Bundle Not Loaded",
			Status:      engine.StatusSuggestion,
			Severity:    engine.SeverityLow,
			Evidence:    ev,
			Remediation: "Import a signed bundle via `sys-defend db import <bundle.json> --pubkey <hex>` and run `sys-defend scan --intel <bundle.json> --intel-pubkey <hex>`.",
			Compliance:  engine.ComplianceTags{CIS: []string{"CIS-7.1"}, NIST: []string{"RA-5"}},
		})
		return findings
	}

	if !store.Meta.Verified {
		findings = append(findings, engine.Finding{
			ID:           "CVE-INTEL-UNVERIFIED",
			CheckID:      "CVE-001",
			Category:     "cve",
			Title:        "Offline Threat-Intel Bundle Loaded Without Cryptographic Verification",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     store.Meta.Warning,
			Remediation:  "Supply a pinned Ed25519 public key via `--intel-pubkey <hex>` and remove `--allow-unverified-intel`.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-347"}, NIST: []string{"SI-7"}},
			ScorePenalty: 5,
		})
	}

	if store.Meta.Stale {
		findings = append(findings, engine.Finding{
			ID:           "CVE-INTEL-STALE",
			CheckID:      "CVE-001",
			Category:     "cve",
			Title:        "Offline Threat-Intel Bundle Is Stale",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("Intel bundle is %d days old (>7 days).", store.Meta.AgeDays),
			Remediation:  "Refresh the signed offline intel bundle via `sys-defend db import <bundle.json> --pubkey <hex>`.",
			Compliance:   engine.ComplianceTags{NIST: []string{"RA-5"}},
			ScorePenalty: 2,
		})
	}

	matched := 0
	seen := map[string]bool{}
	hostDistro := strings.ToLower(strings.TrimSpace(hf.Host.Distro))

	for _, pkg := range hf.Packages {
		if ctx.Err() != nil {
			break
		}
		if strings.TrimSpace(pkg.Version) == "" {
			continue
		}
		pLow := strings.ToLower(strings.TrimSpace(pkg.Name))
		recs := store.CVEByPkg[pLow]
		if len(recs) == 0 {
			continue
		}
		for _, rec := range recs {
			if rec.Ecosystem != "all" && !strings.EqualFold(rec.Ecosystem, pkg.Ecosystem) {
				continue
			}
			if rec.Distro != "" && hostDistro != "" && !strings.EqualFold(rec.Distro, hostDistro) {
				continue
			}
			if strings.TrimSpace(rec.FixedVersion) == "" {
				continue
			}
			if CompareVersions(pkg.Version, rec.FixedVersion) < 0 {
				findingID := formatCVEID(rec.ID, pkg.Name)
				if seen[findingID] {
					continue
				}
				seen[findingID] = true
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
					ID:           findingID,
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

func formatCVEID(cveID, pkgName string) string {
	id := strings.TrimSpace(cveID)
	if !strings.HasPrefix(strings.ToUpper(id), "CVE-") {
		id = "CVE-" + id
	}
	normPkg := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pkgName), " ", "-"))
	if normPkg == "" {
		return id
	}
	return fmt.Sprintf("%s:%s", id, normPkg)
}

// CompareVersions compares two package versions with support for Debian/RPM epochs ("1:3.0.11"),
// upstream versions, and distro backport revisions ("1.1.1f-1ubuntu2.22").
func CompareVersions(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}

	ua, reva := splitRevision(ra)
	ub, revb := splitRevision(rb)
	if cmp := compareAlnumTokens(ua, ub); cmp != 0 {
		return cmp
	}
	if reva == "" && revb == "" {
		return 0
	}
	return compareAlnumTokens(reva, revb)
}

func splitEpoch(v string) (int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexByte(v, ':'); idx > 0 {
		if ep, err := strconv.Atoi(v[:idx]); err == nil {
			return ep, v[idx+1:]
		}
	}
	return 0, v
}

func splitRevision(v string) (string, string) {
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		return v[:idx], v[idx+1:]
	}
	return v, ""
}

// compareAlnumTokens compares version strings by alternating numeric and non-numeric segments.
func compareAlnumTokens(a, b string) int {
	ta := tokenizeVersion(a)
	tb := tokenizeVersion(b)
	n := len(ta)
	if len(tb) > n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		if i >= len(ta) {
			// Tilde (~) sorts before empty (Debian pre-release convention).
			if strings.HasPrefix(tb[i], "~") {
				return 1
			}
			return -1
		}
		if i >= len(tb) {
			if strings.HasPrefix(ta[i], "~") {
				return -1
			}
			return 1
		}
		sa, sb := ta[i], tb[i]
		na, erra := strconv.Atoi(sa)
		nb, errb := strconv.Atoi(sb)
		if erra == nil && errb == nil {
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
			continue
		}
		if sa < sb {
			return -1
		}
		if sa > sb {
			return 1
		}
	}
	return 0
}

func tokenizeVersion(s string) []string {
	var out []string
	var cur strings.Builder
	curDigit := false
	hasCur := false

	flush := func() {
		if hasCur && cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			hasCur = false
		}
	}

	for _, r := range s {
		if r == '.' || r == '+' || r == '_' {
			flush()
			continue
		}
		isDig := unicode.IsDigit(r)
		if hasCur && isDig != curDigit {
			flush()
		}
		cur.WriteRune(r)
		curDigit = isDig
		hasCur = true
	}
	flush()
	return out
}
