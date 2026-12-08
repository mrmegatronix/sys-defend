package engine

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type Runner struct {
	checks []Check
}

func NewRunner(checks ...Check) *Runner {
	return &Runner{checks: checks}
}

func (r *Runner) Checks() []Check {
	out := make([]Check, len(r.checks))
	copy(out, r.checks)
	return out
}

func privilegeRank(p PrivilegeLevel) int {
	switch p {
	case PrivilegeSystem:
		return 3
	case PrivilegeElevated:
		return 2
	default:
		return 1
	}
}

func supportsPlatform(platforms []string, goos string) bool {
	if len(platforms) == 0 {
		return true
	}
	for _, p := range platforms {
		if strings.EqualFold(p, goos) || p == "all" {
			return true
		}
	}
	return false
}

func matchesCategory(categories []string, cat string) bool {
	if len(categories) == 0 {
		return true
	}
	for _, c := range categories {
		if strings.EqualFold(strings.TrimSpace(c), cat) {
			return true
		}
	}
	return false
}

func (r *Runner) Execute(ctx context.Context, host HostSummary, sc *ScanContext, intelMeta IntelMetadata) *ScanReport {
	start := time.Now().UTC()
	var applicable []Check
	for _, chk := range r.checks {
		if !supportsPlatform(chk.Platforms(), runtime.GOOS) {
			continue
		}
		if !matchesCategory(sc.Options.Categories, chk.Category()) {
			continue
		}
		if sc.Options.VerifyID != "" && !strings.EqualFold(chk.ID(), sc.Options.VerifyID) {
			continue
		}
		applicable = append(applicable, chk)
	}

	maxWorkers := sc.Options.Workers
	if maxWorkers <= 0 {
		maxWorkers = runtime.NumCPU() / 2
		if maxWorkers < 2 {
			maxWorkers = 2
		}
	}
	sem := make(chan struct{}, maxWorkers)

	var (
		mu              sync.Mutex
		wg              sync.WaitGroup
		findings        []Finding
		metrics         []CheckResultMeta
		executedCount   int
		completedCount  int
		skippedPriv     int
		categoryPenalty = map[string]int{}
		categoryPresent = map[string]bool{}
	)
	totalApplicable := len(applicable)

	// Pre-partition privilege-skipped checks before spawning goroutines to avoid any slice race.
	var toRun []Check
	for _, chk := range applicable {
		categoryPresent[chk.Category()] = true
		if privilegeRank(sc.Privilege) < privilegeRank(chk.RequiredPrivilege()) {
			skippedPriv++
			findings = append(findings, Finding{
				ID:          chk.ID(),
				CheckID:     chk.ID(),
				Category:    chk.Category(),
				Title:       chk.Name(),
				Status:      StatusSkippedPrivilege,
				Severity:    SeverityInfo,
				Evidence:    fmt.Sprintf("Requires %s privilege (current: %s)", chk.RequiredPrivilege(), sc.Privilege),
				Remediation: "Re-run sys-defend with elevated Administrator/root privileges for full coverage.",
				Timestamp:   time.Now().UTC(),
			})
			metrics = append(metrics, CheckResultMeta{
				ID:       chk.ID(),
				Category: chk.Category(),
				Status:   StatusSkippedPrivilege,
			})
			continue
		}
		toRun = append(toRun, chk)
	}

	for _, chk := range toRun {
		executedCount++
		wg.Add(1)
		go func(c Check) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				findings = append(findings, Finding{
					ID:        c.ID() + "-CANCELED",
					CheckID:   c.ID(),
					Category:  c.Category(),
					Title:     c.Name() + " (Canceled)",
					Status:    StatusError,
					Severity:  SeverityMedium,
					Evidence:  fmt.Sprintf("Check canceled before execution: %v", ctx.Err()),
					Timestamp: time.Now().UTC(),
				})
				metrics = append(metrics, CheckResultMeta{
					ID:       c.ID(),
					Category: c.Category(),
					Status:   StatusError,
					Error:    ctx.Err().Error(),
				})
				mu.Unlock()
				return
			}

			chkStart := time.Now()
			timeout := c.Timeout()
			if timeout <= 0 {
				timeout = 15 * time.Second
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			var res []Finding
			var panicErr string
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						panicErr = fmt.Sprintf("check panic recovered: %v", rec)
					}
				}()
				res = c.Run(cctx, sc)
			}()

			now := time.Now().UTC()
			if panicErr != "" {
				res = append(res, Finding{
					ID:        c.ID() + "-PANIC",
					CheckID:   c.ID(),
					Category:  c.Category(),
					Title:     c.Name() + " (Internal Panic)",
					Status:    StatusError,
					Severity:  SeverityHigh,
					Evidence:  panicErr,
					Timestamp: now,
				})
			}

			hasErrFinding := false
			for _, f := range res {
				if f.Status == StatusError {
					hasErrFinding = true
					break
				}
			}
			if cctx.Err() != nil && !hasErrFinding {
				res = append(res, Finding{
					ID:        c.ID() + "-TIMEOUT",
					CheckID:   c.ID(),
					Category:  c.Category(),
					Title:     c.Name() + " (Timed Out / Canceled)",
					Status:    StatusError,
					Severity:  SeverityMedium,
					Evidence:  fmt.Sprintf("Check did not complete within %s: %v", timeout, cctx.Err()),
					Timestamp: now,
				})
			}

			worst := StatusOK
			errMsg := panicErr
			if errMsg == "" && cctx.Err() != nil {
				errMsg = cctx.Err().Error()
			}

			mu.Lock()
			for _, f := range res {
				if f.Timestamp.IsZero() {
					f.Timestamp = now
				}
				if f.CheckID == "" {
					f.CheckID = c.ID()
				}
				if f.Category == "" {
					f.Category = c.Category()
				}
				if f.ID == "" {
					f.ID = c.ID()
				}
				EnrichFinding(&f, host)
				if statusRank(f.Status) > statusRank(worst) {
					worst = f.Status
				}
				findings = append(findings, f)
				if f.ScorePenalty > 0 {
					categoryPenalty[f.Category] += f.ScorePenalty
				}
			}
			metrics = append(metrics, CheckResultMeta{
				ID:         c.ID(),
				Category:   c.Category(),
				DurationMs: time.Since(chkStart).Milliseconds(),
				Status:     worst,
				Error:      errMsg,
			})
			completedCount++
			doneNow := completedCount + skippedPriv
			mu.Unlock()
			if sc.OnProgress != nil {
				sc.OnProgress(doneNow, totalApplicable, c.Category(), c.Name())
			}
		}(chk)
	}

	wg.Wait()

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		if findings[i].AssetRef != findings[j].AssetRef {
			return findings[i].AssetRef < findings[j].AssetRef
		}
		if findings[i].Title != findings[j].Title {
			return findings[i].Title < findings[j].Title
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	sort.Slice(metrics, func(i, j int) bool {
		return metrics[i].ID < metrics[j].ID
	})

	summary := SummaryCounts{
		TotalChecks:      len(applicable),
		ExecutedChecks:   executedCount,
		SkippedPrivilege: skippedPriv,
	}

	for _, f := range findings {
		switch f.Status {
		case StatusOK:
			summary.OK++
		case StatusSuggestion:
			summary.Suggestions++
		case StatusWarning:
			summary.Warnings++
		case StatusCritical:
			summary.Critical++
		case StatusError:
			summary.Errors++
		case StatusSkippedPrivilege:
			// Also count check-emitted skipped-privilege findings (e.g. unprivileged Linux firewall)
			if f.ID != f.CheckID {
				summary.SkippedPrivilege++
			}
		}
	}

	coverage := 100.0
	if len(applicable) > 0 {
		coverage = (float64(executedCount) / float64(len(applicable))) * 100.0
	}

	catScores := make(map[string]int, len(categoryPresent))
	sumCatScores := 0
	for cat := range categoryPresent {
		score := 100 - categoryPenalty[cat]
		if score < 0 {
			score = 0
		}
		catScores[cat] = score
		sumCatScores += score
	}

	hardening := 0
	if executedCount > 0 && len(catScores) > 0 {
		hardening = sumCatScores / len(catScores)
		// Apply critical-finding posture cap so unresolved criticals cannot hide behind other green modules.
		if summary.Critical > 0 && hardening > 75 {
			hardening = 75
		}
	}

	paths := correlateAttackPaths(findings)

	return &ScanReport{
		SchemaVersion:  SchemaVersion,
		ToolVersion:    ToolVersion,
		Timestamp:      start,
		DurationMs:     time.Since(start).Milliseconds(),
		Host:           host,
		Privilege:      sc.Privilege,
		CoveragePct:    coverage,
		HardeningIndex: hardening,
		CategoryScores: catScores,
		Intel:          intelMeta,
		Summary:        summary,
		AttackPaths:    paths,
		Findings:       findings,
		CheckMetrics:   metrics,
	}
}

func statusRank(s Status) int {
	switch s {
	case StatusCritical:
		return 5
	case StatusError:
		return 4
	case StatusWarning:
		return 3
	case StatusSuggestion:
		return 2
	case StatusSkippedPrivilege:
		return 1
	default:
		return 0
	}
}

func correlateAttackPaths(findings []Finding) []AttackPath {
	var exposedNet, weakFW, kevOrCVE, aiRisk []string
	for _, f := range findings {
		if f.Status != StatusWarning && f.Status != StatusCritical {
			continue
		}
		switch f.Category {
		case "network":
			// Only treat actual exposed listening ports as network-reachable surface (not sysctl hardening warnings).
			if f.ID == "NET-RISKY-PORTS" || strings.HasPrefix(f.ID, "NET-EXPOSED") {
				exposedNet = append(exposedNet, f.ID)
			}
		case "firewall":
			weakFW = append(weakFW, f.ID)
		case "cve", "exploits":
			if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
				kevOrCVE = append(kevOrCVE, f.ID)
			}
		case "ai-agent":
			if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
				aiRisk = append(aiRisk, f.ID)
			}
		}
	}

	var paths []AttackPath
	if len(exposedNet) > 0 && len(weakFW) > 0 {
		ids := append(append([]string{}, exposedNet...), weakFW...)
		paths = append(paths, AttackPath{
			ID:          "PATH-NET-FW-001",
			Severity:    SeverityHigh,
			Title:       "Exposed Listening Services Behind Weak Firewall Posture",
			Description: "Externally bound listening services coincide with disabled or overly permissive firewall profiles.",
			FindingIDs:  ids,
		})
	}
	if len(exposedNet) > 0 && len(kevOrCVE) > 0 {
		ids := append(append([]string{}, exposedNet...), kevOrCVE...)
		paths = append(paths, AttackPath{
			ID:          "PATH-NET-CVE-002",
			Severity:    SeverityCritical,
			Title:       "Network-Reachable High/Critical Vulnerability Surface",
			Description: "Host has both externally reachable network services and high/critical CVE or LPE preconditions.",
			FindingIDs:  ids,
		})
	}
	if len(aiRisk) > 0 && len(kevOrCVE) > 0 {
		ids := append(append([]string{}, aiRisk...), kevOrCVE...)
		paths = append(paths, AttackPath{
			ID:          "PATH-AI-PRIV-003",
			Severity:    SeverityHigh,
			Title:       "AI Agent/Skill Compromise Coupled with Local Escalation Risk",
			Description: "High-risk AI agent/skill findings coexist with local privilege escalation or unpatched CVE conditions.",
			FindingIDs:  ids,
		})
	}
	return paths
}

// EnrichFinding populates default BreakingRiskPct, BreakingNote, AIFixPrompt, and clickable References
// for any finding that did not explicitly override them.
func EnrichFinding(f *Finding, host HostSummary) {
	if f.Status == StatusOK {
		f.BreakingRiskPct = 0
		if f.BreakingNote == "" {
			f.BreakingNote = "Already compliant; no change needed."
		}
	} else {
		if f.BreakingRiskPct == 0 {
			f.BreakingRiskPct, f.BreakingNote = defaultBreakingRisk(f)
		}
		if f.AIFixPrompt == "" {
			f.AIFixPrompt = buildAIFixPrompt(f, host)
		}
	}
	if len(f.References) == 0 {
		f.References = buildComplianceReferences(f)
	}
}

func defaultBreakingRisk(f *Finding) (int, string) {
	id := strings.ToUpper(f.ID)
	switch {
	case strings.Contains(id, "UNICODE"):
		return 10, "Low risk: stripping invisible Unicode rarely affects valid Markdown/code."
	case strings.Contains(id, "FRONTMATTER"):
		return 2, "Minimal risk: adding YAML frontmatter header is non-breaking."
	case strings.Contains(id, "UNPINNED"):
		return 15, "Low-moderate risk: pinned versions prevent unexpected updates; verify version exists."
	case strings.Contains(id, "SKILL-EXEC") || strings.Contains(id, "INJECTION"):
		return 20, "Moderate risk: rewriting shell pipelines in skills may alter skill behavior; test after edit."
	case strings.Contains(id, "SECRET"):
		return 30, "Moderate risk: rotating exposed keys requires updating apps/MCP configs that use them."
	case strings.Contains(id, "UNQUOTED-SVC"):
		return 8, "Low risk: quoting ImagePath is safe; restart service to verify."
	case strings.Contains(id, "RISKY-PORTS") || strings.Contains(id, "NET-"):
		return 35, "Moderate risk: closing/rebinding SMB, VNC, or WinRM may interrupt remote admin workflows."
	case strings.Contains(id, "WINGET") || strings.Contains(id, "APT") || strings.Contains(id, "DNF") || strings.Contains(id, "UPD-"):
		return 25, "Moderate risk: bulk package upgrades can introduce app config or API changes."
	case strings.Contains(id, "FW-"):
		return 40, "Moderate-high risk: enabling default-deny firewall can block legitimate inbound apps without allow rules."
	case strings.Contains(id, "PQC") || strings.Contains(id, "TLS"):
		return 20, "Moderate risk: upgrading SSH/TLS/OpenSSL for ML-KEM may require modern client compatibility."
	case strings.Contains(id, "CVE-"):
		return 20, "Moderate risk: patching vulnerable software may require service restart."
	case strings.Contains(id, "MAL-"):
		return 15, "Low-moderate risk: quarantining temp binaries is usually safe after confirming non-installer origin."
	default:
		return 15, "Low-moderate risk: review dry-run diff before applying."
	}
}

func buildAIFixPrompt(f *Finding, host HostSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Fix sys-defend security finding %s (%s) on %s (%s).\n", f.ID, f.Title, host.Hostname, host.OSVersion)
	fmt.Fprintf(&b, "Severity: %s | Estimated Breaking Risk: %d%% (%s)\n", f.Severity, f.BreakingRiskPct, f.BreakingNote)
	fmt.Fprintf(&b, "Evidence: %s\n", f.Evidence)
	if len(f.Details) > 0 {
		b.WriteString("Affected Items:\n")
		limit := len(f.Details)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			d := f.Details[i]
			fmt.Fprintf(&b, "- %s: %s", d.Label, d.Value)
			if d.Location != "" {
				fmt.Fprintf(&b, " (%s)", d.Location)
			}
			b.WriteByte('\n')
		}
	}
	if f.Remediation != "" {
		fmt.Fprintf(&b, "Recommended Fix: %s\n", f.Remediation)
	}
	b.WriteString("Instructions: Provide a safe, reversible, step-by-step fix with a dry-run/backup step first and a post-fix verification command.")
	return b.String()
}

func buildComplianceReferences(f *Finding) []ReferenceLink {
	var refs []ReferenceLink
	seen := map[string]bool{}
	add := func(title, url string) {
		if url == "" || seen[url] {
			return
		}
		seen[url] = true
		refs = append(refs, ReferenceLink{Title: title, URL: url})
	}

	if strings.HasPrefix(strings.ToUpper(f.ID), "CVE-CVE-") {
		cveID := strings.TrimPrefix(strings.ToUpper(f.ID), "CVE-")
		add(cveID+" (NVD)", "https://nvd.nist.gov/vuln/detail/"+cveID)
	}
	for _, cwe := range f.Compliance.CWE {
		num := strings.TrimPrefix(strings.ToUpper(cwe), "CWE-")
		add(cwe, "https://cwe.mitre.org/data/definitions/"+num+".html")
	}
	for _, ow := range f.Compliance.OWASP {
		if strings.HasPrefix(strings.ToUpper(ow), "LLM") {
			add("OWASP "+ow, "https://genai.owasp.org/llm-top-10/")
		} else {
			add("OWASP "+ow, "https://owasp.org/Top10/")
		}
	}
	for _, n := range f.Compliance.NIST {
		if strings.HasPrefix(strings.ToUpper(n), "FIPS-203") {
			add("NIST FIPS 203 (ML-KEM)", "https://csrc.nist.gov/pubs/fips/203/final")
		} else {
			add("NIST "+n, "https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home")
		}
	}
	return refs
}
