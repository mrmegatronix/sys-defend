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
		skippedPriv     int
		categoryPenalty = map[string]int{}
		categoryPresent = map[string]bool{}
	)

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
			defer mu.Unlock()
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
