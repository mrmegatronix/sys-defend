package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

//go:embed report.html
var htmlTemplateSrc string

func PrintCLI(w io.Writer, r *engine.ScanReport) {
	fmt.Fprintf(w, "\n=== sys-defend v%s | Host Security & Posture Audit ===\n", r.ToolVersion)
	fmt.Fprintf(w, "Host:            %s (%s / %s)\n", r.Host.Hostname, r.Host.OSVersion, r.Host.Arch)
	fmt.Fprintf(w, "Privilege:       %s | Coverage: %.1f%% (%d/%d checks)\n", r.Privilege, r.CoveragePct, r.Summary.ExecutedChecks, r.Summary.TotalChecks)
	fmt.Fprintf(w, "Hardening Index: %d / 100 | Duration: %dms\n", r.HardeningIndex, r.DurationMs)
	if r.Intel.Loaded {
		fmt.Fprintf(w, "Threat Intel:    Loaded (%d CVEs, %d KEVs, %d IOCs | Age: %dd | Verified: %v)\n",
			r.Intel.CVECount, r.Intel.KEVCount, r.Intel.IOCCount, r.Intel.AgeDays, r.Intel.Verified)
	} else {
		fmt.Fprintf(w, "Threat Intel:    Offline baseline only (%s)\n", r.Intel.Warning)
	}
	if r.Ledger != nil {
		fmt.Fprintf(w, "Audit Ledger:    #%d | Merkle: %s... | Ed25519 Signed\n", r.Ledger.Index, r.Ledger.MerkleRoot[:16])
	}

	if len(r.AttackPaths) > 0 {
		fmt.Fprintf(w, "\n[!] Composite Attack Paths (%d)\n", len(r.AttackPaths))
		for _, ap := range r.AttackPaths {
			fmt.Fprintf(w, "  - [%s] %s: %s (%s)\n", ap.Severity, ap.ID, ap.Title, strings.Join(ap.FindingIDs, ", "))
		}
	}

	fmt.Fprintf(w, "\n[+] Category Scores\n")
	cats := make([]string, 0, len(r.CategoryScores))
	for c := range r.CategoryScores {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, c := range cats {
		fmt.Fprintf(w, "  - %-12s %3d / 100\n", c, r.CategoryScores[c])
	}

	fmt.Fprintf(w, "\n[+] Findings (%d total | Critical:%d Warning:%d Suggestion:%d OK:%d Skipped:%d)\n",
		len(r.Findings), r.Summary.Critical, r.Summary.Warnings, r.Summary.Suggestions, r.Summary.OK, r.Summary.SkippedPrivilege)

	curCat := ""
	for _, f := range r.Findings {
		if f.Category != curCat {
			curCat = f.Category
			fmt.Fprintf(w, "\n  -- %s --\n", strings.ToUpper(curCat))
		}
		fmt.Fprintf(w, "  [%-17s] %-22s %s\n", f.Status, f.ID, f.Title)
		if f.Evidence != "" {
			fmt.Fprintf(w, "      Evidence:    %s\n", f.Evidence)
		}
		if f.Remediation != "" && f.Status != engine.StatusOK {
			fmt.Fprintf(w, "      Remediation: %s\n", f.Remediation)
		}
		tags := formatCompliance(f.Compliance)
		if tags != "" {
			fmt.Fprintf(w, "      Compliance:  %s\n", tags)
		}
	}
	fmt.Fprintln(w)
}

func formatCompliance(c engine.ComplianceTags) string {
	var parts []string
	if len(c.CWE) > 0 {
		parts = append(parts, strings.Join(c.CWE, ","))
	}
	if len(c.OWASP) > 0 {
		parts = append(parts, strings.Join(c.OWASP, ","))
	}
	if len(c.CIS) > 0 {
		parts = append(parts, strings.Join(c.CIS, ","))
	}
	if len(c.NIST) > 0 {
		parts = append(parts, "NIST:"+strings.Join(c.NIST, ","))
	}
	return strings.Join(parts, " | ")
}

func WriteJSON(path string, r *engine.ScanReport) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func WriteHTML(path string, r *engine.ScanReport) error {
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"join":  strings.Join,
		"lower": strings.ToLower,
		"upper": strings.ToUpper,
		"pct": func(part, total int) float64 {
			if total <= 0 {
				return 0
			}
			return (float64(part) / float64(total)) * 100.0
		},
		"scoreClass": func(score int) string {
			if score >= 85 {
				return "sc-high"
			}
			if score >= 65 {
				return "sc-med"
			}
			return "sc-low"
		},
		"short": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n] + "..."
		},
	}).Parse(htmlTemplateSrc)
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return tmpl.Execute(f, r)
}

type DiffResult struct {
	ScoreDelta    int              `json:"score_delta"`
	CoverageDelta float64          `json:"coverage_delta"`
	NewFindings   []engine.Finding `json:"new_findings"`
	FixedFindings []engine.Finding `json:"fixed_findings"`
}

func DiffFiles(basePath, currPath string) (*DiffResult, error) {
	b1, err := os.ReadFile(basePath)
	if err != nil {
		return nil, err
	}
	b2, err := os.ReadFile(currPath)
	if err != nil {
		return nil, err
	}
	var base, curr engine.ScanReport
	if err := json.Unmarshal(b1, &base); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b2, &curr); err != nil {
		return nil, err
	}

	baseMap := map[string]engine.Finding{}
	for _, f := range base.Findings {
		if f.Status != engine.StatusOK {
			baseMap[f.ID] = f
		}
	}
	currMap := map[string]engine.Finding{}
	for _, f := range curr.Findings {
		if f.Status != engine.StatusOK {
			currMap[f.ID] = f
		}
	}

	res := &DiffResult{
		ScoreDelta:    curr.HardeningIndex - base.HardeningIndex,
		CoverageDelta: curr.CoveragePct - base.CoveragePct,
	}
	for id, f := range currMap {
		if _, existed := baseMap[id]; !existed {
			res.NewFindings = append(res.NewFindings, f)
		}
	}
	for id, f := range baseMap {
		if _, exists := currMap[id]; !exists {
			res.FixedFindings = append(res.FixedFindings, f)
		}
	}
	return res, nil
}
