package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

//go:embed report.html
var htmlTemplateSrc string

var (
	htmlTmplOnce sync.Once
	htmlTmpl     *template.Template
	htmlTmplErr  error
)

type CLIOptions struct {
	OnlyIssues bool
}

func shortStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func PrintCLI(w io.Writer, r *engine.ScanReport) {
	PrintCLIWithOptions(w, r, CLIOptions{})
}

func PrintCLIWithOptions(w io.Writer, r *engine.ScanReport, opts CLIOptions) {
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
		fmt.Fprintf(w, "Audit Ledger:    #%d | Merkle: %s | Anchor: %s | Ed25519 Signed\n",
			r.Ledger.Index, shortStr(r.Ledger.MerkleRoot, 16), shortStr(r.Ledger.AnchorDigest, 16))
	} else if r.LedgerError != "" {
		fmt.Fprintf(w, "Audit Ledger:    WRITE FAILED (%s)\n", r.LedgerError)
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

	var upgrades []engine.Finding
	for _, f := range r.Findings {
		if f.Status == engine.StatusSuggestion {
			upgrades = append(upgrades, f)
		}
	}
	if len(upgrades) > 0 {
		fmt.Fprintf(w, "\n[+] Upgrades (%d Hardening Suggestions)\n", len(upgrades))
		for _, u := range upgrades {
			fmt.Fprintf(w, "  * %-22s %s\n", u.ID, u.Title)
			if u.Remediation != "" {
				fmt.Fprintf(w, "      Upgrade: %s\n", indentLines(u.Remediation, "               "))
			}
		}
	}

	fmt.Fprintf(w, "\n[+] Findings (%d total | Critical:%d Warning:%d Suggestion:%d OK:%d Skipped:%d Error:%d)\n",
		len(r.Findings), r.Summary.Critical, r.Summary.Warnings, r.Summary.Suggestions, r.Summary.OK, r.Summary.SkippedPrivilege, r.Summary.Errors)

	// Sort copy by category then severity descending for readable CLI triage.
	ordered := make([]engine.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if opts.OnlyIssues && f.Status == engine.StatusOK {
			continue
		}
		ordered = append(ordered, f)
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Category != ordered[j].Category {
			return ordered[i].Category < ordered[j].Category
		}
		ri, rj := statusOrder(ordered[i].Status), statusOrder(ordered[j].Status)
		if ri != rj {
			return ri > rj
		}
		return ordered[i].ID < ordered[j].ID
	})

	curCat := ""
	for _, f := range ordered {
		if f.Category != curCat {
			curCat = f.Category
			fmt.Fprintf(w, "\n  -- %s --\n", strings.ToUpper(curCat))
		}
		fmt.Fprintf(w, "  [%-17s] %-24s %s\n", f.Status, f.ID, f.Title)
		if f.Evidence != "" {
			fmt.Fprintf(w, "      Evidence:    %s\n", indentLines(f.Evidence, "                   "))
		}
		if f.Remediation != "" && f.Status != engine.StatusOK {
			fmt.Fprintf(w, "      Remediation: %s\n", indentLines(f.Remediation, "                   "))
		}
		tags := formatCompliance(f.Compliance)
		if tags != "" {
			fmt.Fprintf(w, "      Compliance:  %s\n", tags)
		}
	}
	fmt.Fprintln(w)
}

func indentLines(s, prefix string) string {
	return strings.ReplaceAll(s, "\n", "\n"+prefix)
}

func statusOrder(s engine.Status) int {
	switch s {
	case engine.StatusCritical:
		return 5
	case engine.StatusError:
		return 4
	case engine.StatusWarning:
		return 3
	case engine.StatusSuggestion:
		return 2
	case engine.StatusSkippedPrivilege:
		return 1
	default:
		return 0
	}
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
	return safeexec.AtomicWriteFile(path, b, 0o600)
}

var moduleDisplayNames = map[string]string{
	"ai-agent":    "AI Agent & Skills",
	"cryptoscope": "CryptoScope",
	"cve":         "CVE & CISA KEV",
	"exploits":    "LPE & Hardening",
	"firewall":    "Host Firewall",
	"hardening":   "Host Hardening",
	"malware":     "Malware & IOC",
	"netscan":     "Nmap, VPN & GeoIP",
	"network":     "Network Posture",
	"pqc":         "PQC Readiness",
	"procsec":     "Process Security",
	"updates":     "OS & App Updates",
}

func getHTMLTemplate() (*template.Template, error) {
	htmlTmplOnce.Do(func() {
		htmlTmpl, htmlTmplErr = template.New("report").Funcs(template.FuncMap{
			"join":  strings.Join,
			"lower": strings.ToLower,
			"upper": strings.ToUpper,
			"modLabel": func(slug string) string {
				if v, ok := moduleDisplayNames[strings.ToLower(slug)]; ok {
					return v
				}
				return strings.ToUpper(slug)
			},
			"statusLabel": func(s engine.Status) string {
				if s == engine.StatusSkippedPrivilege {
					return "SKIPPED (PRIV)"
				}
				return string(s)
			},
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
			"short": shortStr,
		}).Parse(htmlTemplateSrc)
	})
	return htmlTmpl, htmlTmplErr
}

func WriteHTML(path string, r *engine.ScanReport) error {
	tmpl, err := getHTMLTemplate()
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, r); err != nil {
		return err
	}
	return safeexec.AtomicWriteFile(path, buf.Bytes(), 0o600)
}

type DiffResult struct {
	ScoreDelta        int              `json:"score_delta"`
	CoverageDelta     float64          `json:"coverage_delta"`
	NewFindings       []engine.Finding `json:"new_findings"`
	RegressedFindings []engine.Finding `json:"regressed_findings,omitempty"`
	FixedFindings     []engine.Finding `json:"fixed_findings"`
}

func findingDiffKey(f engine.Finding) string {
	return f.ID + "\x00" + f.AssetRef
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
	baseByID := map[string]engine.Finding{}
	for _, f := range base.Findings {
		if f.Status != engine.StatusOK {
			baseMap[findingDiffKey(f)] = f
			if prev, ok := baseByID[f.ID]; !ok || statusOrder(f.Status) > statusOrder(prev.Status) {
				baseByID[f.ID] = f
			}
		}
	}
	currMap := map[string]engine.Finding{}
	for _, f := range curr.Findings {
		if f.Status != engine.StatusOK {
			currMap[findingDiffKey(f)] = f
		}
	}

	res := &DiffResult{
		ScoreDelta:    curr.HardeningIndex - base.HardeningIndex,
		CoverageDelta: curr.CoveragePct - base.CoveragePct,
	}
	for key, f := range currMap {
		if prev, existed := baseMap[key]; !existed {
			if prevID, sameID := baseByID[f.ID]; sameID && statusOrder(f.Status) > statusOrder(prevID.Status) {
				res.RegressedFindings = append(res.RegressedFindings, f)
			} else {
				res.NewFindings = append(res.NewFindings, f)
			}
		} else if statusOrder(f.Status) > statusOrder(prev.Status) {
			res.RegressedFindings = append(res.RegressedFindings, f)
		}
	}
	for key, f := range baseMap {
		if _, exists := currMap[key]; !exists {
			res.FixedFindings = append(res.FixedFindings, f)
		}
	}

	sortFindings := func(s []engine.Finding) {
		sort.Slice(s, func(i, j int) bool {
			if s[i].ID != s[j].ID {
				return s[i].ID < s[j].ID
			}
			if s[i].AssetRef != s[j].AssetRef {
				return s[i].AssetRef < s[j].AssetRef
			}
			return s[i].Evidence < s[j].Evidence
		})
	}
	sortFindings(res.NewFindings)
	sortFindings(res.RegressedFindings)
	sortFindings(res.FixedFindings)
	return res, nil
}
