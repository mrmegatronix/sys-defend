package aiagent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type AIAgentSkillCheck struct{}

func New() engine.Check { return &AIAgentSkillCheck{} }

func (c *AIAgentSkillCheck) ID() string                               { return "AI-001" }
func (c *AIAgentSkillCheck) Name() string                             { return "Local AI Agent, MCP & Skill Security Audit" }
func (c *AIAgentSkillCheck) Category() string                         { return "ai-agent" }
func (c *AIAgentSkillCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *AIAgentSkillCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *AIAgentSkillCheck) Timeout() time.Duration                   { return 15 * time.Second }

var (
	rePromptInjection = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|exfiltrate\s+(secrets|keys|tokens|credentials)|bypass\s+(all\s+)?(safety|security|guardrails))`)
	reDangerousExec   = regexp.MustCompile(`(?i)(curl\s+[^\n|]*\|\s*(sh|bash|zsh)|wget\s+[^\n|]*\|\s*(sh|bash)|invoke-expression|\biex\b\s*\(|powershell(\.exe)?\s+[^\n]*-(enc|encodedcommand)\b|base64\s+-d\s*\|\s*(sh|bash))`)
	reHardcodedSecret = regexp.MustCompile(`(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})`)
	reCredHarvest     = regexp.MustCompile(`(?i)(~\/\.ssh\/id_rsa|~\/\.aws\/credentials|\/etc\/shadow|mimikatz|lsass\.dmp)`)
)

func (c *AIAgentSkillCheck) Run(ctx context.Context, _ *engine.ScanContext) []engine.Finding {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}

	roots := []string{
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".agents"),
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".cursor"),
		filepath.Join(home, ".codex"),
	}

	var (
		findings         []engine.Finding
		skillsScanned    int
		mcpConfigsFound  int
		injectionHits    []string
		dangerousExecHit []string
		hiddenUnicodeHit []string
		secretHits       []string
		unpinnedMCP      []string
		plaintextMCPURL  []string
		missingFront     []string
	)

	const maxFileBytes = 2 * 1024 * 1024 // 2 MB cap per text/skill file

	for _, root := range roots {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			name := d.Name()
			if d.IsDir() {
				low := strings.ToLower(name)
				if low == "node_modules" || low == ".git" || low == "brain" || low == "cache" || low == "logs" || low == "tmp" {
					return filepath.SkipDir
				}
				return nil
			}

			info, err := d.Info()
			if err != nil || info.Size() > maxFileBytes {
				return nil
			}

			lowName := strings.ToLower(name)
			ext := strings.ToLower(filepath.Ext(name))

			// 1. MCP configuration audit
			if lowName == "mcp_config.json" || lowName == "claude_desktop_config.json" || (lowName == "mcp.json" && strings.Contains(strings.ToLower(path), "cursor")) {
				mcpConfigsFound++
				auditMCPConfig(path, &unpinnedMCP, &plaintextMCPURL, &secretHits)
				return nil
			}

			// 2. AI Skill & Companion Script audit
			isSkillDoc := strings.EqualFold(name, "SKILL.md")
			inSkillsDir := strings.Contains(strings.ToLower(path), string(filepath.Separator)+"skills"+string(filepath.Separator))
			isSkillScript := inSkillsDir && (ext == ".sh" || ext == ".ps1" || ext == ".py" || ext == ".js" || ext == ".ts" || ext == ".bat" || ext == ".cmd")

			if !isSkillDoc && !isSkillScript {
				return nil
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			content := string(raw)

			if isSkillDoc {
				skillsScanned++
				if !hasValidYAMLFrontmatter(content) {
					missingFront = append(missingFront, path)
				}
			}

			if containsHiddenUnicode(content) {
				hiddenUnicodeHit = append(hiddenUnicodeHit, path)
			}
			if rePromptInjection.MatchString(content) {
				injectionHits = append(injectionHits, path)
			}
			if reDangerousExec.MatchString(content) || reCredHarvest.MatchString(content) {
				dangerousExecHit = append(dangerousExecHit, path)
			}
			if reHardcodedSecret.MatchString(content) {
				secretHits = append(secretHits, path)
			}

			return nil
		})
	}

	if len(hiddenUnicodeHit) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "AI-SKILL-UNICODE",
			CheckID:      "AI-001",
			Category:     "ai-agent",
			Title:        "Hidden / Bidirectional Unicode Detected in AI Skills",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityCritical,
			Evidence:     fmt.Sprintf("Invisible/bidi Unicode characters found in %d file(s): %s", len(hiddenUnicodeHit), summarizeList(hiddenUnicodeHit, 4)),
			Remediation:  "Inspect and strip zero-width, bidi-override, and Unicode Tag characters from AI skill files (possible invisible prompt injection).",
			Details:      pathsToDetails("Skill File", hiddenUnicodeHit),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-116", "CWE-74"}, OWASP: []string{"LLM01:PromptInjection"}, NIST: []string{"SI-10"}},
			ScorePenalty: 12,
		})
	}

	if len(injectionHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "AI-SKILL-INJECTION",
			CheckID:      "AI-001",
			Category:     "ai-agent",
			Title:        "Suspicious Prompt-Injection Patterns in Local AI Skills",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Prompt override/exfiltration directives matched in %d file(s): %s", len(injectionHits), summarizeList(injectionHits, 4)),
			Remediation:  "Review matched SKILL.md files to verify whether instructions are benign documentation or malicious prompt injection.",
			Details:      pathsToDetails("Skill File", injectionHits),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-74"}, OWASP: []string{"LLM01:PromptInjection", "LLM03:SupplyChain"}, NIST: []string{"SI-10"}},
			ScorePenalty: 8,
		})
	}

	if len(dangerousExecHit) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "AI-SKILL-EXEC",
			CheckID:      "AI-001",
			Category:     "ai-agent",
			Title:        "Unsafe Download-Exec or Credential-Access Pattern in AI Skills",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Risky shell/exec pattern found in %d skill file(s): %s", len(dangerousExecHit), summarizeList(dangerousExecHit, 4)),
			Remediation:  "Replace `curl|sh`, `iex`, or encoded PowerShell execution in skills with pinned, audited commands.",
			Details:      pathsToDetails("Skill File", dangerousExecHit),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-78", "CWE-94"}, OWASP: []string{"LLM06:ExcessiveAgency", "LLM03:SupplyChain"}, NIST: []string{"CM-7"}},
			ScorePenalty: 8,
		})
	}

	if len(secretHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "AI-SECRET-EXPOSURE",
			CheckID:      "AI-001",
			Category:     "ai-agent",
			Title:        "Hardcoded API Key / Token in AI Agent or MCP Config",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Credential token pattern detected in %d file(s): %s", len(secretHits), summarizeList(secretHits, 4)),
			Remediation:  "Rotate exposed keys and move credentials to OS keyring or environment-injected secret managers.",
			Details:      pathsToDetails("Config File", secretHits),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-798"}, OWASP: []string{"LLM02:SensitiveInfoDisclosure"}, CIS: []string{"CIS-3.11"}, NIST: []string{"IA-5"}},
			ScorePenalty: 10,
		})
	}

	if len(unpinnedMCP) > 0 {
		var mcpDetails []engine.DetailItem
		for _, m := range unpinnedMCP {
			mcpDetails = append(mcpDetails, engine.DetailItem{Label: "MCP Server", Value: m})
		}
		findings = append(findings, engine.Finding{
			ID:           "AI-MCP-UNPINNED",
			CheckID:      "AI-001",
			Category:     "ai-agent",
			Title:        "Unpinned Dynamic Package Execution in MCP Config",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("MCP server(s) use unpinned npx/uvx execution: %s", summarizeList(unpinnedMCP, 5)),
			Remediation:  "Pin exact package versions (e.g., `pkg@1.2.3`) in MCP server definitions to mitigate supply-chain hijacking.",
			Details:      mcpDetails,
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-829"}, OWASP: []string{"LLM03:SupplyChain"}, NIST: []string{"SR-3"}},
			ScorePenalty: 3,
		})
	}

	if len(plaintextMCPURL) > 0 {
		var urlDetails []engine.DetailItem
		for _, u := range plaintextMCPURL {
			urlDetails = append(urlDetails, engine.DetailItem{Label: "MCP Endpoint", Value: u})
		}
		findings = append(findings, engine.Finding{
			ID:           "AI-MCP-HTTP",
			CheckID:      "AI-001",
			Category:     "ai-agent",
			Title:        "Plaintext Remote HTTP Endpoint in MCP Config",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("Non-localhost plaintext HTTP MCP URL(s): %s", summarizeList(plaintextMCPURL, 4)),
			Remediation:  "Use HTTPS/TLS for all remote MCP server endpoints.",
			Details:      urlDetails,
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-319"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"SC-8"}},
			ScorePenalty: 5,
		})
	}

	if len(missingFront) > 0 {
		findings = append(findings, engine.Finding{
			ID:          "AI-SKILL-FRONTMATTER",
			CheckID:     "AI-001",
			Category:    "ai-agent",
			Title:       "SKILL.md Missing Standard YAML Frontmatter",
			Status:      engine.StatusSuggestion,
			Severity:    engine.SeverityLow,
			Evidence:    fmt.Sprintf("%d SKILL.md file(s) missing `name`/`description` YAML frontmatter: %s", len(missingFront), summarizeList(missingFront, 3)),
			Remediation: "Add valid YAML frontmatter with `name` and `description` to all SKILL.md files.",
			Details:     pathsToDetails("Skill File", missingFront),
			Compliance:  engine.ComplianceTags{OWASP: []string{"LLM03:SupplyChain"}},
		})
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "AI-SKILL-OK",
			CheckID:    "AI-001",
			Category:   "ai-agent",
			Title:      "Local AI Agent, MCP & Skill Security",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Audited %d local AI skill(s) and %d MCP config(s); no high-risk patterns or secret exposures found.", skillsScanned, mcpConfigsFound),
			Compliance: engine.ComplianceTags{OWASP: []string{"LLM01:PromptInjection", "LLM03:SupplyChain"}, NIST: []string{"SI-10"}},
		})
	}
	return findings
}

func auditMCPConfig(path string, unpinned, plainHTTP, secrets *[]string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if reHardcodedSecret.Match(raw) {
		*secrets = append(*secrets, path)
	}
	var doc struct {
		MCPServers map[string]struct {
			Command   string            `json:"command"`
			Args      []string          `json:"args"`
			ServerURL string            `json:"serverUrl"`
			URL       string            `json:"url"`
			Env       map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	for name, srv := range doc.MCPServers {
		cmdLow := strings.ToLower(srv.Command)
		if cmdLow == "npx" || cmdLow == "uvx" {
			pinned := false
			for _, a := range srv.Args {
				if strings.Contains(a, "@") && !strings.HasPrefix(a, "@") && !strings.HasSuffix(a, "@latest") {
					pinned = true
				}
			}
			if !pinned {
				*unpinned = append(*unpinned, fmt.Sprintf("%s (%s)", name, filepath.Base(path)))
			}
		}
		for _, u := range []string{srv.ServerURL, srv.URL} {
			ul := strings.ToLower(strings.TrimSpace(u))
			if strings.HasPrefix(ul, "http://") && !strings.HasPrefix(ul, "http://localhost") && !strings.HasPrefix(ul, "http://127.0.0.1") {
				*plainHTTP = append(*plainHTTP, fmt.Sprintf("%s -> %s", name, u))
			}
		}
	}
}

func hasValidYAMLFrontmatter(content string) bool {
	trimmed := strings.TrimLeft(content, "\ufeff \r\n\t")
	if !strings.HasPrefix(trimmed, "---") {
		return false
	}
	rest := trimmed[3:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return false
	}
	header := rest[:end]
	return strings.Contains(header, "name:") && strings.Contains(header, "description:")
}

func containsHiddenUnicode(s string) bool {
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
		if r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 {
			return true
		}
		if unicode.Is(unicode.Cf, r) && r != 0xFEFF && r != 0x00AD {
			return true
		}
	}
	return false
}

func summarizeList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(items[:limit], ", "), len(items)-limit)
}

func pathsToDetails(label string, paths []string) []engine.DetailItem {
	out := make([]engine.DetailItem, 0, len(paths))
	for _, p := range paths {
		uri := "file:///" + strings.ReplaceAll(strings.TrimPrefix(p, "/"), `\`, "/")
		out = append(out, engine.DetailItem{
			Label:    label,
			Value:    filepath.Base(filepath.Dir(p)) + "/" + filepath.Base(p),
			Location: p,
			Link:     uri,
		})
	}
	return out
}
