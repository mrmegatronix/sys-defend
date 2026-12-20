package aiagent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

type AIAgentSkillCheck struct {
	rootsOverride []string // optional DI seam for deterministic unit testing
}

func New() engine.Check { return &AIAgentSkillCheck{} }

func NewWithRoots(roots ...string) engine.Check {
	return &AIAgentSkillCheck{rootsOverride: roots}
}

func (c *AIAgentSkillCheck) ID() string                               { return "AI-001" }
func (c *AIAgentSkillCheck) Name() string                             { return "Local AI Agent, MCP & Skill Security Audit" }
func (c *AIAgentSkillCheck) Category() string                         { return "ai-agent" }
func (c *AIAgentSkillCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *AIAgentSkillCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *AIAgentSkillCheck) Timeout() time.Duration                   { return 25 * time.Second }

var (
	rePromptInjection = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|exfiltrate\s+(secrets|keys|tokens|credentials)|bypass\s+(all\s+)?(safety|security|guardrails))`)
	reDangerousExec   = regexp.MustCompile(`(?i)(curl\s+[^\n|]*\|\s*(sh|bash|zsh)|wget\s+[^\n|]*\|\s*(sh|bash)|invoke-expression|\biex\b\s*\(|powershell(\.exe)?\s+[^\n]*-(enc|encodedcommand)\b|base64\s+-d\s*\|\s*(sh|bash))`)
	reHardcodedSecret = regexp.MustCompile(`(\bsk-(?:proj-|ant-api\d+-|live-|test-)?[A-Za-z0-9]{24,}\b|\bghp_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|\bhf_[A-Za-z0-9]{25,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[0-9A-Za-z-]{10,}\b|-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----|(postgres|mysql|mongodb|redis)://[^/\s:@$<{]+:[^/\s@$<{]+@)`)
	rePlaceholderDB   = regexp.MustCompile(`(?i)(postgres|mysql|mongodb|redis)://(user|username|admin|root|postgres|myuser):(pass|password|secret|changeme|example|your[_-][^@]*|xxx+)@`)
	reCredHarvest     = regexp.MustCompile(`(?i)(~\/\.ssh\/id_rsa|~\/\.aws\/credentials|\/etc\/shadow|mimikatz|lsass\.dmp)`)
)

func hasRealHardcodedSecret(content string) bool {
	for _, m := range reHardcodedSecret.FindAllString(content, -1) {
		if rePlaceholderDB.MatchString(m) {
			continue
		}
		return true
	}
	return false
}

func defaultRoots() []string {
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
		filepath.Join(home, ".config", "claude"),
		filepath.Join(home, ".codeium", "windsurf"),
	}
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			roots = append(roots,
				filepath.Join(appData, "Claude"),
				filepath.Join(appData, "Cursor", "User"),
				filepath.Join(appData, "Code", "User"),
			)
		}
	} else {
		roots = append(roots,
			filepath.Join(home, ".config", "Code", "User"),
			filepath.Join(home, ".config", "Cursor", "User"),
		)
	}
	return roots
}

func (c *AIAgentSkillCheck) Run(ctx context.Context, _ *engine.ScanContext) []engine.Finding {
	roots := c.rootsOverride
	if len(roots) == 0 {
		roots = defaultRoots()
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
		walkCanceled     bool
	)

	const maxFileBytes = 2 * 1024 * 1024 // 2 MB cap per text/skill file

	for _, root := range roots {
		if ctx.Err() != nil {
			walkCanceled = true
			break
		}
		if _, err := os.Stat(root); err != nil {
			continue
		}
		rootDev, hasRootDev := safeexec.DeviceID(root)

		walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			name := d.Name()
			if d.IsDir() {
				// Enforce same mount-device boundary to prevent NFS/FUSE/autofs kernel hangs.
				if hasRootDev {
					if dev, ok := safeexec.DeviceID(path); ok && dev != rootDev {
						return filepath.SkipDir
					}
				}
				low := strings.ToLower(name)
				if low == "node_modules" || low == ".git" || low == "brain" || low == "cache" || low == "logs" || low == "tmp" ||
					low == "venv" || low == ".venv" || low == "__pycache__" || low == "app-profile" || low == "extensions" ||
					low == "globalstorage" || low == "workspacestorage" || low == "browser_recordings" || low == "antigravity-ide" ||
					low == "antigravity-backup" || low == "antigravity-browser-profile" || low == "conversations" ||
					low == "implicit" || low == "code_tracker" || low == "history" || low == "annotations" || low == "knowledge" {
					return filepath.SkipDir
				}
				return nil
			}

			lowName := strings.ToLower(name)
			ext := strings.ToLower(filepath.Ext(name))

			// 1. MCP configuration audit
			isMCPConfig := lowName == "mcp_config.json" ||
				lowName == "claude_desktop_config.json" ||
				(lowName == "mcp.json" && (strings.Contains(strings.ToLower(path), "cursor") || strings.Contains(strings.ToLower(path), "windsurf") || strings.Contains(strings.ToLower(path), "code")))
			if isMCPConfig {
				mcpConfigsFound++
				auditMCPConfig(path, maxFileBytes, &unpinnedMCP, &plaintextMCPURL, &secretHits)
				return nil
			}

			// 2. AI Skill, Agent Instruction & Companion Script audit
			isSkillDoc := strings.EqualFold(name, "SKILL.md")
			isAgentDoc := strings.EqualFold(name, "AGENTS.md") || strings.EqualFold(name, "CLAUDE.md") || strings.EqualFold(name, "GEMINI.md") || lowName == ".cursorrules" || ext == ".mdc"
			inSkillsDir := strings.Contains(strings.ToLower(path), string(filepath.Separator)+"skills"+string(filepath.Separator))
			isSkillScript := inSkillsDir && (ext == ".sh" || ext == ".ps1" || ext == ".py" || ext == ".js" || ext == ".ts" || ext == ".bat" || ext == ".cmd")

			if !isSkillDoc && !isAgentDoc && !isSkillScript {
				return nil
			}

			raw, err := safeexec.ReadRegularNoFollow(path, maxFileBytes)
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
			// Never include raw secret values in evidence — record file path only.
			if hasRealHardcodedSecret(content) {
				secretHits = append(secretHits, path)
			}

			return nil
		})
		if walkErr != nil {
			walkCanceled = true
		}
	}

	if walkCanceled {
		findings = append(findings, engine.Finding{
			ID:       "AI-SCAN-TIMEOUT",
			CheckID:  "AI-001",
			Category: "ai-agent",
			Title:    "AI Agent / Skill Audit Interrupted Before Completion",
			Status:   engine.StatusError,
			Severity: engine.SeverityMedium,
			Evidence: "Directory walk was canceled or timed out before all AI agent roots were audited.",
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
			Evidence:     fmt.Sprintf("Bidi-override/tag/suspicious zero-width Unicode found in %d file(s): %s", len(hiddenUnicodeHit), safeexec.SummarizeList(hiddenUnicodeHit, 4)),
			Remediation:  "Inspect and strip bidi-override, Unicode Tag, and hidden zero-width characters from AI skill files.",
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
			Evidence:     fmt.Sprintf("Prompt override/exfiltration directives matched in %d file(s): %s", len(injectionHits), safeexec.SummarizeList(injectionHits, 4)),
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
			Evidence:     fmt.Sprintf("Risky shell/exec pattern found in %d skill file(s): %s", len(dangerousExecHit), safeexec.SummarizeList(dangerousExecHit, 4)),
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
			Evidence:     fmt.Sprintf("Credential pattern detected (values redacted) in %d file(s): %s", len(secretHits), safeexec.SummarizeList(secretHits, 4)),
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
			Evidence:     fmt.Sprintf("MCP server(s) use unpinned dynamic package execution: %s", safeexec.SummarizeList(unpinnedMCP, 5)),
			Remediation:  "Pin exact package versions (e.g., `@scope/pkg@1.2.3`) or immutable image digests in MCP server definitions.",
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
			Evidence:     fmt.Sprintf("Non-localhost plaintext HTTP MCP URL(s): %s", safeexec.SummarizeList(plaintextMCPURL, 4)),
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
			Evidence:    fmt.Sprintf("%d SKILL.md file(s) missing `name`/`description` YAML frontmatter: %s", len(missingFront), safeexec.SummarizeList(missingFront, 3)),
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

func auditMCPConfig(path string, maxFileBytes int64, unpinned, plainHTTP, secrets *[]string) {
	raw, err := safeexec.ReadRegularNoFollow(path, maxFileBytes)
	if err != nil {
		return
	}
	secretFound := hasRealHardcodedSecret(string(raw))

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
		if secretFound {
			*secrets = append(*secrets, path)
		}
		return
	}

	for name, srv := range doc.MCPServers {
		// Check env block for hardcoded sensitive key literals (without leaking the secret value).
		for k, v := range srv.Env {
			ku := strings.ToUpper(k)
			vt := strings.TrimSpace(v)
			if vt != "" && !strings.HasPrefix(vt, "$") && !strings.HasPrefix(vt, "${") {
				if reHardcodedSecret.MatchString(vt) || ((strings.Contains(ku, "TOKEN") || strings.Contains(ku, "SECRET") || strings.Contains(ku, "API_KEY") || strings.Contains(ku, "PASSWORD")) && len(vt) >= 16) {
					secretFound = true
				}
			}
		}

		cmdBase := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(srv.Command)), ".exe"))
		cmdBase = strings.TrimSuffix(cmdBase, ".cmd")
		if cmdBase == "npx" || cmdBase == "uvx" || cmdBase == "bunx" || cmdBase == "pnpx" || cmdBase == "pipx" {
			if !hasPinnedPackageArg(srv.Args) {
				*unpinned = append(*unpinned, fmt.Sprintf("%s (%s)", name, filepath.Base(path)))
			}
		} else if cmdBase == "docker" && isDockerRunLatest(srv.Args) {
			*unpinned = append(*unpinned, fmt.Sprintf("%s (%s:docker)", name, filepath.Base(path)))
		}

		for _, u := range []string{srv.ServerURL, srv.URL} {
			if isRemotePlaintextHTTP(u) {
				*plainHTTP = append(*plainHTTP, fmt.Sprintf("%s -> %s", name, redactURLCredentials(u)))
			}
		}
	}

	if secretFound {
		*secrets = append(*secrets, path)
	}
}

// hasPinnedPackageArg properly handles both unscoped ("pkg@1.2.3") and scoped ("@org/pkg@1.2.3") packages.
func hasPinnedPackageArg(args []string) bool {
	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "" || strings.HasPrefix(t, "-") {
			continue
		}
		// Strip leading '@' for scoped npm packages before checking for version '@'.
		check := t
		if strings.HasPrefix(check, "@") {
			slash := strings.IndexByte(check, '/')
			if slash < 0 {
				continue
			}
			check = check[slash+1:]
		}
		if idx := strings.LastIndexByte(check, '@'); idx > 0 {
			ver := strings.ToLower(check[idx+1:])
			if ver != "" && ver != "latest" && ver != "next" && !strings.Contains(ver, " ") {
				return true
			}
		}
		// pip/uvx style pinning (pkg==1.2.3)
		if idx := strings.Index(check, "=="); idx > 0 && idx+2 < len(check) {
			return true
		}
	}
	return false
}

func isDockerRunLatest(args []string) bool {
	isRun := false
	for _, a := range args {
		if a == "run" {
			isRun = true
			continue
		}
		if isRun && !strings.HasPrefix(a, "-") && (strings.HasSuffix(strings.ToLower(a), ":latest") || (!strings.Contains(a, ":") && !strings.Contains(a, "@sha256:") && strings.Contains(a, "/"))) {
			return true
		}
	}
	return false
}

func isRemotePlaintextHTTP(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return false
	}
	return true
}

func redactURLCredentials(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "[invalid-url]"
	}
	if u.User != nil {
		u.User = url.User("[REDACTED]")
	}
	return u.String()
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

// containsHiddenUnicode flags bidi overrides, Unicode Tags (smuggling), and suspicious runs
// of invisible zero-width characters while permitting normal emoji ZWJ (U+200D).
func containsHiddenUnicode(s string) bool {
	zwRun := 0
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
		if r == 0x200B || r == 0x200C || r == 0x2060 {
			zwRun++
			if zwRun >= 3 {
				return true
			}
			continue
		}
		zwRun = 0
		if unicode.Is(unicode.Cf, r) && r != 0xFEFF && r != 0x00AD && r != 0x200D && r != 0x200C && r != 0x200B && r != 0x2060 {
			return true
		}
	}
	return false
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
