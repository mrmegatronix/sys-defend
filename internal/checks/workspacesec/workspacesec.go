package workspacesec

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

// WorkspaceSecCheck ports high-value static security checks from nikkos-d-check:
// committed secret files, POSIX key permissions, manifest creds, disguised ELF/PE binaries,
// URL/DB URI credentials, and Luhn-validated exposed credit card numbers.
type WorkspaceSecCheck struct {
	rootOverride string
}

func New() engine.Check { return &WorkspaceSecCheck{} }

func NewWithRoot(root string) engine.Check { return &WorkspaceSecCheck{rootOverride: root} }

func (c *WorkspaceSecCheck) ID() string                               { return "WS-001" }
func (c *WorkspaceSecCheck) Name() string                             { return "Workspace & Repository Security Audit (nikkos-d-check)" }
func (c *WorkspaceSecCheck) Category() string                         { return "workspace" }
func (c *WorkspaceSecCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *WorkspaceSecCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *WorkspaceSecCheck) Timeout() time.Duration                   { return 15 * time.Second }

var (
	reManifestCred = regexp.MustCompile(`(?i)(?:password|passwd|admin_pass|root_password|secret_key|api_key)\s*[:=]\s*["']?([^\s"'${}]{6,})["']?`)
	rePlaceholder  = regexp.MustCompile(`(?i)^(placeholder|password|changeme|example|your[_-]|xxx+|\*{3,}|\$\{[^}]+\})$`)
	reDBURICred    = regexp.MustCompile(`(?i)(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\s/@:]+:[^\s/@:]+@[^\s"']+`)
	reCreditCard   = regexp.MustCompile(`\b(?:4\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}|5[1-5]\d{2}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4})\b`)
)

func (c *WorkspaceSecCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	root := c.rootOverride
	if root == "" && sc != nil {
		root = strings.TrimSpace(sc.Options.WorkspacePath)
	}
	if root == "" {
		if wd, err := os.Getwd(); err == nil {
			root = wd
		}
	}
	if root == "" {
		return nil
	}
	if _, err := os.Stat(root); err != nil {
		return nil
	}

	var (
		sensitiveFiles    []engine.DetailItem
		badPerms          []engine.DetailItem
		manifestCreds     []engine.DetailItem
		disguisedBinaries []engine.DetailItem
		dbCreds           []engine.DetailItem
		piiCards          []engine.DetailItem
		filesScanned      int
	)

	const maxFiles = 2500
	const maxFileBytes = 512 * 1024

	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "dist": true, "build": true, "vendor": true,
		"venv": true, ".venv": true, "__pycache__": true, "reports": true, "scans": true,
	}

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		name := d.Name()
		low := strings.ToLower(name)
		if d.IsDir() {
			if skipDirs[low] {
				return filepath.SkipDir
			}
			return nil
		}
		filesScanned++
		if filesScanned > maxFiles {
			return filepath.SkipAll
		}

		rel, _ := filepath.Rel(root, path)
		if rel == "" {
			rel = path
		}
		ext := strings.ToLower(filepath.Ext(name))

		// 1. Committed sensitive files (.env, SSH keys, tfstate, .htpasswd)
		if low == ".env" || (strings.HasPrefix(low, ".env.") && !strings.HasSuffix(low, ".example") && !strings.HasSuffix(low, ".sample")) {
			sensitiveFiles = append(sensitiveFiles, engine.DetailItem{Label: "Env File", Value: rel, Location: path})
		} else if low == "id_rsa" || low == "id_ed25519" || low == "id_ecdsa" || low == "id_dsa" {
			sensitiveFiles = append(sensitiveFiles, engine.DetailItem{Label: "SSH Private Key", Value: rel, Location: path})
		} else if low == "terraform.tfstate" || strings.HasSuffix(low, ".tfstate") || low == ".htpasswd" {
			sensitiveFiles = append(sensitiveFiles, engine.DetailItem{Label: "Sensitive State/Auth", Value: rel, Location: path})
		}

		// 2. POSIX world-readable private key check (skip NTFS/FUSE 0777 mounts where all files appear 0777)
		if runtime.GOOS != "windows" && (ext == ".pem" || ext == ".key" || ext == ".p12" || low == "id_rsa" || low == "id_ed25519") {
			if st, statErr := os.Stat(path); statErr == nil {
				mode := st.Mode().Perm()
				if mode != 0o777 && mode&0o004 != 0 {
					badPerms = append(badPerms, engine.DetailItem{Label: fmt.Sprintf("mode %04o", mode), Value: rel, Location: path})
				}
			}
		}

		// 3. Disguised ELF/PE binaries inside web/text source files
		if ext == ".js" || ext == ".json" || ext == ".html" || ext == ".css" || ext == ".svg" {
			if f, info, oerr := safeexec.OpenRegularNoFollow(path); oerr == nil {
				var hdr [4]byte
				n := 0
				if info.Size() >= 4 {
					n, _ = io.ReadFull(f, hdr[:])
				}
				_ = f.Close()
				if n == 4 && (bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'}) || (hdr[0] == 'M' && hdr[1] == 'Z')) {
					disguisedBinaries = append(disguisedBinaries, engine.DetailItem{Label: "Binary Header", Value: rel, Location: path})
					return nil
				}
			}
		}

		// 4. Text-based manifest / DB URI / Luhn CC checks
		isManifest := low == "dockerfile" || low == "docker-compose.yml" || low == "docker-compose.yaml" || ext == ".yml" || ext == ".yaml"
		isSource := ext == ".js" || ext == ".mjs" || ext == ".ts" || ext == ".html" || ext == ".json" || ext == ".py" || ext == ".env"
		if !isManifest && !isSource {
			return nil
		}
		// Avoid self-matching test fixtures or scanner rule files
		if strings.Contains(low, "_test.") || strings.Contains(low, "rules_builtin") || strings.Contains(low, "rules_db") {
			return nil
		}

		raw, rerr := safeexec.ReadRegularNoFollow(path, maxFileBytes)
		if rerr != nil || len(raw) == 0 {
			return nil
		}
		text := string(raw)

		if isManifest {
			if m := reManifestCred.FindStringSubmatch(text); len(m) >= 2 && !rePlaceholder.MatchString(m[1]) {
				manifestCreds = append(manifestCreds, engine.DetailItem{Label: "Manifest Secret", Value: rel, Location: path})
			}
		}
		if reDBURICred.MatchString(text) {
			dbCreds = append(dbCreds, engine.DetailItem{Label: "DB URI Cred", Value: rel, Location: path})
		}
		if matches := reCreditCard.FindAllString(text, 4); len(matches) > 0 {
			for _, cc := range matches {
				if isValidLuhn(cc) {
					piiCards = append(piiCards, engine.DetailItem{Label: "Luhn CC", Value: rel, Location: path})
					break
				}
			}
		}
		return nil
	})

	var findings []engine.Finding
	if len(sensitiveFiles) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "WS-SENSITIVE-FILES",
			CheckID:      "WS-001",
			Category:     "workspace",
			Title:        "Sensitive Secret / Key Files Present in Workspace",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%d sensitive file(s) (.env, private keys, tfstate, .htpasswd) detected in %s.", len(sensitiveFiles), root),
			Remediation:  "Remove secret files from repository tree, rotate exposed keys, and add patterns to .gitignore.",
			Details:      capDetails(sensitiveFiles, 25),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-798"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"IA-5"}},
			ScorePenalty: 15,
		})
	}
	if len(badPerms) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "WS-WORLD-READABLE-KEYS",
			CheckID:      "WS-001",
			Category:     "workspace",
			Title:        "World-Readable Private Key / Certificate Files",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%d private key/cert file(s) are readable by other local users.", len(badPerms)),
			Remediation:  "Restrict permissions with `chmod 600 <file>`.",
			Details:      capDetails(badPerms, 25),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-732"}, NIST: []string{"AC-6"}},
			ScorePenalty: 10,
		})
	}
	if len(disguisedBinaries) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "WS-DISGUISED-BINARY",
			CheckID:      "WS-001",
			Category:     "workspace",
			Title:        "Disguised Executable Binary Inside Source File",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityCritical,
			Evidence:     fmt.Sprintf("%d source file(s) contain ELF or PE/MZ executable headers.", len(disguisedBinaries)),
			Remediation:  "Inspect and quarantine disguised binary files immediately.",
			Details:      capDetails(disguisedBinaries, 25),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, NIST: []string{"SI-3"}},
			ScorePenalty: 20,
		})
	}
	if len(manifestCreds) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "WS-MANIFEST-SECRETS",
			CheckID:      "WS-001",
			Category:     "workspace",
			Title:        "Plaintext Credentials in Docker / YAML Manifests",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%d manifest file(s) appear to contain hardcoded credentials.", len(manifestCreds)),
			Remediation:  "Inject credentials via environment variables or a secrets manager instead of plaintext YAML/Dockerfile values.",
			Details:      capDetails(manifestCreds, 25),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-798"}, NIST: []string{"IA-5"}},
			ScorePenalty: 10,
		})
	}
	if len(dbCreds) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "WS-DB-URI-CREDS",
			CheckID:      "WS-001",
			Category:     "workspace",
			Title:        "Database Connection URI With Embedded Credentials",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%d file(s) contain database URIs with embedded passwords.", len(dbCreds)),
			Remediation:  "Move database URIs to environment variables or secret vault.",
			Details:      capDetails(dbCreds, 25),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-798"}, NIST: []string{"IA-5"}},
			ScorePenalty: 12,
		})
	}
	if len(piiCards) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "WS-EXPOSED-PII-CC",
			CheckID:      "WS-001",
			Category:     "workspace",
			Title:        "Luhn-Valid Credit Card Number Detected in Source",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityCritical,
			Evidence:     fmt.Sprintf("%d file(s) contain Luhn-valid payment card patterns.", len(piiCards)),
			Remediation:  "Remove raw payment card numbers from source and use tokenized payment gateways.",
			Details:      capDetails(piiCards, 25),
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-359"}, NIST: []string{"SC-28"}},
			ScorePenalty: 15,
		})
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "WS-OK",
			CheckID:    "WS-001",
			Category:   "workspace",
			Title:      "Workspace & Repository Security Audit",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Audited %d workspace file(s) in %s; no exposed secret files, disguised binaries, or hardcoded DB URIs found.", filesScanned, root),
			Compliance: engine.ComplianceTags{NIST: []string{"CM-8", "SI-3"}},
		})
	}
	return findings
}

func capDetails(in []engine.DetailItem, max int) []engine.DetailItem {
	if len(in) <= max {
		return in
	}
	return in[:max]
}

func isValidLuhn(s string) bool {
	var digits []int
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
