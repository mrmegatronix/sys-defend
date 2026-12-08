package cryptoscope

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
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

type CryptoScopeCheck struct {
	sshDirOverride string // optional DI seam for tests
}

func New() engine.Check { return &CryptoScopeCheck{} }

func (c *CryptoScopeCheck) ID() string                               { return "CRYPTO-001" }
func (c *CryptoScopeCheck) Name() string                             { return "CryptoScope — Cryptographic Posture, Keys & Weak Cipher Audit" }
func (c *CryptoScopeCheck) Category() string                         { return "cryptoscope" }
func (c *CryptoScopeCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *CryptoScopeCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *CryptoScopeCheck) Timeout() time.Duration                   { return 15 * time.Second }

var (
	reWeakAlgo  = regexp.MustCompile(`(?i)\b(md5|sha1|des-cbc|3des|rc4|aes-128-ecb|aes-256-ecb|sslv3|tlsv1\.0|tlsv1\.1|tls_rsa_with_rc4)\b`)
	reUnencKey  = regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	rePQCSignal = regexp.MustCompile(`(?i)\b(ml-kem|mlkem|ml-dsa|mldsa|slh-dsa|kyber|dilithium|x25519mlkem768)\b`)
)

func (c *CryptoScopeCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	var findings []engine.Finding

	// 1. Audit local SSH keys (~/.ssh) for weak permissions, DSA/weak RSA, and unencrypted private keys
	sshDir := c.sshDirOverride
	if sshDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			sshDir = filepath.Join(home, ".ssh")
		}
	}
	if sshDir != "" {
		findings = append(findings, AuditSSHDir(sshDir)...)
	}

	// 2. Audit target directory (if --cryptoscope-path supplied) for weak crypto primitives, certs & PQC readiness
	if target := strings.TrimSpace(sc.Options.CryptoScopePath); target != "" {
		findings = append(findings, ScanPath(ctx, target)...)
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "CRYPTO-OK",
			CheckID:    "CRYPTO-001",
			Category:   "cryptoscope",
			Title:      "CryptoScope Key & Cipher Hygiene",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "SSH key permissions and key types passed; pass `--cryptoscope-path <dir>` or run `sys-defend cryptoscope <dir>` to scan code/configs/certs.",
			Compliance: engine.ComplianceTags{NIST: []string{"SC-12", "SC-13"}},
		})
	}
	return findings
}

// AuditSSHDir inspects SSH private keys for loose permissions (>0600), legacy DSA keys, and small RSA keys (<2048-bit).
func AuditSSHDir(sshDir string) []engine.Finding {
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return nil
	}
	var weakPerms, weakKeys []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		low := strings.ToLower(name)
		if strings.HasSuffix(low, ".pub") || low == "known_hosts" || low == "known_hosts.old" || low == "authorized_keys" || low == "config" {
			continue
		}
		full := filepath.Join(sshDir, name)
		raw, err := safeexec.ReadRegularNoFollow(full, 64*1024)
		if err != nil || !reUnencKey.Match(raw) {
			continue
		}
		if runtime.GOOS != "windows" {
			if info, err := os.Stat(full); err == nil && info.Mode().Perm()&0o077 != 0 {
				weakPerms = append(weakPerms, fmt.Sprintf("%s (%04o)", name, info.Mode().Perm()))
			}
		}
		if strings.Contains(string(raw), "BEGIN DSA PRIVATE KEY") {
			weakKeys = append(weakKeys, name+" (DSA)")
			continue
		}
		if blk, _ := pem.Decode(raw); blk != nil && blk.Type == "RSA PRIVATE KEY" {
			if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil && k.N.BitLen() < 2048 {
				weakKeys = append(weakKeys, fmt.Sprintf("%s (RSA-%d)", name, k.N.BitLen()))
			}
		}
	}

	var findings []engine.Finding
	if len(weakPerms) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "CRYPTO-SSH-PERMS",
			CheckID:      "CRYPTO-001",
			Category:     "cryptoscope",
			Title:        "SSH Private Key Has Overly Permissive Permissions",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("SSH private key(s) accessible by group/others: %s", strings.Join(weakPerms, ", ")),
			Remediation:  "Restrict private key permissions via `chmod 600 ~/.ssh/<key>`.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-732"}, CIS: []string{"CIS-5.2"}, NIST: []string{"SC-12"}},
			ScorePenalty: 12,
		})
	}
	if len(weakKeys) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "CRYPTO-SSH-WEAKKEY",
			CheckID:      "CRYPTO-001",
			Category:     "cryptoscope",
			Title:        "Deprecated or Undersized SSH Private Key Detected",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Weak SSH key(s): %s", strings.Join(weakKeys, ", ")),
			Remediation:  "Migrate to Ed25519 (`ssh-keygen -t ed25519`) and revoke deprecated DSA/RSA<2048 keys.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-326"}, NIST: []string{"SC-12", "SC-13"}},
			ScorePenalty: 8,
		})
	}
	return findings
}

// ScanPath performs a CryptoScope cryptographic inventory across source files, configs, and certificates.
func ScanPath(ctx context.Context, root string) []engine.Finding {
	const maxFiles = 500
	const maxFileSize = 1024 * 1024
	var (
		weakAlgoHits []string
		weakCertHits []string
		expiredCerts []string
		pqcReadyHits int
		filesScanned int
	)

	rootDev, hasRootDev := safeexec.DeviceID(root)

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil || filesScanned >= maxFiles {
			return nil
		}
		if d.IsDir() {
			if hasRootDev {
				if dev, ok := safeexec.DeviceID(path); ok && dev != rootDev {
					return filepath.SkipDir
				}
			}
			low := strings.ToLower(d.Name())
			if low == ".git" || low == "node_modules" || low == "vendor" || low == "dist" || low == ".venv" {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(d.Name()))
		isCert := ext == ".pem" || ext == ".crt" || ext == ".cer"
		isCodeOrCfg := ext == ".go" || ext == ".py" || ext == ".js" || ext == ".ts" || ext == ".java" || ext == ".rs" ||
			ext == ".conf" || ext == ".cfg" || ext == ".yaml" || ext == ".yml" || ext == ".toml" || ext == ".json" || ext == ".nginx"
		if !isCert && !isCodeOrCfg {
			return nil
		}

		raw, rerr := safeexec.ReadRegularNoFollow(path, maxFileSize)
		if rerr != nil {
			return nil
		}
		filesScanned++
		rel, _ := filepath.Rel(root, path)
		if rel == "" {
			rel = path
		}

		if isCert {
			rest := raw
			for len(rest) > 0 {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					break
				}
				if blk.Type != "CERTIFICATE" {
					continue
				}
				cert, cerr := x509.ParseCertificate(blk.Bytes)
				if cerr != nil {
					continue
				}
				if time.Now().After(cert.NotAfter) {
					expiredCerts = append(expiredCerts, fmt.Sprintf("%s (expired %s)", rel, cert.NotAfter.Format("2006-01-02")))
				}
				switch cert.SignatureAlgorithm {
				case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
					weakCertHits = append(weakCertHits, fmt.Sprintf("%s (%s)", rel, cert.SignatureAlgorithm))
				}
				if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
					weakCertHits = append(weakCertHits, fmt.Sprintf("%s (RSA-%d)", rel, pub.N.BitLen()))
				}
			}
			return nil
		}

		txt := string(raw)
		if reWeakAlgo.MatchString(txt) {
			weakAlgoHits = append(weakAlgoHits, rel)
		}
		if rePQCSignal.MatchString(txt) {
			pqcReadyHits++
		}
		return nil
	})

	var findings []engine.Finding
	if len(expiredCerts) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "CRYPTO-CERT-EXPIRED",
			CheckID:      "CRYPTO-001",
			Category:     "cryptoscope",
			Title:        "Expired X.509 Certificate(s) Found by CryptoScope",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("%d expired cert(s): %s", len(expiredCerts), safeexec.SummarizeList(expiredCerts, 5)),
			Remediation:  "Rotate expired certificates and remove stale PEM/CRT artifacts.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-298"}, NIST: []string{"SC-12"}},
			ScorePenalty: 5,
		})
	}
	if len(weakCertHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "CRYPTO-CERT-WEAK",
			CheckID:      "CRYPTO-001",
			Category:     "cryptoscope",
			Title:        "Weak X.509 Signature or Key Size (<2048-bit RSA) Found",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%d weak cert(s): %s", len(weakCertHits), safeexec.SummarizeList(weakCertHits, 5)),
			Remediation:  "Re-issue certificates with SHA-256+/ECDSA P-256+ or RSA >= 2048 and plan ML-DSA migration.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-326", "CWE-328"}, NIST: []string{"SC-13"}},
			ScorePenalty: 8,
		})
	}
	if len(weakAlgoHits) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "CRYPTO-WEAK-PRIMITIVES",
			CheckID:      "CRYPTO-001",
			Category:     "cryptoscope",
			Title:        "Legacy/Weak Cryptographic Primitives Referenced in Config/Code",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("MD5/SHA1/DES/3DES/RC4/ECB/TLS<1.2 matched in %d file(s): %s", len(weakAlgoHits), safeexec.SummarizeList(weakAlgoHits, 5)),
			Remediation:  "Migrate to SHA-256+/BLAKE3, AES-256-GCM/ChaCha20-Poly1305, TLS 1.3, and hybrid PQC (ML-KEM/ML-DSA).",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-327"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"SC-13"}},
			ScorePenalty: 4,
		})
	}
	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "CRYPTO-SCOPE-OK",
			CheckID:    "CRYPTO-001",
			Category:   "cryptoscope",
			Title:      fmt.Sprintf("CryptoScope Audit (%s)", filepath.Base(root)),
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Scanned %d file(s) in %s: 0 weak certs/primitives detected (%d PQC-aware reference(s)).", filesScanned, root, pqcReadyHits),
			Compliance: engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
		})
	}
	return findings
}
