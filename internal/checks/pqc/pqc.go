package pqc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

type PQCScanCheck struct{}

func New() engine.Check { return &PQCScanCheck{} }

func (c *PQCScanCheck) ID() string                               { return "PQC-001" }
func (c *PQCScanCheck) Name() string                             { return "Post-Quantum Cryptography (PQC) Readiness & HNDL Audit" }
func (c *PQCScanCheck) Category() string                         { return "pqc" }
func (c *PQCScanCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *PQCScanCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *PQCScanCheck) Timeout() time.Duration                   { return 12 * time.Second }

func (c *PQCScanCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	var findings []engine.Finding

	// 1. OpenSSH Hybrid PQC Key Exchange check
	if sshPath, err := exec.LookPath("ssh"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		out, err := exec.CommandContext(cctx, sshPath, "-Q", "kex").Output()
		cancel()
		if err == nil {
			kex := strings.ToLower(string(out))
			hasMLKEM := strings.Contains(kex, "mlkem768x25519")
			hasSNTRUP := strings.Contains(kex, "sntrup761x25519")
			if hasMLKEM {
				findings = append(findings, engine.Finding{
					ID:         "PQC-SSH-KEX",
					CheckID:    "PQC-001",
					Category:   "pqc",
					Title:      "OpenSSH Supports NIST ML-KEM Hybrid Key Exchange",
					Status:     engine.StatusOK,
					Severity:   engine.SeverityInfo,
					Evidence:   "OpenSSH `ssh -Q kex` advertises `mlkem768x25519-sha256`.",
					Compliance: engine.ComplianceTags{NIST: []string{"SC-12", "SC-13", "FIPS-203"}},
				})
			} else if hasSNTRUP {
				findings = append(findings, engine.Finding{
					ID:           "PQC-SSH-KEX",
					CheckID:      "PQC-001",
					Category:     "pqc",
					Title:        "OpenSSH Supports sntrup761 Hybrid KEX (Upgrade for NIST ML-KEM)",
					Status:       engine.StatusSuggestion,
					Severity:     engine.SeverityLow,
					Evidence:     "OpenSSH supports `sntrup761x25519-sha512` but lacks `mlkem768x25519-sha256`.",
					Remediation:  "Upgrade OpenSSH to 9.9+ to enable standardized NIST FIPS-203 `mlkem768x25519-sha256`.",
					Compliance:   engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
					ScorePenalty: 2,
				})
			} else {
				findings = append(findings, engine.Finding{
					ID:           "PQC-SSH-KEX",
					CheckID:      "PQC-001",
					Category:     "pqc",
					Title:        "OpenSSH Lacks Post-Quantum Hybrid Key Exchange (HNDL Risk)",
					Status:       engine.StatusWarning,
					Severity:     engine.SeverityMedium,
					Evidence:     "Installed OpenSSH does not advertise `mlkem768x25519` or `sntrup761x25519`.",
					Remediation:  "Upgrade OpenSSH to 9.9+ to mitigate Harvest-Now-Decrypt-Later (HNDL) interception.",
					Compliance:   engine.ComplianceTags{CWE: []string{"CWE-327"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"SC-13", "FIPS-203"}},
					ScorePenalty: 6,
				})
			}
		}
	}

	// 2. OpenSSL PQC Provider check
	if ossl, err := exec.LookPath("openssl"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		verOut, _ := exec.CommandContext(cctx, ossl, "version").Output()
		provOut, _ := exec.CommandContext(cctx, ossl, "list", "-providers").Output()
		cancel()
		verStr := strings.TrimSpace(string(verOut))
		provLow := strings.ToLower(string(provOut))
		if strings.Contains(provLow, "oqsprovider") || strings.Contains(verStr, "OpenSSL 3.5") || strings.Contains(verStr, "OpenSSL 3.6") {
			findings = append(findings, engine.Finding{
				ID:         "PQC-OPENSSL",
				CheckID:    "PQC-001",
				Category:   "pqc",
				Title:      "OpenSSL Post-Quantum Provider / Native ML-KEM Available",
				Status:     engine.StatusOK,
				Severity:   engine.SeverityInfo,
				Evidence:   fmt.Sprintf("Detected %s with PQC support.", verStr),
				Compliance: engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
			})
		} else if verStr != "" {
			findings = append(findings, engine.Finding{
				ID:           "PQC-OPENSSL",
				CheckID:      "PQC-001",
				Category:     "pqc",
				Title:        "OpenSSL Without Active PQC Provider (ML-KEM/ML-DSA)",
				Status:       engine.StatusSuggestion,
				Severity:     engine.SeverityLow,
				Evidence:     fmt.Sprintf("Detected %s without `oqsprovider` or OpenSSL 3.5+ native PQC.", verStr),
				Remediation:  "Upgrade to OpenSSL 3.5+ (native ML-KEM/ML-DSA) or enable `oqsprovider` for hybrid TLS.",
				Compliance:   engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
				ScorePenalty: 2,
			})
		}
	}

	// 3. Local X.509 Certificate Legacy Algorithm Audit (Linux /etc/ssl/certs)
	if runtime.GOOS == "linux" {
		weakCerts := scanCertDir("/etc/ssl/certs", 250)
		if len(weakCerts) > 0 {
			findings = append(findings, engine.Finding{
				ID:           "PQC-CERT-WEAK",
				CheckID:      "PQC-001",
				Category:     "pqc",
				Title:        "Weak Signature Algorithm (SHA-1/MD5) in Local Certificates",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("%d certificate(s) use deprecated SHA-1/MD5 signatures.", len(weakCerts)),
				Remediation:  "Replace legacy SHA-1/MD5 certificates with SHA-256+/SHA-384 and plan ML-DSA migration.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-328"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"SC-13"}},
				ScorePenalty: 5,
			})
		}
	}

	// 4. Opt-in Active Localhost TLS PQC Handshake Probe (Go stdlib X25519MLKEM768)
	if sc.Options.ActiveProbe {
		if hf, ok := sc.Facts.(*facts.HostFacts); ok && hf != nil {
			for _, l := range hf.Listeners {
				if l.Proto == "tcp" && (l.Port == 443 || l.Port == 8443) {
					okPQC, detail := probeLocalTLSPQC(ctx, l.Port)
					status := engine.StatusSuggestion
					sev := engine.SeverityLow
					if okPQC {
						status = engine.StatusOK
						sev = engine.SeverityInfo
					}
					findings = append(findings, engine.Finding{
						ID:         fmt.Sprintf("PQC-TLS-PORT-%d", l.Port),
						CheckID:    "PQC-001",
						Category:   "pqc",
						Title:      fmt.Sprintf("Active Localhost TLS PQC Probe (Port %d)", l.Port),
						Status:     status,
						Severity:   sev,
						Evidence:   detail,
						Compliance: engine.ComplianceTags{NIST: []string{"SC-8", "FIPS-203"}},
					})
				}
			}
		}
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "PQC-BASELINE",
			CheckID:    "PQC-001",
			Category:   "pqc",
			Title:      "PQC Readiness Baseline",
			Status:     engine.StatusSuggestion,
			Severity:   engine.SeverityLow,
			Evidence:   "Neither OpenSSH nor OpenSSL CLI found in PATH; run with --active-probe to test local TLS listeners for X25519MLKEM768.",
			Compliance: engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
		})
	}
	return findings
}

func scanCertDir(dir string, maxFiles int) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var weak []string
	checked := 0
	for _, e := range entries {
		if e.IsDir() || checked >= maxFiles {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".pem" && ext != ".crt" {
			continue
		}
		checked++
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		blk, _ := pem.Decode(raw)
		if blk == nil || blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		switch cert.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			weak = append(weak, e.Name())
		}
	}
	return weak
}

func probeLocalTLSPQC(ctx context.Context, port int) (bool, string) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
		InsecureSkipVerify: true, // local probe only
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		return false, fmt.Sprintf("TLS probe on 127.0.0.1:%d failed: %v", port, err)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if st.CurveID == tls.X25519MLKEM768 {
		return true, fmt.Sprintf("Negotiated TLS 1.3 with hybrid PQC curve X25519MLKEM768 on port %d.", port)
	}
	return false, fmt.Sprintf("Negotiated classical curve (CurveID=%v) on port %d; X25519MLKEM768 not selected.", st.CurveID, port)
}
