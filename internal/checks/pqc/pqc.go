package pqc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

type PQCScanCheck struct{}

func New() engine.Check { return &PQCScanCheck{} }

func (c *PQCScanCheck) ID() string                               { return "PQC-001" }
func (c *PQCScanCheck) Name() string                             { return "Post-Quantum Cryptography (PQC) Readiness & HNDL Audit" }
func (c *PQCScanCheck) Category() string                         { return "pqc" }
func (c *PQCScanCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *PQCScanCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *PQCScanCheck) Timeout() time.Duration                   { return 12 * time.Second }

var reOpenSSLVer = regexp.MustCompile(`OpenSSL\s+(\d+)\.(\d+)`)

func (c *PQCScanCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	var findings []engine.Finding

	// 1. OpenSSH Hybrid PQC Key Exchange check
	if res, err := safeexec.Run(ctx, 4*time.Second, "ssh", "-Q", "kex"); err == nil {
		kex := strings.ToLower(string(res.Stdout))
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

	// 2. OpenSSL PQC Provider / Native >= 3.5 check
	if verRes, err := safeexec.Run(ctx, 4*time.Second, "openssl", "version"); err == nil {
		verStr := strings.TrimSpace(string(verRes.Stdout))
		provRes, _ := safeexec.Run(ctx, 4*time.Second, "openssl", "list", "-providers")
		provLow := strings.ToLower(string(provRes.Stdout))
		if strings.Contains(provLow, "oqsprovider") || isOpenSSLNativePQC(verStr) {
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
		weakCerts := scanCertDir(ctx, "/etc/ssl/certs", 250)
		if len(weakCerts) > 0 {
			findings = append(findings, engine.Finding{
				ID:           "PQC-CERT-WEAK",
				CheckID:      "PQC-001",
				Category:     "pqc",
				Title:        "Weak Signature Algorithm (SHA-1/MD5) in Local Certificates",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("%d certificate(s) use deprecated SHA-1/MD5 signatures (%s).", len(weakCerts), safeexec.SummarizeList(weakCerts, 4)),
				Remediation:  "Replace legacy SHA-1/MD5 certificates with SHA-256+/SHA-384 and plan ML-DSA migration.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-328"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"SC-13"}},
				ScorePenalty: 5,
			})
		}
	}

	// 4. Opt-in Active Localhost TLS PQC Handshake Probe (Go stdlib X25519MLKEM768)
	if sc.Options.ActiveProbe {
		if hf, ok := sc.Facts.(*facts.HostFacts); ok && hf != nil {
			seenPort := map[int]bool{}
			for _, l := range hf.Listeners {
				if ctx.Err() != nil {
					break
				}
				if l.Proto == "tcp" && (l.Port == 443 || l.Port == 8443) && !seenPort[l.Port] {
					seenPort[l.Port] = true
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
			Evidence:   "Neither OpenSSH nor OpenSSL CLI found in trusted system paths; run with --active-probe to test local TLS listeners for X25519MLKEM768.",
			Compliance: engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
		})
	}
	return findings
}

func isOpenSSLNativePQC(verStr string) bool {
	m := reOpenSSLVer.FindStringSubmatch(verStr)
	if len(m) != 3 {
		return false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > 3 || (maj == 3 && min >= 5)
}

func scanCertDir(ctx context.Context, dir string, maxFiles int) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var weak []string
	checked := 0
	const maxCertBytes = 4 * 1024 * 1024
	for _, e := range entries {
		if ctx.Err() != nil || checked >= maxFiles {
			break
		}
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".pem" && ext != ".crt" {
			continue
		}
		checked++
		raw, err := safeexec.ReadRegularNoFollow(filepath.Join(dir, e.Name()), maxCertBytes)
		if err != nil {
			continue
		}
		// Inspect all PEM blocks in multi-cert bundles.
		rest := raw
		foundWeak := false
		for len(rest) > 0 {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				continue
			}
			switch cert.SignatureAlgorithm {
			case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
				foundWeak = true
			}
			if foundWeak {
				break
			}
		}
		if foundWeak {
			weak = append(weak, e.Name())
		}
	}
	return weak
}

func probeLocalTLSPQC(ctx context.Context, port int) (bool, string) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 2 * time.Second},
		Config: &tls.Config{
			InsecureSkipVerify: true, // local loopback probe only
			MinVersion:         tls.VersionTLS12,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false, fmt.Sprintf("TLS probe on 127.0.0.1:%d failed: %v", port, err)
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return false, fmt.Sprintf("Unexpected non-TLS connection on port %d.", port)
	}
	st := tlsConn.ConnectionState()
	if st.CurveID == tls.X25519MLKEM768 {
		return true, fmt.Sprintf("Negotiated TLS 1.3 with hybrid PQC curve X25519MLKEM768 on port %d.", port)
	}
	return false, fmt.Sprintf("Negotiated classical curve (CurveID=%v) on port %d; X25519MLKEM768 not selected.", st.CurveID, port)
}
