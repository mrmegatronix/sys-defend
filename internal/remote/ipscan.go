package remote

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

var defaultPorts = []int{
	21, 22, 23, 25, 53, 80, 135, 139, 443, 445,
	1433, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 27017,
}

var portLabels = map[int]struct {
	name  string
	risky bool
	tls   bool
}{
	21:    {"FTP (cleartext)", true, false},
	22:    {"SSH", false, false},
	23:    {"Telnet (cleartext)", true, false},
	25:    {"SMTP", false, false},
	53:    {"DNS", false, false},
	80:    {"HTTP", false, false},
	135:   {"MSRPC", true, false},
	139:   {"NetBIOS", true, false},
	443:   {"HTTPS", false, true},
	445:   {"SMB", true, false},
	1433:  {"MSSQL", true, false},
	3306:  {"MySQL", true, false},
	3389:  {"RDP", true, false},
	5432:  {"PostgreSQL", true, false},
	5900:  {"VNC", true, false},
	5985:  {"WinRM HTTP", true, false},
	6379:  {"Redis", true, false},
	8080:  {"HTTP-Alt", false, false},
	8443:  {"HTTPS-Alt", false, true},
	27017: {"MongoDB", true, false},
}

// ScanIP performs a non-destructive TCP exposure, banner, and TLS/PQC audit against an IP or hostname.
func ScanIP(ctx context.Context, target string, customPorts []int) *engine.ScanReport {
	start := time.Now().UTC()
	target = strings.TrimSpace(target)
	ports := defaultPorts
	if len(customPorts) > 0 {
		ports = customPorts
	}

	type portResult struct {
		port   int
		open   bool
		banner string
	}

	results := make([]portResult, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)

	for _, p := range ports {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			addr := net.JoinHostPort(target, strconv.Itoa(port))
			d := net.Dialer{Timeout: 1200 * time.Millisecond}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return
			}
			banner := ""
			_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
			if port == 22 || port == 21 || port == 25 || port == 23 {
				if line, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
					banner = strings.TrimSpace(line)
				}
			}
			_ = conn.Close()

			mu.Lock()
			results = append(results, portResult{port: port, open: true, banner: banner})
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].port < results[j].port })

	var findings []engine.Finding
	catPenalty := map[string]int{"network": 0, "pqc": 0, "firewall": 0}
	var openList, riskyList []string
	now := time.Now().UTC()

	for _, r := range results {
		meta := portLabels[r.port]
		label := meta.name
		if label == "" {
			label = "tcp"
		}
		entry := fmt.Sprintf("%d/tcp (%s)", r.port, label)
		if r.banner != "" {
			entry += fmt.Sprintf(" [%s]", r.banner)
		}
		openList = append(openList, entry)
		if meta.risky {
			riskyList = append(riskyList, entry)
		}

		// TLS + PQC probe on TLS ports
		if meta.tls || r.port == 443 || r.port == 8443 {
			tlsFindings, pen := probeRemoteTLS(target, r.port, now)
			findings = append(findings, tlsFindings...)
			catPenalty["pqc"] += pen
		}
	}

	if len(results) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "IP-NET-CLOSED",
			CheckID:    "IP-001",
			Category:   "firewall",
			Title:      "No Tested TCP Ports Reachable on Target",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Probed %d common TCP ports on %s; all filtered or closed.", len(ports), target),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			Timestamp:  now,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "IP-NET-OPEN",
			CheckID:    "IP-001",
			Category:   "network",
			Title:      "Reachable TCP Services Discovered",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Open port(s) on %s: %s", target, strings.Join(openList, "; ")),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.8"}, NIST: []string{"CM-7"}},
			Timestamp:  now,
		})
	}

	if len(riskyList) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "IP-NET-RISKY",
			CheckID:      "IP-001",
			Category:     "network",
			Title:        "High-Risk Administrative or Cleartext Services Exposed",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Exposed risky service(s) on %s: %s", target, strings.Join(riskyList, "; ")),
			Remediation:  "Restrict access via host/network firewall, VPN, or disable legacy cleartext protocols.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-668"}, OWASP: []string{"A05:SecurityMisconfiguration"}, CIS: []string{"CIS-4.8"}, NIST: []string{"SC-7"}},
			ScorePenalty: 15,
			Timestamp:    now,
		})
		catPenalty["network"] += 15
	}

	return buildRemoteReport(target, "Remote IP Scan", "ip-scan", start, findings, catPenalty)
}

func probeRemoteTLS(host string, port int, now time.Time) ([]engine.Finding, int) {
	var findings []engine.Finding
	penalty := 0
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	})
	if err != nil {
		return nil, 0
	}
	defer conn.Close()
	st := conn.ConnectionState()

	if st.Version < tls.VersionTLS12 {
		penalty += 15
		findings = append(findings, engine.Finding{
			ID:           fmt.Sprintf("IP-TLS-LEGACY-%d", port),
			CheckID:      "PQC-001",
			Category:     "pqc",
			Title:        fmt.Sprintf("Deprecated TLS Protocol Version on Port %d", port),
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("%s:%d negotiated TLS version 0x%x (< TLS 1.2).", host, port, st.Version),
			Remediation:  "Disable TLS 1.0/1.1 and enforce TLS 1.3 with hybrid PQC key exchange.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-327"}, OWASP: []string{"A02:CryptographicFailures"}, NIST: []string{"SC-8"}},
			ScorePenalty: 15,
			Timestamp:    now,
		})
	}

	if st.CurveID == tls.X25519MLKEM768 {
		findings = append(findings, engine.Finding{
			ID:         fmt.Sprintf("IP-PQC-OK-%d", port),
			CheckID:    "PQC-001",
			Category:   "pqc",
			Title:      fmt.Sprintf("Hybrid PQC Key Exchange Active (Port %d)", port),
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("%s:%d negotiated TLS 1.3 with X25519MLKEM768.", host, port),
			Compliance: engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
			Timestamp:  now,
		})
	} else {
		penalty += 5
		findings = append(findings, engine.Finding{
			ID:           fmt.Sprintf("IP-PQC-NONE-%d", port),
			CheckID:      "PQC-001",
			Category:     "pqc",
			Title:        fmt.Sprintf("No Hybrid PQC Key Exchange on TLS Port %d (HNDL Risk)", port),
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("%s:%d negotiated classical curve (CurveID=%v) instead of X25519MLKEM768.", host, port, st.CurveID),
			Remediation:  "Enable TLS 1.3 hybrid X25519MLKEM768 on the server TLS stack.",
			Compliance:   engine.ComplianceTags{NIST: []string{"SC-13", "FIPS-203"}},
			ScorePenalty: 5,
			Timestamp:    now,
		})
	}

	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		if time.Now().After(cert.NotAfter) {
			penalty += 12
			findings = append(findings, engine.Finding{
				ID:           fmt.Sprintf("IP-CERT-EXP-%d", port),
				CheckID:      "PQC-001",
				Category:     "pqc",
				Title:        fmt.Sprintf("Expired X.509 Certificate on Port %d", port),
				Status:       engine.StatusCritical,
				Severity:     engine.SeverityHigh,
				Evidence:     fmt.Sprintf("Certificate CN=%s expired on %s.", cert.Subject.CommonName, cert.NotAfter.Format(time.RFC3339)),
				Remediation:  "Renew the TLS certificate immediately.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-298"}, NIST: []string{"SC-12"}},
				ScorePenalty: 12,
				Timestamp:    now,
			})
		} else if cert.SignatureAlgorithm == x509.SHA1WithRSA || cert.SignatureAlgorithm == x509.MD5WithRSA {
			penalty += 8
			findings = append(findings, engine.Finding{
				ID:           fmt.Sprintf("IP-CERT-WEAK-%d", port),
				CheckID:      "PQC-001",
				Category:     "pqc",
				Title:        fmt.Sprintf("Weak Certificate Signature on Port %d", port),
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("Certificate CN=%s uses deprecated %s.", cert.Subject.CommonName, cert.SignatureAlgorithm),
				Remediation:  "Reissue certificate with SHA-256+ / ECDSA or ML-DSA.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-328"}, NIST: []string{"SC-13"}},
				ScorePenalty: 8,
				Timestamp:    now,
			})
		}
	}
	return findings, penalty
}

func buildRemoteReport(target, osDesc, mode string, start time.Time, findings []engine.Finding, catPenalty map[string]int) *engine.ScanReport {
	summary := engine.SummaryCounts{
		TotalChecks:    len(catPenalty),
		ExecutedChecks: len(catPenalty),
	}
	totalPen := 0
	for _, f := range findings {
		switch f.Status {
		case engine.StatusOK:
			summary.OK++
		case engine.StatusSuggestion:
			summary.Suggestions++
		case engine.StatusWarning:
			summary.Warnings++
		case engine.StatusCritical:
			summary.Critical++
		case engine.StatusError:
			summary.Errors++
		}
		if f.ScorePenalty > 0 {
			totalPen += f.ScorePenalty
		}
	}
	catScores := make(map[string]int, len(catPenalty))
	for k, pen := range catPenalty {
		sc := 100 - pen
		if sc < 0 {
			sc = 0
		}
		catScores[k] = sc
	}
	hardening := 100 - totalPen
	if hardening < 0 {
		hardening = 0
	}

	host := engine.HostSummary{
		Hostname:  target,
		OS:        mode,
		Arch:      "remote",
		OSVersion: osDesc,
	}
	for i := range findings {
		engine.EnrichFinding(&findings[i], host)
	}

	return &engine.ScanReport{
		SchemaVersion:  engine.SchemaVersion,
		ToolVersion:    engine.ToolVersion,
		Timestamp:      start,
		DurationMs:     time.Since(start).Milliseconds(),
		Host:           host,
		Privilege:      engine.PrivilegeNone,
		CoveragePct:    100.0,
		HardeningIndex: hardening,
		CategoryScores: catScores,
		Intel: engine.IntelMetadata{
			Loaded:  false,
			Warning: "Remote agentless scan",
		},
		Summary:  summary,
		Findings: findings,
	}
}
