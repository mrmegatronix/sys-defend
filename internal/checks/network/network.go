package network

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

type NetworkCheck struct{}

func New() engine.Check { return &NetworkCheck{} }

func (c *NetworkCheck) ID() string                               { return "NET-001" }
func (c *NetworkCheck) Name() string                             { return "Network Exposure & Socket Posture" }
func (c *NetworkCheck) Category() string                         { return "network" }
func (c *NetworkCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *NetworkCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *NetworkCheck) Timeout() time.Duration                   { return 10 * time.Second }

var riskyPorts = map[int]string{
	21:    "FTP (unencrypted)",
	23:    "Telnet (unencrypted)",
	445:   "SMB",
	1433:  "MSSQL",
	3306:  "MySQL",
	3389:  "RDP",
	5432:  "PostgreSQL",
	5900:  "VNC",
	5985:  "WinRM HTTP",
	6379:  "Redis",
	27017: "MongoDB",
}

func (c *NetworkCheck) Run(_ context.Context, sc *engine.ScanContext) []engine.Finding {
	hf, ok := sc.Facts.(*facts.HostFacts)
	if !ok || hf == nil {
		return nil
	}

	var findings []engine.Finding
	var exposedRisky []string
	var riskyDetails []engine.DetailItem
	exposedTotal := 0

	for _, l := range hf.Listeners {
		if !l.Exposed {
			continue
		}
		exposedTotal++
		if desc, risky := riskyPorts[l.Port]; risky {
			proc := l.ProcessName
			if proc == "" {
				proc = fmt.Sprintf("pid:%d", l.PID)
			}
			exposedRisky = append(exposedRisky, fmt.Sprintf("%s:%d/%s (%s, %s)", l.Address, l.Port, l.Proto, desc, proc))
			riskyDetails = append(riskyDetails, engine.DetailItem{
				Label:    fmt.Sprintf("%s:%d/%s", l.Address, l.Port, l.Proto),
				Value:    fmt.Sprintf("%s — Process: %s (PID %d)", desc, proc, l.PID),
				Location: l.ExePath,
			})
		}
	}

	if len(exposedRisky) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "NET-RISKY-PORTS",
			CheckID:      "NET-001",
			Category:     "network",
			Title:        "High-Risk Services Bound to Non-Loopback Interfaces",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Exposed sensitive port(s): %s", strings.Join(exposedRisky, "; ")),
			Remediation:  "Bind administrative/database services to 127.0.0.1 or restrict access via host firewall/VPN.",
			Details:      riskyDetails,
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-668"}, OWASP: []string{"A05:SecurityMisconfiguration"}, CIS: []string{"CIS-4.8"}, NIST: []string{"CM-7", "SC-7"}},
			ScorePenalty: 10,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "NET-PORTS-OK",
			CheckID:    "NET-001",
			Category:   "network",
			Title:      "Listening Socket Exposure",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Audited %d listening socket(s) (%d non-loopback); no high-risk cleartext/DB/RDP ports exposed.", len(hf.Listeners), exposedTotal),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.8"}, NIST: []string{"CM-7"}},
		})
	}

	if runtime.GOOS == "linux" {
		if v, err := os.ReadFile("/proc/sys/net/ipv4/tcp_syncookies"); err == nil && strings.TrimSpace(string(v)) != "1" {
			findings = append(findings, engine.Finding{
				ID:           "NET-LIN-SYNCOOKIES",
				CheckID:      "NET-001",
				Category:     "network",
				Title:        "TCP SYN Cookies Disabled",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     "/proc/sys/net/ipv4/tcp_syncookies != 1",
				Remediation:  "Enable via `sysctl -w net.ipv4.tcp_syncookies=1` and persist in `/etc/sysctl.d/`.",
				Compliance:   engine.ComplianceTags{CIS: []string{"CIS-3.2.8"}, NIST: []string{"SC-5"}},
				ScorePenalty: 4,
			})
		}
		if v, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter"); err == nil && strings.TrimSpace(string(v)) == "0" {
			findings = append(findings, engine.Finding{
				ID:           "NET-LIN-RPFILTER",
				CheckID:      "NET-001",
				Category:     "network",
				Title:        "Reverse Path Filtering Disabled",
				Status:       engine.StatusSuggestion,
				Severity:     engine.SeverityLow,
				Evidence:     "/proc/sys/net/ipv4/conf/all/rp_filter == 0",
				Remediation:  "Set `net.ipv4.conf.all.rp_filter=1` to mitigate IP spoofing.",
				Compliance:   engine.ComplianceTags{CIS: []string{"CIS-3.2.7"}, NIST: []string{"SC-7"}},
				ScorePenalty: 2,
			})
		}
	}

	return findings
}
