package firewall

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

type FirewallCheck struct{}

func New() engine.Check { return &FirewallCheck{} }

func (c *FirewallCheck) ID() string                               { return "FW-001" }
func (c *FirewallCheck) Name() string                             { return "Host Firewall Policy & Exposure Simulation" }
func (c *FirewallCheck) Category() string                         { return "firewall" }
func (c *FirewallCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *FirewallCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *FirewallCheck) Timeout() time.Duration                   { return 10 * time.Second }

func (c *FirewallCheck) Run(_ context.Context, sc *engine.ScanContext) []engine.Finding {
	hf, ok := sc.Facts.(*facts.HostFacts)
	if !ok || hf == nil {
		return nil
	}

	var findings []engine.Finding
	if len(hf.FirewallProfiles) == 0 {
		return []engine.Finding{{
			ID:           "FW-NONE",
			CheckID:      "FW-001",
			Category:     "firewall",
			Title:        "No Active Host Firewall Detected",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     "No enabled host firewall profile (Windows Firewall, ufw, firewalld, nftables) was detected.",
			Remediation:  "Enable and configure a default-deny inbound host firewall.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			ScorePenalty: 15,
		}}
	}

	disabledProfiles := []string{}
	allowInbound := []string{}
	for _, p := range hf.FirewallProfiles {
		if !p.Enabled {
			disabledProfiles = append(disabledProfiles, p.Name)
		}
		if strings.EqualFold(p.DefaultInbound, "allow") {
			allowInbound = append(allowInbound, p.Name)
		}
	}

	if len(disabledProfiles) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "FW-DISABLED",
			CheckID:      "FW-001",
			Category:     "firewall",
			Title:        "Host Firewall Profile Disabled",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Disabled firewall profile(s): %s.", strings.Join(disabledProfiles, ", ")),
			Remediation:  "Enable all host firewall profiles (Domain, Private, Public on Windows; ufw/firewalld/nftables on Linux).",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			ScorePenalty: 15,
		})
	}

	if len(allowInbound) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "FW-DEFAULT-ALLOW",
			CheckID:      "FW-001",
			Category:     "firewall",
			Title:        "Firewall Default Inbound Action Set to Allow",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Default inbound policy is ALLOW on profile(s): %s.", strings.Join(allowInbound, ", ")),
			Remediation:  "Set default inbound action to BLOCK/DENY and allow only explicitly required ports.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			ScorePenalty: 10,
		})
	}

	// White-box reachability simulation: exposed sockets when firewall has weak/disabled profiles
	exposedCount := 0
	for _, l := range hf.Listeners {
		if l.Exposed {
			exposedCount++
		}
	}
	if exposedCount > 0 && (len(disabledProfiles) > 0 || len(allowInbound) > 0) {
		findings = append(findings, engine.Finding{
			ID:           "FW-SIM-EXPOSED",
			CheckID:      "FW-001",
			Category:     "firewall",
			Title:        "White-Box Reachability: Exposed Sockets Unprotected by Firewall",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityCritical,
			Evidence:     fmt.Sprintf("%d externally bound listening socket(s) are reachable due to disabled/allow-all firewall profile(s).", exposedCount),
			Remediation:  "Enable default-deny inbound firewall rules and bind local-only services to 127.0.0.1.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, OWASP: []string{"A05:SecurityMisconfiguration"}, CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
			ScorePenalty: 10,
		})
	}

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "FW-OK",
			CheckID:    "FW-001",
			Category:   "firewall",
			Title:      "Host Firewall Enabled with Default-Deny Inbound",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Verified %d active firewall profile(s) with inbound blocking enabled.", len(hf.FirewallProfiles)),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.4"}, NIST: []string{"SC-7"}},
		})
	}
	return findings
}
