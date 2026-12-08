package netscan

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/geoip"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
	"github.com/mrmegatronix/sys-defend/internal/virustotal"
)

type NetScanCheck struct{}

func New() engine.Check { return &NetScanCheck{} }

func (c *NetScanCheck) ID() string                               { return "NETSCAN-001" }
func (c *NetScanCheck) Name() string                             { return "Nmap, WireGuard, Tailscale & GeoIP Security Scanner" }
func (c *NetScanCheck) Category() string                         { return "netscan" }
func (c *NetScanCheck) Platforms() []string                      { return []string{"linux", "windows"} }
func (c *NetScanCheck) RequiredPrivilege() engine.PrivilegeLevel { return engine.PrivilegeNone }
func (c *NetScanCheck) Timeout() time.Duration                   { return 30 * time.Second }

func (c *NetScanCheck) Run(ctx context.Context, sc *engine.ScanContext) []engine.Finding {
	var findings []engine.Finding

	geoDB, geoErr := geoip.Load(sc.Options.GeoIPPath)
	if geoErr != nil && sc.Options.GeoIPPath != "" {
		findings = append(findings, engine.Finding{
			ID:          "NETSCAN-GEOIP-ERR",
			CheckID:     "NETSCAN-001",
			Category:    "netscan",
			Title:       "Offline GeoIP Database Load Error",
			Status:      engine.StatusWarning,
			Severity:    engine.SeverityLow,
			Evidence:    fmt.Sprintf("Failed loading GeoIP DB %s: %v", sc.Options.GeoIPPath, geoErr),
			Remediation: "Provide a valid CSV (cidr,country,city,asn,org) or JSON GeoIP database via --geoip.",
		})
	}

	var vtClient *virustotal.Client
	if sc.Options.VTEnabled && sc.Options.VTAPIKey != "" {
		vtClient = virustotal.NewClient(sc.Options.VTAPIKey)
	}

	// 1. Nmap active port/service scan (opt-in via --nmap or --nmap-target)
	if sc.Options.NmapEnabled || strings.TrimSpace(sc.Options.NmapTarget) != "" {
		target := strings.TrimSpace(sc.Options.NmapTarget)
		if target == "" {
			target = "127.0.0.1"
		}
		findings = append(findings, runNmapScan(ctx, target)...)
	}

	// 2. WireGuard security audit (live interfaces + /etc/wireguard/*.conf perms)
	findings = append(findings, auditWireGuard(ctx, geoDB)...)

	// 3. Tailscale security scanner (tailscale status --json)
	findings = append(findings, auditTailscale(ctx, geoDB, vtClient)...)

	if len(findings) == 0 {
		findings = append(findings, engine.Finding{
			ID:         "NETSCAN-OK",
			CheckID:    "NETSCAN-001",
			Category:   "netscan",
			Title:      "Network, VPN & GeoIP Baseline",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "No WireGuard/Tailscale misconfigurations detected; pass --nmap [--nmap-target <cidr>] and --geoip <db.csv|json> for active scans.",
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.8"}, NIST: []string{"SC-7"}},
		})
	}
	return findings
}

// --- Nmap XML Scanner ---

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Ports struct {
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
			} `xml:"service"`
		} `xml:"port"`
	} `xml:"ports"`
}

var riskyNmapPorts = map[int]bool{
	21: true, 23: true, 139: true, 445: true, 1433: true, 2375: true,
	3306: true, 3389: true, 5432: true, 5900: true, 6379: true, 9200: true, 11434: true, 27017: true,
}

func runNmapScan(ctx context.Context, target string) []engine.Finding {
	// Reject option injection in target string.
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " ;|&$`\n\r") {
		return []engine.Finding{{
			ID:       "NETSCAN-NMAP-INVALID",
			CheckID:  "NETSCAN-001",
			Category: "netscan",
			Title:    "Invalid Nmap Target Specification",
			Status:   engine.StatusError,
			Severity: engine.SeverityMedium,
			Evidence: fmt.Sprintf("Rejected unsafe --nmap-target value %q.", target),
		}}
	}

	res, err := safeexec.Run(ctx, 20*time.Second, "nmap", "-sT", "-F", "-T4", "--open", "-oX", "-", target)
	if err != nil && len(res.Stdout) == 0 {
		return []engine.Finding{{
			ID:          "NETSCAN-NMAP-UNAVAIL",
			CheckID:     "NETSCAN-001",
			Category:    "netscan",
			Title:       "Nmap Scan Unavailable or Failed",
			Status:      engine.StatusSuggestion,
			Severity:    engine.SeverityLow,
			Evidence:    fmt.Sprintf("Could not run nmap against %s: %v", target, err),
			Remediation: "Install nmap in trusted system paths (/usr/bin/nmap) to enable active Nmap scanning.",
		}}
	}

	openList, riskyList, err := ParseNmapXML(res.Stdout)
	if err != nil {
		return []engine.Finding{{
			ID:       "NETSCAN-NMAP-PARSE",
			CheckID:  "NETSCAN-001",
			Category: "netscan",
			Title:    "Nmap XML Output Parse Failure",
			Status:   engine.StatusError,
			Severity: engine.SeverityLow,
			Evidence: err.Error(),
		}}
	}

	var findings []engine.Finding
	if len(riskyList) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-NMAP-RISKY",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "Nmap Detected High-Risk Open Ports",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Target %s exposed %d risky port(s): %s", target, len(riskyList), safeexec.SummarizeList(riskyList, 8)),
			Remediation:  "Close unnecessary ports, enforce host firewall allowlists, or bind internal services to loopback/VPN.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-668"}, CIS: []string{"CIS-4.8"}, NIST: []string{"CM-7", "SC-7"}},
			ScorePenalty: 10,
		})
	} else {
		findings = append(findings, engine.Finding{
			ID:         "NETSCAN-NMAP-OK",
			CheckID:    "NETSCAN-001",
			Category:   "netscan",
			Title:      fmt.Sprintf("Nmap Fast Scan (%s)", target),
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   fmt.Sprintf("Discovered %d open port(s) on %s (%s); none in high-risk port list.", len(openList), target, safeexec.SummarizeList(openList, 8)),
			Compliance: engine.ComplianceTags{CIS: []string{"CIS-4.8"}, NIST: []string{"SC-7"}},
		})
	}
	return findings
}

func ParseNmapXML(raw []byte) (openPorts, riskyPorts []string, err error) {
	var run nmapRun
	if err := xml.Unmarshal(raw, &run); err != nil {
		return nil, nil, err
	}
	for _, h := range run.Hosts {
		addr := "host"
		if len(h.Addresses) > 0 {
			addr = h.Addresses[0].Addr
		}
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				continue
			}
			svc := p.Service.Name
			if svc == "" {
				svc = "unknown"
			}
			entry := fmt.Sprintf("%s:%d/%s (%s)", addr, p.PortID, p.Protocol, svc)
			openPorts = append(openPorts, entry)
			if riskyNmapPorts[p.PortID] {
				riskyPorts = append(riskyPorts, entry)
			}
		}
	}
	return openPorts, riskyPorts, nil
}

// --- WireGuard Security Auditor ---

func auditWireGuard(ctx context.Context, geoDB *geoip.DB) []engine.Finding {
	var findings []engine.Finding

	// Check /etc/wireguard/*.conf permissions on Linux
	if runtime.GOOS == "linux" {
		if entries, err := os.ReadDir("/etc/wireguard"); err == nil {
			var weakPerms []string
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
					continue
				}
				if info, err := e.Info(); err == nil && info.Mode().Perm()&0o077 != 0 {
					weakPerms = append(weakPerms, fmt.Sprintf("%s (%04o)", e.Name(), info.Mode().Perm()))
				}
			}
			if len(weakPerms) > 0 {
				findings = append(findings, engine.Finding{
					ID:           "NETSCAN-WG-PERMS",
					CheckID:      "NETSCAN-001",
					Category:     "netscan",
					Title:        "WireGuard Configuration Has Overly Permissive File Mode",
					Status:       engine.StatusCritical,
					Severity:     engine.SeverityHigh,
					Evidence:     fmt.Sprintf("WireGuard config(s) readable by group/others: %s", strings.Join(weakPerms, ", ")),
					Remediation:  "Run `chmod 600 /etc/wireguard/*.conf` to protect WireGuard private keys.",
					Compliance:   engine.ComplianceTags{CWE: []string{"CWE-732"}, CIS: []string{"CIS-3.3"}, NIST: []string{"AC-3", "SC-12"}},
					ScorePenalty: 12,
				})
			}
		}
	}

	res, err := safeexec.Run(ctx, 4*time.Second, "wg", "show", "all", "dump")
	if err != nil {
		return findings
	}
	wgSummary := ParseWireGuardDump(string(res.Stdout), geoDB)
	if wgSummary.Interfaces == 0 {
		return findings
	}

	if len(wgSummary.NoPSKPeers) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-WG-NOPSK",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "WireGuard Peer(s) Missing Post-Quantum PresharedKey (PSK)",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("%d WireGuard peer(s) lack a symmetric PresharedKey (reduces PQC resistance): %s", len(wgSummary.NoPSKPeers), safeexec.SummarizeList(wgSummary.NoPSKPeers, 4)),
			Remediation:  "Generate per-peer PSKs via `wg genpsk` and configure `PresharedKey` for hybrid quantum-resistant security.",
			Compliance:   engine.ComplianceTags{NIST: []string{"SC-12", "SC-13"}},
			ScorePenalty: 2,
		})
	}
	if len(wgSummary.WildcardPeers) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-WG-ALLOWEDIPS",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "WireGuard Peer(s) Configured with Wildcard AllowedIPs (0.0.0.0/0)",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("%d peer(s) allow full-tunnel routing (0.0.0.0/0 or ::/0): %s", len(wgSummary.WildcardPeers), safeexec.SummarizeList(wgSummary.WildcardPeers, 4)),
			Remediation:  "Restrict AllowedIPs to minimum required subnets unless intentionally routing all egress via VPN.",
			Compliance:   engine.ComplianceTags{NIST: []string{"SC-7"}},
		})
	}
	findings = append(findings, engine.Finding{
		ID:         "NETSCAN-WG-STATUS",
		CheckID:    "NETSCAN-001",
		Category:   "netscan",
		Title:      "WireGuard VPN Interface Posture",
		Status:     engine.StatusOK,
		Severity:   engine.SeverityInfo,
		Evidence:   fmt.Sprintf("Audited %d WireGuard interface(s), %d peer(s); GeoIP endpoints: %s", wgSummary.Interfaces, wgSummary.Peers, safeexec.SummarizeList(wgSummary.GeoEndpoints, 5)),
		Compliance: engine.ComplianceTags{NIST: []string{"SC-8"}},
	})
	return findings
}

type WireGuardSummary struct {
	Interfaces    int
	Peers         int
	NoPSKPeers    []string
	WildcardPeers []string
	GeoEndpoints  []string
}

func ParseWireGuardDump(dump string, geoDB *geoip.DB) WireGuardSummary {
	var s WireGuardSummary
	ifaces := map[string]bool{}
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) == 5 {
			// Interface line: iface, privkey, pubkey, listen_port, fwmark
			ifaces[fields[0]] = true
		} else if len(fields) >= 8 {
			// Peer line: iface, pubkey, psk, endpoint, allowed_ips, latest_handshake, rx, tx, keepalive
			ifaces[fields[0]] = true
			s.Peers++
			peerID := fields[1]
			if len(peerID) > 10 {
				peerID = peerID[:10] + "..."
			}
			if fields[2] == "(none)" || fields[2] == "" {
				s.NoPSKPeers = append(s.NoPSKPeers, fields[0]+":"+peerID)
			}
			if strings.Contains(fields[4], "0.0.0.0/0") || strings.Contains(fields[4], "::/0") {
				s.WildcardPeers = append(s.WildcardPeers, fields[0]+":"+peerID)
			}
			if ep := fields[3]; ep != "(none)" && ep != "" {
				host, _, err := net.SplitHostPort(ep)
				if err != nil {
					host = ep
				}
				if geoDB != nil {
					if rec, ok := geoDB.Lookup(host); ok {
						s.GeoEndpoints = append(s.GeoEndpoints, fmt.Sprintf("%s [%s]", host, rec.Format()))
					}
				} else {
					s.GeoEndpoints = append(s.GeoEndpoints, host)
				}
			}
		}
	}
	s.Interfaces = len(ifaces)
	return s
}

// --- Tailscale Security Scanner ---

type tailscaleStatus struct {
	Version        string `json:"Version"`
	BackendState   string `json:"BackendState"`
	MagicDNSSuffix string `json:"MagicDNSSuffix"`
	Self           struct {
		HostName       string   `json:"HostName"`
		DNSName        string   `json:"DNSName"`
		TailscaleIPs   []string `json:"TailscaleIPs"`
		ExitNode       bool     `json:"ExitNode"`
		ExitNodeOption bool     `json:"ExitNodeOption"`
		KeyExpiry      string   `json:"KeyExpiry"`
		Online         bool     `json:"Online"`
		ShareeNode     bool     `json:"ShareeNode"`
		CapMap         map[string][]any `json:"CapMap"`
	} `json:"Self"`
	Peer map[string]struct {
		HostName       string   `json:"HostName"`
		OS             string   `json:"OS"`
		TailscaleIPs   []string `json:"TailscaleIPs"`
		CurAddr        string   `json:"CurAddr"`
		Relay          string   `json:"Relay"`
		Online         bool     `json:"Online"`
		ExitNodeOption bool     `json:"ExitNodeOption"`
		KeyExpiry      string   `json:"KeyExpiry"`
		ShareeNode     bool     `json:"ShareeNode"`
	} `json:"Peer"`
}

func auditTailscale(ctx context.Context, geoDB *geoip.DB, vtClient *virustotal.Client) []engine.Finding {
	res, err := safeexec.Run(ctx, 5*time.Second, "tailscale", "status", "--json")
	if err != nil || len(res.Stdout) == 0 {
		return nil
	}
	return AuditTailscaleJSON(ctx, res.Stdout, geoDB, vtClient)
}

func AuditTailscaleJSON(ctx context.Context, raw []byte, geoDB *geoip.DB, vtClient *virustotal.Client) []engine.Finding {
	var st tailscaleStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}
	if st.BackendState == "" || strings.EqualFold(st.BackendState, "Stopped") {
		return nil
	}

	var findings []engine.Finding

	// 1. Key Expiry disabled on Self
	if st.Self.KeyExpiry == "" || strings.HasPrefix(st.Self.KeyExpiry, "0001-") {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-TS-KEYEXPIRY",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "Tailscale Node Key Expiry Disabled on Local Host",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("Tailscale host %s has no node key expiry configured.", st.Self.HostName),
			Remediation:  "Enable periodic node key expiry in the Tailscale Admin Console unless this host is a dedicated server.",
			Compliance:   engine.ComplianceTags{NIST: []string{"IA-5", "AC-2"}},
			ScorePenalty: 2,
		})
	}

	// 2. Tailscale Funnel capability check
	if _, hasFunnel := st.Self.CapMap["funnel"]; hasFunnel {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-TS-FUNNEL",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "Tailscale Funnel Public Internet Exposure Capability Active",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("Host %s has Tailscale Funnel capability enabled (can expose local ports directly to the public Internet).", st.Self.HostName),
			Remediation:  "Verify `tailscale funnel status` and restrict Funnel ACL grants to strictly required services.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-668"}, NIST: []string{"SC-7"}},
			ScorePenalty: 5,
		})
	}

	// 3. Shared/external peers, exit nodes, GeoIP enrichment & optional VT IP check
	var sharedPeers, peerGeo, vtMalicious []string
	onlinePeers := 0
	vtLookups := 0
	for _, p := range st.Peer {
		if p.Online {
			onlinePeers++
		}
		if p.ShareeNode {
			sharedPeers = append(sharedPeers, p.HostName)
		}
		if p.CurAddr != "" {
			host, _, err := net.SplitHostPort(p.CurAddr)
			if err != nil {
				host = p.CurAddr
			}
			if geoDB != nil {
				if rec, ok := geoDB.Lookup(host); ok {
					peerGeo = append(peerGeo, fmt.Sprintf("%s=%s[%s]", p.HostName, host, rec.Format()))
					// Optional VT IP check for public peer endpoints (capped to 2 lookups)
					if vtClient != nil && vtClient.Enabled() && rec.Country != "LOCAL" && rec.Country != "PRIVATE" && rec.Country != "TAILNET" && vtLookups < 2 {
						vtLookups++
						if v, verr := vtClient.LookupIP(ctx, host); verr == nil && v != nil && v.Malicious > 0 {
							vtMalicious = append(vtMalicious, fmt.Sprintf("%s (%s: %d malicious)", p.HostName, host, v.Malicious))
						}
					}
				}
			}
		}
	}

	if len(sharedPeers) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-TS-SHARED",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "External Shared Nodes Present on Tailnet",
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityLow,
			Evidence:     fmt.Sprintf("%d externally shared node(s) visible: %s", len(sharedPeers), safeexec.SummarizeList(sharedPeers, 5)),
			Remediation:  "Audit Tailscale ACLs to ensure externally shared nodes cannot reach sensitive local services.",
			Compliance:   engine.ComplianceTags{NIST: []string{"AC-3", "SC-7"}},
			ScorePenalty: 2,
		})
	}

	if len(vtMalicious) > 0 {
		findings = append(findings, engine.Finding{
			ID:           "NETSCAN-VT-PEER",
			CheckID:      "NETSCAN-001",
			Category:     "netscan",
			Title:        "VirusTotal Flagged Malicious Remote Peer IP",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("VirusTotal flagged %d peer IP(s): %s", len(vtMalicious), strings.Join(vtMalicious, "; ")),
			Remediation:  "Investigate flagged peer endpoints immediately and revoke compromised keys in Tailscale Admin.",
			Compliance:   engine.ComplianceTags{NIST: []string{"SI-4", "IR-4"}},
			ScorePenalty: 15,
		})
	}

	ev := fmt.Sprintf("Tailscale %s (%s): %d/%d peers online", st.Version, st.BackendState, onlinePeers, len(st.Peer))
	if st.Self.ExitNodeOption {
		ev += " | advertising exit-node"
	}
	if len(peerGeo) > 0 {
		ev += " | GeoIP: " + safeexec.SummarizeList(peerGeo, 4)
	}
	findings = append(findings, engine.Finding{
		ID:         "NETSCAN-TS-STATUS",
		CheckID:    "NETSCAN-001",
		Category:   "netscan",
		Title:      "Tailscale Mesh VPN Security Posture",
		Status:     engine.StatusOK,
		Severity:   engine.SeverityInfo,
		Evidence:   ev,
		Compliance: engine.ComplianceTags{NIST: []string{"SC-8", "AC-3"}},
	})
	return findings
}

// Helper to keep strconv referenced if extended later
var _ = strconv.Itoa
