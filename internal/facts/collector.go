package facts

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type Package struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"` // deb, rpm, apk, windows
	PURL      string `json:"purl"`
	Source    string `json:"source"`
}

type Listener struct {
	Proto       string `json:"proto"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	ExePath     string `json:"exe_path,omitempty"`
	Exposed     bool   `json:"exposed"`
}

type ProcessInfo struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid,omitempty"`
	Name    string `json:"name"`
	ExePath string `json:"exe_path,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	User    string `json:"user,omitempty"`
}

type FirewallProfile struct {
	Name            string `json:"name"`
	Engine          string `json:"engine"`
	Enabled         bool   `json:"enabled"`
	DefaultInbound  string `json:"default_inbound"`  // block, allow, unknown
	DefaultOutbound string `json:"default_outbound"` // block, allow, unknown
}

type FirewallRule struct {
	Name       string `json:"name"`
	Direction  string `json:"direction"` // in, out
	Action     string `json:"action"`    // allow, block
	Protocol   string `json:"protocol"`
	LocalPort  string `json:"local_port"`
	RemoteAddr string `json:"remote_addr"`
	Enabled    bool   `json:"enabled"`
}

type HostFacts struct {
	Host             engine.HostSummary    `json:"host"`
	Privilege        engine.PrivilegeLevel `json:"privilege"`
	WindowsBuild     string                `json:"windows_build,omitempty"`
	WindowsUBR       string                `json:"windows_ubr,omitempty"`
	Hotfixes         []string              `json:"hotfixes,omitempty"`
	Packages         []Package             `json:"packages"`
	Listeners        []Listener            `json:"listeners"`
	Processes        []ProcessInfo         `json:"processes"`
	FirewallProfiles         []FirewallProfile     `json:"firewall_profiles"`
	FirewallRules            []FirewallRule        `json:"firewall_rules,omitempty"`
	FirewallPermissionDenied bool                  `json:"firewall_permission_denied,omitempty"`
	CollectedAt              time.Time             `json:"collected_at"`
}

func IsExposedAddress(addr string) bool {
	a := strings.Trim(strings.TrimSpace(addr), "[]")
	if idx := strings.IndexByte(a, '%'); idx >= 0 {
		a = a[:idx]
	}
	if a == "" || a == "0.0.0.0" || a == "::" || a == "*" {
		return true
	}
	if strings.HasPrefix(a, "127.") || a == "::1" || strings.EqualFold(a, "localhost") {
		return false
	}
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return false
	}
	return !ip.IsLoopback()
}

// Collect gathers a single-pass canonical HostFacts snapshot for the current OS.
func Collect(ctx context.Context) *HostFacts {
	return collectOS(ctx)
}
