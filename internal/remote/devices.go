package remote

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type ConnectedDevice struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`   // "lan" | "adb"
	Label   string `json:"label"`
	Address string `json:"address"`
	MAC     string `json:"mac,omitempty"`
	State   string `json:"state"`
}

// DiscoverDevices enumerates connected USB/ADB devices and active LAN ARP neighbors.
func DiscoverDevices(ctx context.Context) []ConnectedDevice {
	var devices []ConnectedDevice

	// 1. ADB connected Android devices
	if adbPath, err := exec.LookPath("adb"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := exec.CommandContext(cctx, adbPath, "devices", "-l").Output()
		cancel()
		if err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "List of devices") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					model := fields[0]
					for _, f := range fields[2:] {
						if strings.HasPrefix(f, "model:") {
							model = strings.TrimPrefix(f, "model:")
						}
					}
					devices = append(devices, ConnectedDevice{
						ID:      fields[0],
						Kind:    "adb",
						Label:   fmt.Sprintf("Android (%s)", model),
						Address: fields[0],
						State:   fields[1],
					})
				}
			}
		}
	}

	// 2. LAN ARP neighbors
	seenIP := map[string]bool{}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var out []byte
	var err error
	if runtime.GOOS == "windows" {
		out, err = exec.CommandContext(cctx, "arp", "-a").Output()
	} else {
		out, err = exec.CommandContext(cctx, "ip", "neigh").Output()
	}
	if err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 {
				continue
			}
			ipStr := fields[0]
			ip := net.ParseIP(ipStr)
			if ip == nil || ip.IsMulticast() || ip.IsLoopback() || strings.HasSuffix(ipStr, ".255") {
				continue
			}
			if seenIP[ipStr] {
				continue
			}
			seenIP[ipStr] = true
			mac := ""
			state := "reachable"
			if runtime.GOOS == "windows" {
				mac = fields[1]
				state = fields[2]
				if strings.EqualFold(mac, "ff-ff-ff-ff-ff-ff") {
					continue
				}
			} else {
				for i, f := range fields {
					if f == "lladdr" && i+1 < len(fields) {
						mac = fields[i+1]
					}
				}
				state = fields[len(fields)-1]
			}
			devices = append(devices, ConnectedDevice{
				ID:      "lan-" + ipStr,
				Kind:    "lan",
				Label:   "LAN Device " + ipStr,
				Address: ipStr,
				MAC:     mac,
				State:   state,
			})
		}
	}
	return devices
}

// ScanADBDevice audits a connected Android device via read-only ADB properties.
func ScanADBDevice(ctx context.Context, serial string) (*engine.ScanReport, error) {
	start := time.Now().UTC()
	adbPath, err := exec.LookPath("adb")
	if err != nil {
		return nil, fmt.Errorf("adb not found in PATH")
	}

	prop := func(key string) string {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		b, err := exec.CommandContext(cctx, adbPath, "-s", serial, "shell", "getprop", key).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}

	model := prop("ro.product.model")
	ver := prop("ro.build.version.release")
	patch := prop("ro.build.version.security_patch")
	debuggable := prop("ro.debuggable")

	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	seOut, _ := exec.CommandContext(cctx, adbPath, "-s", serial, "shell", "getenforce").Output()
	cancel()
	selinux := strings.TrimSpace(string(seOut))

	now := time.Now().UTC()
	var findings []engine.Finding
	catPenalty := map[string]int{"updates": 0, "exploits": 0, "network": 0}

	findings = append(findings, engine.Finding{
		ID:          "ADB-USB-DEBUG",
		CheckID:     "NET-001",
		Category:    "network",
		Title:       "USB Debugging (ADB) Enabled on Connected Device",
		Status:      engine.StatusSuggestion,
		Severity:    engine.SeverityLow,
		Evidence:    fmt.Sprintf("Device %s (%s) is actively exposing ADB shell access.", serial, model),
		Remediation: "Disable Developer Options / USB Debugging when not actively developing.",
		Compliance:  engine.ComplianceTags{CIS: []string{"CIS-4.8"}, NIST: []string{"CM-7"}},
		Timestamp:   now,
	})

	if strings.EqualFold(selinux, "Enforcing") {
		findings = append(findings, engine.Finding{
			ID:         "ADB-SELINUX-OK",
			CheckID:    "EXP-001",
			Category:   "exploits",
			Title:      "Android SELinux Enforcing",
			Status:     engine.StatusOK,
			Severity:   engine.SeverityInfo,
			Evidence:   "SELinux mode: Enforcing.",
			Compliance: engine.ComplianceTags{NIST: []string{"AC-3"}},
			Timestamp:  now,
		})
	} else {
		catPenalty["exploits"] += 15
		findings = append(findings, engine.Finding{
			ID:           "ADB-SELINUX-WEAK",
			CheckID:      "EXP-001",
			Category:     "exploits",
			Title:        "Android SELinux Not Enforcing",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("SELinux mode reported: %q.", selinux),
			Remediation:  "Restore stock signed firmware with SELinux Enforcing.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-284"}, NIST: []string{"AC-3"}},
			ScorePenalty: 15,
			Timestamp:    now,
		})
	}

	if debuggable == "1" {
		catPenalty["exploits"] += 10
		findings = append(findings, engine.Finding{
			ID:           "ADB-RO-DEBUGGABLE",
			CheckID:      "EXP-001",
			Category:     "exploits",
			Title:        "Device Build Is Debuggable (ro.debuggable=1)",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     "ro.debuggable=1 allows elevated debugging/root shell access.",
			Remediation:  "Use production user builds (`ro.debuggable=0`) on daily-driver devices.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-489"}, NIST: []string{"CM-7"}},
			ScorePenalty: 10,
			Timestamp:    now,
		})
	}

	findings = append(findings, engine.Finding{
		ID:         "ADB-PATCH-LEVEL",
		CheckID:    "UPD-001",
		Category:   "updates",
		Title:      "Android OS & Security Patch Level",
		Status:     engine.StatusOK,
		Severity:   engine.SeverityInfo,
		Evidence:   fmt.Sprintf("Android %s | Security Patch: %s", ver, patch),
		Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
		Timestamp:  now,
	})

	osDesc := fmt.Sprintf("Android %s (%s, Patch %s)", ver, model, patch)
	return buildRemoteReport(serial, osDesc, "adb-device", start, findings, catPenalty), nil
}
