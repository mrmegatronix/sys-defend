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

// ScanADBDevice audits a connected Android device via read-only ADB properties & mob-guard integrity checks.
func ScanADBDevice(ctx context.Context, serial string) (*engine.ScanReport, error) {
	start := time.Now().UTC()
	adbPath, err := exec.LookPath("adb")
	if err != nil {
		return nil, fmt.Errorf("adb not found in PATH")
	}

	adbShell := func(args ...string) string {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		full := append([]string{"-s", serial, "shell"}, args...)
		b, err := exec.CommandContext(cctx, adbPath, full...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}

	prop := func(key string) string { return adbShell("getprop", key) }

	model := prop("ro.product.model")
	ver := prop("ro.build.version.release")
	patch := prop("ro.build.version.security_patch")
	debuggable := prop("ro.debuggable")
	bootLocked := prop("ro.boot.flash.locked")
	verifiedBoot := prop("ro.boot.verifiedbootstate")
	cryptoState := prop("ro.crypto.state")
	selinux := adbShell("getenforce")

	now := time.Now().UTC()
	var findings []engine.Finding
	catPenalty := map[string]int{"updates": 0, "exploits": 0, "network": 0, "malware": 0}

	// 1. USB Debugging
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

	// 2. SELinux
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

	// 3. Bootloader Lock & Verified Boot (mob-guard)
	if bootLocked == "0" {
		catPenalty["exploits"] += 12
		findings = append(findings, engine.Finding{
			ID:           "ADB-BOOTLOADER-UNLOCKED",
			CheckID:      "EXP-001",
			Category:     "exploits",
			Title:        "Android Bootloader Unlocked",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     "ro.boot.flash.locked=0 — unauthorized boot/system image modifications are possible.",
			Remediation:  "Re-lock bootloader only after flashing signed stock or verified AVB OS.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-345"}, NIST: []string{"SI-7"}},
			ScorePenalty: 12,
			Timestamp:    now,
		})
	}
	if strings.EqualFold(verifiedBoot, "orange") || strings.EqualFold(verifiedBoot, "red") {
		sev := engine.SeverityHigh
		st := engine.StatusWarning
		pen := 10
		if strings.EqualFold(verifiedBoot, "red") {
			sev = engine.SeverityCritical
			st = engine.StatusCritical
			pen = 20
		}
		catPenalty["exploits"] += pen
		findings = append(findings, engine.Finding{
			ID:           "ADB-VERIFIED-BOOT",
			CheckID:      "EXP-001",
			Category:     "exploits",
			Title:        fmt.Sprintf("Android Verified Boot Warning (%s)", strings.ToUpper(verifiedBoot)),
			Status:       st,
			Severity:     sev,
			Evidence:     fmt.Sprintf("ro.boot.verifiedbootstate=%s — partition not verified against OEM root of trust.", verifiedBoot),
			Remediation:  "Verify OS provenance or clean-flash signed official firmware.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-345"}, NIST: []string{"SI-7"}},
			ScorePenalty: pen,
			Timestamp:    now,
		})
	}

	// 4. Userdata Encryption (mob-guard)
	if strings.EqualFold(cryptoState, "unencrypted") {
		catPenalty["exploits"] += 15
		findings = append(findings, engine.Finding{
			ID:           "ADB-UNENCRYPTED",
			CheckID:      "EXP-001",
			Category:     "exploits",
			Title:        "Android Userdata Storage Not Encrypted",
			Status:       engine.StatusCritical,
			Severity:     engine.SeverityHigh,
			Evidence:     "ro.crypto.state=unencrypted — physical extraction can read user data without authentication.",
			Remediation:  "Enable device passcode and full file-based encryption.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-311"}, NIST: []string{"SC-28"}},
			ScorePenalty: 15,
			Timestamp:    now,
		})
	}

	// 5. Debuggable build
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

	// 6. Rogue User CA Certificates (mob-guard)
	caOut := adbShell("ls", "/data/misc/user/0/cacerts-added")
	if caOut != "" && !strings.Contains(caOut, "No such file") && !strings.Contains(caOut, "Permission denied") {
		var certs []string
		for _, ln := range strings.Split(caOut, "\n") {
			if t := strings.TrimSpace(ln); t != "" {
				certs = append(certs, t)
			}
		}
		if len(certs) > 0 {
			catPenalty["network"] += 12
			findings = append(findings, engine.Finding{
				ID:           "ADB-USER-CA-CERTS",
				CheckID:      "NET-001",
				Category:     "network",
				Title:        fmt.Sprintf("Custom User CA Certificates Installed (%d)", len(certs)),
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityHigh,
				Evidence:     fmt.Sprintf("User-installed root CA certificates can intercept HTTPS traffic: %s", strings.Join(certs, ", ")),
				Remediation:  "Inspect Settings > Security > Encryption & Credentials > User Credentials and remove unknown CAs.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-295"}, NIST: []string{"SC-8"}},
				ScorePenalty: 12,
				Timestamp:    now,
			})
		}
	}

	// 7. Global HTTP Proxy Hijack (mob-guard)
	pxOut := adbShell("settings", "get", "global", "http_proxy")
	if pxOut != "" && !strings.EqualFold(pxOut, "null") && pxOut != ":0" && !strings.EqualFold(pxOut, "none") {
		catPenalty["network"] += 15
		findings = append(findings, engine.Finding{
			ID:           "ADB-HTTP-PROXY",
			CheckID:      "NET-001",
			Category:     "network",
			Title:        "Global HTTP Proxy Configured on Android Device",
			Status:       engine.StatusWarning,
			Severity:     engine.SeverityHigh,
			Evidence:     fmt.Sprintf("Global http_proxy=%s — device HTTP traffic may be intercepted.", pxOut),
			Remediation:  "Clear global HTTP proxy (`adb shell settings put global http_proxy :0`) unless authorized.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-300"}, NIST: []string{"SC-8"}},
			ScorePenalty: 15,
			Timestamp:    now,
		})
	}

	// 8. Active Accessibility Services & Device Admins/MDM (mob-guard)
	accOut := adbShell("settings", "get", "secure", "enabled_accessibility_services")
	if accOut != "" && !strings.EqualFold(accOut, "null") && !strings.EqualFold(accOut, "none") {
		svcs := strings.Split(accOut, ":")
		findings = append(findings, engine.Finding{
			ID:           "ADB-ACCESSIBILITY",
			CheckID:      "MAL-001",
			Category:     "malware",
			Title:        fmt.Sprintf("Active Accessibility Services Enabled (%d)", len(svcs)),
			Status:       engine.StatusSuggestion,
			Severity:     engine.SeverityMedium,
			Evidence:     fmt.Sprintf("Enabled accessibility services can read screen content and simulate taps: %s", accOut),
			Remediation:  "Audit Settings > Accessibility and disable unrecognized services.",
			Compliance:   engine.ComplianceTags{CWE: []string{"CWE-276"}, NIST: []string{"AC-6"}},
			ScorePenalty: 5,
			Timestamp:    now,
		})
	}
	if admOut := adbShell("dumpsys", "device_policy"); admOut != "" {
		var admins []string
		for _, ln := range strings.Split(admOut, "\n") {
			if strings.Contains(ln, "AdminInfo{") || strings.Contains(ln, "Device Owner:") {
				admins = append(admins, strings.TrimSpace(ln))
			}
		}
		if len(admins) > 0 {
			findings = append(findings, engine.Finding{
				ID:          "ADB-DEVICE-ADMINS",
				CheckID:     "MAL-001",
				Category:    "malware",
				Title:       fmt.Sprintf("Active Device Administrators / MDM (%d)", len(admins)),
				Status:      engine.StatusSuggestion,
				Severity:    engine.SeverityMedium,
				Evidence:    admins[0],
				Remediation: "Verify authorized corporate MDM; revoke unrecognized Device Admins.",
				Compliance:  engine.ComplianceTags{NIST: []string{"CM-7"}},
				Timestamp:   now,
			})
		}
	}

	// 9. Stalkerware Package Check & Spyware Process IOCs (mob-guard)
	knownStalkerware := map[string]string{
		"com.mspy.mspy":                     "mSpy Stalkerware",
		"com.android.core.mng":              "mSpy Disguised Service",
		"com.flexispy.main":                 "FlexiSPY Stalkerware",
		"com.lsdroid.cerberus":              "Cerberus Remote Control",
		"com.cocospy.android":               "Cocospy Stalkerware",
		"com.spyic.android":                 "Spyic Stalkerware",
		"com.hoverwatch.app":                "Hoverwatch Stalkerware",
		"com.clevguard.kidsguardpro":        "KidsGuard Pro Stalkerware",
		"com.thetruthspy.app":               "TheTruthSpy Stalkerware",
		"com.spyzie.app":                    "Spyzie Stalkerware",
		"com.xnspy.app":                     "XNSPY Stalkerware",
		"com.mobistealth.app":               "MobiStealth Stalkerware",
		"com.umobix.app":                    "uMobix Stalkerware",
		"com.eyezy.app":                     "eyeZy Stalkerware",
		"com.spyera.android":                "Spyera Spyware",
		"com.android.system.update.service": "Disguised Stalkerware",
	}
	if pkgOut := adbShell("pm", "list", "packages", "-3"); pkgOut != "" {
		var stalkHits []string
		for _, ln := range strings.Split(pkgOut, "\n") {
			pkg := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "package:"))
			if desc, ok := knownStalkerware[pkg]; ok {
				stalkHits = append(stalkHits, fmt.Sprintf("%s (%s)", pkg, desc))
			}
		}
		if len(stalkHits) > 0 {
			catPenalty["malware"] += 35
			findings = append(findings, engine.Finding{
				ID:           "ADB-STALKERWARE",
				CheckID:      "MAL-001",
				Category:     "malware",
				Title:        "Known Stalkerware / Commercial Spyware Package Detected",
				Status:       engine.StatusCritical,
				Severity:     engine.SeverityCritical,
				Evidence:     strings.Join(stalkHits, ", "),
				Remediation:  "Quarantine APK and uninstall offending package immediately; rotate credentials.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, NIST: []string{"SI-3"}},
				ScorePenalty: 35,
				Timestamp:    now,
			})
		}
	}

	knownSpywareProcs := map[string]string{
		"frida-server":    "Frida instrumentation daemon",
		"re.frida.server": "Frida injection daemon",
		"magiskd":         "Magisk root daemon",
		"ksud":            "KernelSU root daemon",
	}
	if psOut := adbShell("ps", "-A"); psOut != "" {
		lowPS := strings.ToLower(psOut)
		var procHits []string
		for proc, desc := range knownSpywareProcs {
			if strings.Contains(lowPS, proc) {
				procHits = append(procHits, fmt.Sprintf("%s (%s)", proc, desc))
			}
		}
		if len(procHits) > 0 {
			catPenalty["malware"] += 20
			findings = append(findings, engine.Finding{
				ID:           "ADB-SPYWARE-PROC",
				CheckID:      "MAL-001",
				Category:     "malware",
				Title:        "Suspicious Hooking / Root Daemon Detected via ADB",
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityHigh,
				Evidence:     strings.Join(procHits, ", "),
				Remediation:  "Investigate running daemon; clean-flash firmware if unauthorized.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-506"}, NIST: []string{"SI-3"}},
				ScorePenalty: 20,
				Timestamp:    now,
			})
		}
	}

	// 10. Non-loopback Listening Sockets (mob-guard)
	if netOut := adbShell("ss", "-tlnp"); netOut != "" {
		var exposed []string
		for _, ln := range strings.Split(netOut, "\n") {
			if strings.Contains(ln, "0.0.0.0:") || strings.Contains(ln, "*:") || strings.Contains(ln, "[::]:") {
				exposed = append(exposed, strings.TrimSpace(ln))
			}
		}
		if len(exposed) > 0 {
			catPenalty["network"] += 8
			findings = append(findings, engine.Finding{
				ID:           "ADB-EXPOSED-SOCKETS",
				CheckID:      "NET-001",
				Category:     "network",
				Title:        fmt.Sprintf("Exposed Non-Loopback TCP Sockets on Android (%d)", len(exposed)),
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityMedium,
				Evidence:     exposed[0],
				Remediation:  "Confirm wireless ADB or unauthorized remote shells are disabled.",
				Compliance:   engine.ComplianceTags{NIST: []string{"SC-7"}},
				ScorePenalty: 8,
				Timestamp:    now,
			})
		}
	}

	// 11. Android Security Patch Level Staleness (mob-guard cve_matcher)
	if splDate, err := time.Parse("2006-01-02", strings.TrimSpace(patch)); err == nil {
		ageDays := int(time.Since(splDate).Hours() / 24)
		if ageDays > 180 {
			catPenalty["updates"] += 15
			findings = append(findings, engine.Finding{
				ID:           "ADB-PATCH-STALE",
				CheckID:      "UPD-001",
				Category:     "updates",
				Title:        fmt.Sprintf("Severely Outdated Android Security Patch (%d days old)", ageDays),
				Status:       engine.StatusWarning,
				Severity:     engine.SeverityHigh,
				Evidence:     fmt.Sprintf("Android %s | Security Patch: %s (%d days old)", ver, patch, ageDays),
				Remediation:  "Install latest official vendor OTA or verified security-maintained ROM.",
				Compliance:   engine.ComplianceTags{CWE: []string{"CWE-1104"}, NIST: []string{"SI-2"}},
				ScorePenalty: 15,
				Timestamp:    now,
			})
		} else if ageDays > 90 {
			catPenalty["updates"] += 8
			findings = append(findings, engine.Finding{
				ID:           "ADB-PATCH-BEHIND",
				CheckID:      "UPD-001",
				Category:     "updates",
				Title:        fmt.Sprintf("Android Security Patch Behind Schedule (%d days old)", ageDays),
				Status:       engine.StatusSuggestion,
				Severity:     engine.SeverityMedium,
				Evidence:     fmt.Sprintf("Android %s | Security Patch: %s (%d days old)", ver, patch, ageDays),
				Remediation:  "Check Settings > System > System Update for latest vendor OTA.",
				Compliance:   engine.ComplianceTags{NIST: []string{"SI-2"}},
				ScorePenalty: 8,
				Timestamp:    now,
			})
		} else {
			findings = append(findings, engine.Finding{
				ID:         "ADB-PATCH-LEVEL",
				CheckID:    "UPD-001",
				Category:   "updates",
				Title:      "Android OS & Security Patch Level",
				Status:     engine.StatusOK,
				Severity:   engine.SeverityInfo,
				Evidence:   fmt.Sprintf("Android %s | Security Patch: %s (%d days old)", ver, patch, ageDays),
				Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
				Timestamp:  now,
			})
		}
	} else {
		findings = append(findings, engine.Finding{
			ID:         "ADB-PATCH-LEVEL",
			CheckID:    "UPD-001",
			Category:   "updates",
			Title:      "Android OS & Security Patch Level",
			Status:     engine.StatusSuggestion,
			Severity:   engine.SeverityLow,
			Evidence:   fmt.Sprintf("Android %s | Security Patch: %q (unparseable)", ver, patch),
			Compliance: engine.ComplianceTags{NIST: []string{"SI-2"}},
			Timestamp:  now,
		})
	}

	osDesc := fmt.Sprintf("Android %s (%s, Patch %s)", ver, model, patch)
	return buildRemoteReport(serial, osDesc, "adb-device", start, findings, catPenalty), nil
}
