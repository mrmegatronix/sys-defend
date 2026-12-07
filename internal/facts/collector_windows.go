//go:build windows

package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func detectPrivilege() engine.PrivilegeLevel {
	tok := windows.GetCurrentProcessToken()
	if tok.IsElevated() {
		u, err := user.Current()
		if err == nil && strings.Contains(strings.ToUpper(u.Username), "SYSTEM") {
			return engine.PrivilegeSystem
		}
		return engine.PrivilegeElevated
	}
	return engine.PrivilegeNone
}

func collectOS(ctx context.Context) *HostFacts {
	hostname, _ := os.Hostname()
	usrName := "unknown"
	if u, err := user.Current(); err == nil {
		usrName = u.Username
	}

	prodName, displayVer, build, ubr := readWindowsVersion()
	osVer := prodName
	if displayVer != "" {
		osVer = fmt.Sprintf("%s %s (Build %s.%s)", prodName, displayVer, build, ubr)
	} else if build != "" {
		osVer = fmt.Sprintf("%s (Build %s.%s)", prodName, build, ubr)
	}

	procs := collectWindowsProcesses(ctx)
	procMap := make(map[int]ProcessInfo, len(procs))
	for _, p := range procs {
		procMap[p.PID] = p
	}

	return &HostFacts{
		Host: engine.HostSummary{
			Hostname:   hostname,
			OS:         runtime.GOOS,
			Arch:       runtime.GOARCH,
			Distro:     prodName,
			OSVersion:  osVer,
			Kernel:     fmt.Sprintf("%s.%s", build, ubr),
			CurrentUsr: usrName,
		},
		Privilege:        detectPrivilege(),
		WindowsBuild:     build,
		WindowsUBR:       ubr,
		Packages:         collectWindowsPackages(),
		Processes:        procs,
		Listeners:        collectWindowsListeners(ctx, procMap),
		FirewallProfiles: collectWindowsFirewallProfiles(),
		CollectedAt:      time.Now().UTC(),
	}
}

func readWindowsVersion() (product, displayVer, build, ubr string) {
	product = "Windows"
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()

	if v, _, err := k.GetStringValue("ProductName"); err == nil && v != "" {
		product = v
	}
	if v, _, err := k.GetStringValue("DisplayVersion"); err == nil {
		displayVer = v
	}
	if v, _, err := k.GetStringValue("CurrentBuildNumber"); err == nil {
		build = v
		if bNum, err := strconv.Atoi(build); err == nil && bNum >= 22000 && strings.Contains(product, "Windows 10") {
			product = strings.Replace(product, "Windows 10", "Windows 11", 1)
		}
	}
	if v, _, err := k.GetIntegerValue("UBR"); err == nil {
		ubr = strconv.FormatUint(v, 10)
	}
	return
}

func collectWindowsPackages() []Package {
	type regRoot struct {
		root registry.Key
		path string
		src  string
	}
	roots := []regRoot{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "HKLM"},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "HKLM-WOW64"},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "HKCU"},
	}

	seen := map[string]bool{}
	var pkgs []Package
	for _, r := range roots {
		k, err := registry.OpenKey(r.root, r.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		subkeys, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			continue
		}
		for _, sub := range subkeys {
			sk, err := registry.OpenKey(r.root, r.path+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, err1 := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			sk.Close()
			if err1 != nil || strings.TrimSpace(name) == "" {
				continue
			}
			key := strings.ToLower(name) + "@" + ver
			if seen[key] {
				continue
			}
			seen[key] = true
			norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), " ", "-"))
			pkgs = append(pkgs, Package{
				Name:      strings.TrimSpace(name),
				Version:   strings.TrimSpace(ver),
				Ecosystem: "windows",
				PURL:      fmt.Sprintf("pkg:generic/%s@%s", norm, strings.TrimSpace(ver)),
				Source:    r.src,
			})
		}
	}
	return pkgs
}

func collectWindowsProcesses(ctx context.Context) []ProcessInfo {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return nil
	}
	r := csv.NewReader(bytes.NewReader(out))
	rows, err := r.ReadAll()
	if err != nil {
		return nil
	}
	procs := make([]ProcessInfo, 0, len(rows))
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(row[1]))
		if err != nil {
			continue
		}
		procs = append(procs, ProcessInfo{
			PID:  pid,
			Name: strings.TrimSpace(row[0]),
		})
	}
	return procs
}

func collectWindowsListeners(ctx context.Context, procMap map[int]ProcessInfo) []Listener {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "netstat", "-ano").Output()
	if err != nil {
		return nil
	}
	var listeners []Listener
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		var localAddr, pidStr string
		if proto == "tcp" {
			if len(fields) < 5 || !strings.EqualFold(fields[3], "LISTENING") {
				continue
			}
			localAddr = fields[1]
			pidStr = fields[4]
		} else {
			localAddr = fields[1]
			pidStr = fields[3]
		}
		idx := strings.LastIndex(localAddr, ":")
		if idx <= 0 || idx >= len(localAddr)-1 {
			continue
		}
		addr := strings.Trim(localAddr[:idx], "[]")
		port, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil {
			continue
		}
		pid, _ := strconv.Atoi(pidStr)
		dedup := fmt.Sprintf("%s:%s:%d:%d", proto, addr, port, pid)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		pName := procMap[pid].Name
		listeners = append(listeners, Listener{
			Proto:       proto,
			Address:     addr,
			Port:        port,
			PID:         pid,
			ProcessName: pName,
			Exposed:     IsExposedAddress(addr),
		})
	}
	return listeners
}

func collectWindowsFirewallProfiles() []FirewallProfile {
	profiles := []struct {
		name string
		path string
	}{
		{"Domain", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`},
		{"Private", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`},
		{"Public", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`},
	}

	var out []FirewallProfile
	for _, p := range profiles {
		fp := FirewallProfile{
			Name:            p.name,
			Engine:          "windows-defender-firewall",
			Enabled:         true,
			DefaultInbound:  "block",
			DefaultOutbound: "allow",
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, p.path, registry.QUERY_VALUE)
		if err != nil {
			fp.DefaultInbound = "unknown"
			fp.DefaultOutbound = "unknown"
			out = append(out, fp)
			continue
		}
		if v, _, err := k.GetIntegerValue("EnableFirewall"); err == nil {
			fp.Enabled = (v != 0)
		}
		if v, _, err := k.GetIntegerValue("DefaultInboundAction"); err == nil {
			if v == 0 {
				fp.DefaultInbound = "allow"
			} else {
				fp.DefaultInbound = "block"
			}
		}
		if v, _, err := k.GetIntegerValue("DefaultOutboundAction"); err == nil {
			if v == 1 {
				fp.DefaultOutbound = "block"
			} else {
				fp.DefaultOutbound = "allow"
			}
		}
		k.Close()
		out = append(out, fp)
	}
	return out
}
