//go:build windows

package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

var reWinKB = regexp.MustCompile(`(?i)\bKB\d{6,8}\b`)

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

	var (
		wg         sync.WaitGroup
		pkgs       []Package
		hotfixes   []string
		procs      []ProcessInfo
		fwProfiles []FirewallProfile
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		pkgs, hotfixes = collectWindowsPackagesAndHotfixes()
	}()
	go func() {
		defer wg.Done()
		procs = collectWindowsProcesses(ctx)
	}()
	go func() {
		defer wg.Done()
		fwProfiles = collectWindowsFirewallProfiles()
	}()
	wg.Wait()

	procMap := make(map[int]ProcessInfo, len(procs))
	for _, p := range procs {
		procMap[p.PID] = p
	}
	listeners := collectWindowsListeners(ctx, procMap)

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
		Hotfixes:         hotfixes,
		Packages:         pkgs,
		Processes:        procs,
		Listeners:        listeners,
		FirewallProfiles: fwProfiles,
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

func collectWindowsPackagesAndHotfixes() ([]Package, []string) {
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
	seenKB := map[string]bool{}
	var pkgs []Package
	var hotfixes []string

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
			if kb := reWinKB.FindString(sub); kb != "" {
				kbUp := strings.ToUpper(kb)
				if !seenKB[kbUp] {
					seenKB[kbUp] = true
					hotfixes = append(hotfixes, kbUp)
				}
			}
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
			if kb := reWinKB.FindString(name); kb != "" {
				kbUp := strings.ToUpper(kb)
				if !seenKB[kbUp] {
					seenKB[kbUp] = true
					hotfixes = append(hotfixes, kbUp)
				}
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
	return pkgs, hotfixes
}

func collectWindowsProcesses(ctx context.Context) []ProcessInfo {
	res, err := safeexec.Run(ctx, 5*time.Second, "tasklist", "/FO", "CSV", "/NH")
	if err != nil {
		return nil
	}
	r := csv.NewReader(bytes.NewReader(res.Stdout))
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
	res, err := safeexec.Run(ctx, 5*time.Second, "netstat", "-ano")
	if err != nil {
		return nil
	}
	var listeners []Listener
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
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
			// Locale-safe listening check: foreign address is 0.0.0.0:0 or [::]:0 or *:* when listening.
			if len(fields) < 5 {
				continue
			}
			foreign := fields[2]
			isListening := strings.EqualFold(fields[3], "LISTENING") || foreign == "0.0.0.0:0" || foreign == "[::]:0" || foreign == "*:*"
			if !isListening {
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
		name    string
		path    string
		gpoPath string
	}{
		{"Domain", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`, `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`},
		{"Private", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`, `SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile`},
		{"Public", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`, `SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile`},
	}

	var out []FirewallProfile
	for _, p := range profiles {
		// Fail closed on registry read failure (Enabled: false, DefaultInbound: unknown).
		fp := FirewallProfile{
			Name:            p.name,
			Engine:          "windows-defender-firewall",
			Enabled:         false,
			DefaultInbound:  "unknown",
			DefaultOutbound: "unknown",
		}
		applyKey := func(regPath string) bool {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, regPath, registry.QUERY_VALUE)
			if err != nil {
				return false
			}
			defer k.Close()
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
			return true
		}

		if applyKey(p.path) {
			if fp.DefaultInbound == "unknown" {
				fp.DefaultInbound = "block"
			}
			if fp.DefaultOutbound == "unknown" {
				fp.DefaultOutbound = "allow"
			}
		}
		// GPO policy overrides local profile settings when present.
		applyKey(p.gpoPath)
		out = append(out, fp)
	}
	return out
}
