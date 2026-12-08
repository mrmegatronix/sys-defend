//go:build linux

package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

var reSSPid = regexp.MustCompile(`pid=(\d+)`)

func detectPrivilege() engine.PrivilegeLevel {
	if os.Geteuid() == 0 {
		return engine.PrivilegeSystem
	}
	return engine.PrivilegeNone
}

func collectOS(ctx context.Context) *HostFacts {
	hostname, _ := os.Hostname()
	usrName := "unknown"
	if u, err := user.Current(); err == nil {
		usrName = u.Username
	}
	distro, ver := readLinuxDistro()
	kernel := strings.TrimSpace(readFirstLine("/proc/sys/kernel/osrelease"))
	priv := detectPrivilege()

	var (
		wg         sync.WaitGroup
		pkgs       []Package
		procs      []ProcessInfo
		listeners  []Listener
		fwProfiles []FirewallProfile
		fwPermDeny bool
	)

	wg.Add(4)
	go func() {
		defer wg.Done()
		pkgs = collectLinuxPackages(ctx, distro)
	}()
	go func() {
		defer wg.Done()
		procs = collectLinuxProcesses()
	}()
	go func() {
		defer wg.Done()
		listeners = collectLinuxListeners(ctx)
	}()
	go func() {
		defer wg.Done()
		fwProfiles, fwPermDeny = collectLinuxFirewall(ctx, priv)
	}()
	wg.Wait()

	return &HostFacts{
		Host: engine.HostSummary{
			Hostname:   hostname,
			OS:         runtime.GOOS,
			Arch:       runtime.GOARCH,
			Distro:     distro,
			OSVersion:  ver,
			Kernel:     kernel,
			CurrentUsr: usrName,
		},
		Privilege:                priv,
		Packages:                 pkgs,
		Processes:                procs,
		Listeners:                listeners,
		FirewallProfiles:         fwProfiles,
		FirewallPermissionDenied: fwPermDeny,
		CollectedAt:              time.Now().UTC(),
	}
}

func readFirstLine(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func readLinuxDistro() (name, pretty string) {
	name = "linux"
	pretty = "Linux"
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "ID=") {
			name = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
		} else if strings.HasPrefix(line, "PRETTY_NAME=") {
			pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return
}

func collectLinuxPackages(ctx context.Context, distro string) []Package {
	if pkgs := parseDpkgStatus("/var/lib/dpkg/status", distro); len(pkgs) > 0 {
		return pkgs
	}
	if pkgs := parseApkInstalled("/lib/apk/db/installed", distro); len(pkgs) > 0 {
		return pkgs
	}
	if res, err := safeexec.Run(ctx, 5*time.Second, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"); err == nil {
		var pkgs []Package
		sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			parts := strings.Split(sc.Text(), "\t")
			if len(parts) == 2 {
				ver := strings.TrimPrefix(parts[1], "0:")
				pkgs = append(pkgs, Package{
					Name:      parts[0],
					Version:   ver,
					Ecosystem: "rpm",
					PURL:      fmt.Sprintf("pkg:rpm/%s/%s@%s", distro, parts[0], ver),
					Source:    "rpm",
				})
			}
		}
		if sc.Err() == nil {
			return pkgs
		}
	}
	return nil
}

func parseDpkgStatus(path, distro string) []Package {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var pkgs []Package
	var name, ver, status string
	flush := func() {
		// Require exact "install ok installed" to exclude not-installed/half-installed/deinstall states.
		if name != "" && status == "install ok installed" {
			pkgs = append(pkgs, Package{
				Name:      name,
				Version:   ver,
				Ecosystem: "deb",
				PURL:      fmt.Sprintf("pkg:deb/%s/%s@%s", distro, name, ver),
				Source:    "dpkg",
			})
		}
		name, ver, status = "", "", ""
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "Package: ") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
		} else if strings.HasPrefix(line, "Version: ") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		} else if strings.HasPrefix(line, "Status: ") {
			status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
		}
	}
	flush()
	if sc.Err() != nil {
		return pkgs
	}
	return pkgs
}

func parseApkInstalled(path, distro string) []Package {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var pkgs []Package
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			pkgs = append(pkgs, Package{
				Name:      name,
				Version:   ver,
				Ecosystem: "apk",
				PURL:      fmt.Sprintf("pkg:apk/%s/%s@%s", distro, name, ver),
				Source:    "apk",
			})
		}
		name, ver = "", ""
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
		} else if strings.HasPrefix(line, "V:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
		}
	}
	flush()
	return pkgs
}

func collectLinuxProcesses() []ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var procs []ProcessInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(readFirstLine(filepath.Join("/proc", e.Name(), "comm")))
		exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		cmdline := readProcCmdline(filepath.Join("/proc", e.Name(), "cmdline"))
		uid, ppid := readProcStatusMeta(filepath.Join("/proc", e.Name(), "status"))
		procs = append(procs, ProcessInfo{
			PID:     pid,
			PPID:    ppid,
			Name:    comm,
			ExePath: exe,
			Cmdline: cmdline,
			User:    uid,
		})
	}
	return procs
}

func readProcCmdline(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b) > 2048 {
		b = b[:2048]
	}
	b = bytes.ReplaceAll(b, []byte{0}, []byte{' '})
	return strings.TrimSpace(string(b))
}

func readProcStatusMeta(path string) (uid string, ppid int) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "PPid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ppid, _ = strconv.Atoi(fields[1])
			}
		} else if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				uid = fields[1]
				if uid == "0" {
					uid = "root"
				}
			}
		}
		if uid != "" && ppid != 0 {
			break
		}
	}
	return uid, ppid
}

func collectLinuxListeners(ctx context.Context) []Listener {
	if res, err := safeexec.Run(ctx, 5*time.Second, "ss", "-tulnpH"); err == nil && len(res.Stdout) > 0 {
		if listeners := parseSSOutput(res.Stdout); len(listeners) > 0 {
			return listeners
		}
	}
	// Fallback to /proc/net/tcp and /proc/net/tcp6 when ss is unavailable.
	var fallback []Listener
	fallback = append(fallback, parseProcNetTCP("/proc/net/tcp", false)...)
	fallback = append(fallback, parseProcNetTCP("/proc/net/tcp6", true)...)
	return fallback
}

func parseSSOutput(out []byte) []Listener {
	var listeners []Listener
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		local := fields[4]
		idx := strings.LastIndex(local, ":")
		if idx <= 0 || idx >= len(local)-1 {
			continue
		}
		addr := strings.Trim(local[:idx], "[]")
		port, err := strconv.Atoi(local[idx+1:])
		if err != nil {
			continue
		}
		procName := ""
		pid := 0
		if len(fields) >= 7 {
			procField := strings.Join(fields[6:], " ")
			procName = procField
			if m := reSSPid.FindStringSubmatch(procField); len(m) == 2 {
				pid, _ = strconv.Atoi(m[1])
			}
		}
		listeners = append(listeners, Listener{
			Proto:       proto,
			Address:     addr,
			Port:        port,
			PID:         pid,
			ProcessName: procName,
			Exposed:     IsExposedAddress(addr),
		})
	}
	return listeners
}

func parseProcNetTCP(path string, ipv6 bool) []Listener {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Listener
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[3] != "0A" { // 0A == TCP_LISTEN
			continue
		}
		parts := strings.Split(fields[1], ":")
		if len(parts) != 2 {
			continue
		}
		port64, err := strconv.ParseInt(parts[1], 16, 32)
		if err != nil {
			continue
		}
		ipStr := decodeProcHexIP(parts[0], ipv6)
		if ipStr == "" {
			continue
		}
		out = append(out, Listener{
			Proto:   "tcp",
			Address: ipStr,
			Port:    int(port64),
			Exposed: IsExposedAddress(ipStr),
		})
	}
	return out
}

func decodeProcHexIP(h string, ipv6 bool) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return ""
	}
	if !ipv6 && len(b) == 4 {
		return net.IPv4(b[3], b[2], b[1], b[0]).String()
	}
	if ipv6 && len(b) == 16 {
		var ip [16]byte
		for i := 0; i < 16; i += 4 {
			ip[i] = b[i+3]
			ip[i+1] = b[i+2]
			ip[i+2] = b[i+1]
			ip[i+3] = b[i]
		}
		return net.IP(ip[:]).String()
	}
	return ""
}

func collectLinuxFirewall(ctx context.Context, priv engine.PrivilegeLevel) ([]FirewallProfile, bool) {
	var out []FirewallProfile
	permDenied := false

	if _, err := safeexec.ResolveTrustedBinary("ufw"); err == nil {
		res, err := safeexec.Run(ctx, 3*time.Second, "ufw", "status", "verbose")
		if err == nil {
			s := strings.ToLower(string(res.Stdout))
			defIn := "unknown"
			if strings.Contains(s, "default: deny (incoming)") || strings.Contains(s, "default: reject (incoming)") {
				defIn = "block"
			} else if strings.Contains(s, "default: allow (incoming)") {
				defIn = "allow"
			}
			out = append(out, FirewallProfile{
				Name:           "ufw",
				Engine:         "ufw",
				Enabled:        strings.Contains(s, "status: active"),
				DefaultInbound: defIn,
			})
		} else if priv == engine.PrivilegeNone || isPermError(res.Stderr) {
			permDenied = true
		}
	}

	if _, err := safeexec.ResolveTrustedBinary("firewall-cmd"); err == nil {
		res, err := safeexec.Run(ctx, 3*time.Second, "firewall-cmd", "--state")
		if err == nil {
			running := strings.Contains(strings.ToLower(string(res.Stdout)), "running")
			defIn := "block"
			if zRes, zErr := safeexec.Run(ctx, 3*time.Second, "firewall-cmd", "--get-default-zone"); zErr == nil {
				zone := strings.TrimSpace(string(zRes.Stdout))
				if strings.EqualFold(zone, "trusted") {
					defIn = "allow"
				}
			}
			out = append(out, FirewallProfile{
				Name:           "firewalld",
				Engine:         "firewalld",
				Enabled:        running,
				DefaultInbound: defIn,
			})
		} else if priv == engine.PrivilegeNone || isPermError(res.Stderr) {
			permDenied = true
		}
	}

	if len(out) == 0 {
		if _, err := safeexec.ResolveTrustedBinary("nft"); err == nil {
			res, err := safeexec.Run(ctx, 3*time.Second, "nft", "list", "ruleset")
			if err == nil {
				txt := strings.ToLower(string(res.Stdout))
				hasRules := len(bytes.TrimSpace(res.Stdout)) > 0
				defIn := "unknown"
				if strings.Contains(txt, "hook input") && (strings.Contains(txt, "policy drop") || strings.Contains(txt, "policy reject")) {
					defIn = "block"
				} else if strings.Contains(txt, "hook input") && strings.Contains(txt, "policy accept") {
					defIn = "allow"
				}
				out = append(out, FirewallProfile{
					Name:           "nftables",
					Engine:         "nftables",
					Enabled:        hasRules,
					DefaultInbound: defIn,
				})
			} else if priv == engine.PrivilegeNone || isPermError(res.Stderr) {
				permDenied = true
			}
		}
	}

	if len(out) == 0 {
		if _, err := safeexec.ResolveTrustedBinary("iptables"); err == nil {
			res, err := safeexec.Run(ctx, 3*time.Second, "iptables", "-L", "INPUT", "-n")
			if err == nil {
				firstLine := strings.ToLower(strings.SplitN(string(res.Stdout), "\n", 2)[0])
				defIn := "unknown"
				if strings.Contains(firstLine, "policy drop") || strings.Contains(firstLine, "policy reject") {
					defIn = "block"
				} else if strings.Contains(firstLine, "policy accept") {
					defIn = "allow"
				}
				out = append(out, FirewallProfile{
					Name:           "iptables",
					Engine:         "iptables",
					Enabled:        strings.Contains(firstLine, "chain input"),
					DefaultInbound: defIn,
				})
			} else if priv == engine.PrivilegeNone || isPermError(res.Stderr) {
				permDenied = true
			}
		}
	}

	return out, permDenied
}

func isPermError(stderr []byte) bool {
	s := strings.ToLower(string(stderr))
	return strings.Contains(s, "permission denied") ||
		strings.Contains(s, "must be root") ||
		strings.Contains(s, "operation not permitted") ||
		strings.Contains(s, "authorization failed")
}
