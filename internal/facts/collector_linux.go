//go:build linux

package facts

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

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
		Privilege:        detectPrivilege(),
		Packages:         collectLinuxPackages(ctx, distro),
		Processes:        collectLinuxProcesses(),
		Listeners:        collectLinuxListeners(ctx),
		FirewallProfiles: collectLinuxFirewall(ctx),
		CollectedAt:      time.Now().UTC(),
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
	if _, err := exec.LookPath("rpm"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n").Output()
		if err == nil {
			var pkgs []Package
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				parts := strings.Split(sc.Text(), "\t")
				if len(parts) == 2 {
					pkgs = append(pkgs, Package{
						Name:      parts[0],
						Version:   parts[1],
						Ecosystem: "rpm",
						PURL:      fmt.Sprintf("pkg:rpm/%s/%s@%s", distro, parts[0], parts[1]),
						Source:    "rpm",
					})
				}
			}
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
		if name != "" && strings.Contains(status, "installed") {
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
		procs = append(procs, ProcessInfo{
			PID:     pid,
			Name:    comm,
			ExePath: exe,
		})
	}
	return procs
}

func collectLinuxListeners(ctx context.Context) []Listener {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ss", "-tulnpH").Output()
	if err != nil {
		return nil
	}
	var listeners []Listener
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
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
		if len(fields) >= 7 {
			procName = fields[6]
		}
		listeners = append(listeners, Listener{
			Proto:       proto,
			Address:     addr,
			Port:        port,
			ProcessName: procName,
			Exposed:     IsExposedAddress(addr),
		})
	}
	return listeners
}

func collectLinuxFirewall(ctx context.Context) []FirewallProfile {
	var out []FirewallProfile
	if _, err := exec.LookPath("ufw"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		b, err := exec.CommandContext(cctx, "ufw", "status").Output()
		cancel()
		if err == nil {
			s := strings.ToLower(string(b))
			out = append(out, FirewallProfile{
				Name:           "ufw",
				Engine:         "ufw",
				Enabled:        strings.Contains(s, "status: active"),
				DefaultInbound: "unknown",
			})
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		b, err := exec.CommandContext(cctx, "firewall-cmd", "--state").Output()
		cancel()
		if err == nil {
			out = append(out, FirewallProfile{
				Name:           "firewalld",
				Engine:         "firewalld",
				Enabled:        strings.Contains(strings.ToLower(string(b)), "running"),
				DefaultInbound: "block",
			})
		}
	}
	if len(out) == 0 {
		if _, err := exec.LookPath("nft"); err == nil {
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			b, err := exec.CommandContext(cctx, "nft", "list", "ruleset").Output()
			cancel()
			if err == nil {
				out = append(out, FirewallProfile{
					Name:           "nftables",
					Engine:         "nftables",
					Enabled:        len(bytes.TrimSpace(b)) > 0,
					DefaultInbound: "unknown",
				})
			}
		}
	}
	return out
}
