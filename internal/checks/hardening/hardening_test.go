package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

func TestHardeningLynisParityChecks(t *testing.T) {
	root := t.TempDir()

	write := func(rel, content string, perm os.FileMode) {
		full := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(content), perm)
	}

	write("etc/ssh/sshd_config", "Port 22\nAllowTcpForwarding yes\nX11Forwarding yes\nMaxAuthTries 6\n", 0o644)
	write("etc/redis/redis.conf", "bind 127.0.0.1\nport 6379\n", 0o640)
	write("etc/login.defs", "UMASK 022\nPASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\n", 0o644)
	write("boot/grub/grub.cfg", "menuentry 'Ubuntu' {}\n", 0o644)
	write("proc/mounts", "/dev/sda1 / ext4 rw 0 0\n", 0o644)
	write("etc/issue", "Ubuntu 26.04 LTS\n", 0o644)
	write("etc/issue.net", "Ubuntu 26.04 LTS\n", 0o644)
	write("var/lib/dpkg/status", "Package: oldpkg\nStatus: deinstall ok config-files\n\n", 0o644)
	write("etc/cups/cupsd.conf", "Listen localhost:631\n", 0o644)
	write("usr/bin/gcc", "#!/bin/sh\n", 0o755)

	hf := &facts.HostFacts{
		Packages: []facts.Package{
			{Name: "apache2", Version: "2.4.58", Ecosystem: "deb"},
		},
	}

	chk := NewWithRoot(root)
	findings := chk.Run(context.Background(), &engine.ScanContext{Facts: hf})

	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.ID] = true
		if f.Status != engine.StatusSuggestion {
			t.Errorf("expected StatusSuggestion for %s, got %s", f.ID, f.Status)
		}
	}

	expected := []string{
		"HARD-SSH-7408",
		"HARD-DBS-1884",
		"HARD-DBS-1886",
		"HARD-AUTH-DEFS",
		"HARD-NETW-3200",
		"HARD-BOOT-5122",
		"HARD-FILE-6310",
		"HARD-BANN-7126",
		"HARD-PKG-TOOLS",
		"HARD-PKGS-7346",
		"HARD-PRNT-2307",
		"HARD-HTTP-MODS",
		"HARD-HRDN-7222",
	}
	for _, want := range expected {
		if !ids[want] {
			t.Errorf("missing expected Lynis-parity finding %s", want)
		}
	}
}
