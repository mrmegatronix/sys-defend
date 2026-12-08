//go:build linux

package processes

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func enumerateOSProcesses() []ProcessEntry {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []ProcessEntry
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		commBytes, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		ppid := 0
		if statBytes, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat")); err == nil {
			s := string(statBytes)
			if idx := strings.LastIndex(s, ")"); idx > 0 && idx+2 < len(s) {
				fields := strings.Fields(s[idx+2:])
				if len(fields) >= 2 {
					ppid, _ = strconv.Atoi(fields[1])
				}
			}
		}
		out = append(out, ProcessEntry{
			PID:     pid,
			PPID:    ppid,
			Name:    strings.TrimSpace(string(commBytes)),
			ExePath: exe,
		})
	}
	return out
}
