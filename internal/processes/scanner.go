package processes

import (
	"path/filepath"
	"runtime"
	"strings"
)

type ProcessEntry struct {
	PID     int      `json:"pid"`
	PPID    int      `json:"ppid"`
	Name    string   `json:"name"`
	ExePath string   `json:"exe_path,omitempty"`
	Flags   []string `json:"flags,omitempty"` // masquerade, temp_path, lolbin, deleted_exe
	Risk    string   `json:"risk"`            // OK, LOW, MEDIUM, CRITICAL
}

type ScanSummary struct {
	Total       int            `json:"total"`
	Flagged     int            `json:"flagged"`
	Masquerades []ProcessEntry `json:"masquerades,omitempty"`
	TempPaths   []ProcessEntry `json:"temp_paths,omitempty"`
	LOLBins     []ProcessEntry `json:"lolbins,omitempty"`
	DeletedExes []ProcessEntry `json:"deleted_exes,omitempty"`
	Processes   []ProcessEntry `json:"processes"`
}

var winSystemCore = map[string]bool{
	"svchost.exe":  true,
	"lsass.exe":    true,
	"csrss.exe":    true,
	"services.exe": true,
	"winlogon.exe": true,
	"wininit.exe":  true,
	"smss.exe":     true,
	"explorer.exe": true,
}

var lolbinNames = map[string]bool{
	"mshta.exe":    true,
	"wscript.exe":  true,
	"cscript.exe":  true,
	"regsvr32.exe": true,
	"certutil.exe": true,
	"bitsadmin.exe": true,
}

func Scan() *ScanSummary {
	raw := enumerateOSProcesses()
	sum := &ScanSummary{
		Total:     len(raw),
		Processes: make([]ProcessEntry, 0, len(raw)),
	}

	for _, p := range raw {
		p.Risk = "OK"
		lowName := strings.ToLower(p.Name)
		lowPath := strings.ToLower(p.ExePath)

		if runtime.GOOS == "windows" {
			// 1. Masquerading Windows core binary outside C:\Windows\
			if winSystemCore[lowName] && lowPath != "" {
				if !strings.HasPrefix(lowPath, `c:\windows\`) {
					p.Flags = append(p.Flags, "masquerade")
					p.Risk = "CRITICAL"
					sum.Masquerades = append(sum.Masquerades, p)
				}
			}
			// 2. Running from temp/public/downloads staging dir
			if lowPath != "" && (strings.Contains(lowPath, `\appdata\local\temp\`) ||
				strings.Contains(lowPath, `\windows\temp\`) ||
				strings.Contains(lowPath, `\users\public\`) ||
				strings.Contains(lowPath, `\downloads\`)) {
				p.Flags = append(p.Flags, "temp_path")
				if p.Risk == "OK" {
					p.Risk = "MEDIUM"
				}
				sum.TempPaths = append(sum.TempPaths, p)
			}
			// 3. LOLBin script/dropper interpreter
			if lolbinNames[lowName] {
				p.Flags = append(p.Flags, "lolbin")
				if p.Risk == "OK" {
					p.Risk = "LOW"
				}
				sum.LOLBins = append(sum.LOLBins, p)
			}
		} else {
			if strings.HasSuffix(p.ExePath, " (deleted)") {
				p.Flags = append(p.Flags, "deleted_exe")
				p.Risk = "MEDIUM"
				sum.DeletedExes = append(sum.DeletedExes, p)
			}
			if strings.HasPrefix(lowPath, "/tmp/") || strings.HasPrefix(lowPath, "/dev/shm/") || strings.HasPrefix(lowPath, "/var/tmp/") {
				p.Flags = append(p.Flags, "temp_path")
				if p.Risk == "OK" {
					p.Risk = "MEDIUM"
				}
				sum.TempPaths = append(sum.TempPaths, p)
			}
		}

		if len(p.Flags) > 0 {
			sum.Flagged++
		}
		if p.Name == "" && p.ExePath != "" {
			p.Name = filepath.Base(p.ExePath)
		}
		sum.Processes = append(sum.Processes, p)
	}
	return sum
}
