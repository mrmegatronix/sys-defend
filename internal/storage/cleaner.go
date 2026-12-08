package storage

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type DiskInfo struct {
	Mount       string  `json:"mount"`
	TotalBytes  uint64  `json:"total_bytes"`
	FreeBytes   uint64  `json:"free_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	UsedPct     float64 `json:"used_pct"`
	FreePct     float64 `json:"free_pct"`
}

type CleanTarget struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Safety      string `json:"safety"` // "SAFE" | "CACHE"
	Description string `json:"description"`
	FileCount   int    `json:"file_count"`
	SizeBytes   int64  `json:"size_bytes"`
	Exists      bool   `json:"exists"`
}

type AnalyzeResult struct {
	Disks          []DiskInfo    `json:"disks"`
	Targets        []CleanTarget `json:"targets"`
	TotalReclaimMB float64       `json:"total_reclaim_mb"`
}

type CleanRequest struct {
	TargetIDs   []string `json:"target_ids"`
	DryRun      bool     `json:"dry_run"`
	SafeMode    bool     `json:"safe_mode"`     // skip files modified within MinAgeHours
	MinAgeHours int      `json:"min_age_hours"` // default 24 when SafeMode=true
}

type CleanTargetResult struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Path          string   `json:"path"`
	MatchedFiles  int      `json:"matched_files"`
	DeletedFiles  int      `json:"deleted_files"`
	SkippedSafe   int      `json:"skipped_safe"`
	SkippedLocked int      `json:"skipped_locked"`
	BytesFreed    int64    `json:"bytes_freed"`
	SampleFiles   []string `json:"sample_files,omitempty"`
}

type CleanResult struct {
	DryRun        bool                `json:"dry_run"`
	SafeMode      bool                `json:"safe_mode"`
	MinAgeHours   int                 `json:"min_age_hours"`
	TotalFiles    int                 `json:"total_files"`
	TotalFreedMB  float64             `json:"total_freed_mb"`
	SkippedSafe   int                 `json:"skipped_safe"`
	SkippedLocked int                 `json:"skipped_locked"`
	Results       []CleanTargetResult `json:"results"`
}

// AllowlistedTargets returns ONLY pre-approved safe temp & cache directories for the current OS.
func AllowlistedTargets() []CleanTarget {
	home, _ := os.UserHomeDir()
	var list []CleanTarget

	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		if localApp == "" && home != "" {
			localApp = filepath.Join(home, "AppData", "Local")
		}
		list = []CleanTarget{
			{ID: "user_temp", Name: "User Temp Files", Path: os.TempDir(), Safety: "SAFE", Description: "Temporary files created by user applications (%TEMP%)."},
			{ID: "win_temp", Name: "Windows System Temp", Path: `C:\Windows\Temp`, Safety: "SAFE", Description: "System-level temporary files (requires Admin for locked items)."},
			{ID: "crash_dumps", Name: "App Crash Dumps", Path: filepath.Join(localApp, "CrashDumps"), Safety: "SAFE", Description: "Local Windows application crash memory dumps (.dmp)."},
			{ID: "go_mod_cache", Name: "Go Module Download Cache", Path: filepath.Join(home, "go", "pkg", "mod", "cache"), Safety: "CACHE", Description: "Cached Go module zip downloads on C: (re-downloadable)."},
			{ID: "go_build_cache", Name: "Go Build Cache", Path: filepath.Join(localApp, "go-build"), Safety: "CACHE", Description: "Go compiler intermediate build cache (safely regenerated)."},
			{ID: "npm_cache", Name: "npm Package Cache", Path: filepath.Join(localApp, "npm-cache"), Safety: "CACHE", Description: "Node.js npm local package cache."},
			{ID: "pip_cache", Name: "Python pip Cache", Path: filepath.Join(localApp, "pip", "cache"), Safety: "CACHE", Description: "Python pip wheel and HTTP cache."},
			{ID: "win_update_dl", Name: "Windows Update Download Cache", Path: `C:\Windows\SoftwareDistribution\Download`, Safety: "CACHE", Description: "Downloaded Windows Update staging files (requires Admin)."},
		}
	} else {
		list = []CleanTarget{
			{ID: "tmp_dir", Name: "System /tmp Files", Path: "/tmp", Safety: "SAFE", Description: "Temporary files in /tmp owned by current user."},
			{ID: "user_cache", Name: "User Cache (~/.cache)", Path: filepath.Join(home, ".cache"), Safety: "CACHE", Description: "Application, pip, and package caches under ~/.cache."},
			{ID: "go_mod_cache", Name: "Go Module Download Cache", Path: filepath.Join(home, "go", "pkg", "mod", "cache"), Safety: "CACHE", Description: "Cached Go module zip downloads."},
			{ID: "apt_archives", Name: "APT Package Archives", Path: "/var/cache/apt/archives", Safety: "CACHE", Description: "Downloaded .deb packages (requires root)."},
		}
	}
	return list
}

func Analyze() *AnalyzeResult {
	disks := listDisks()
	targets := AllowlistedTargets()
	var totalBytes int64

	for i := range targets {
		t := &targets[i]
		if t.Path == "" {
			continue
		}
		info, err := os.Stat(t.Path)
		if err != nil || !info.IsDir() {
			t.Exists = false
			continue
		}
		t.Exists = true
		count, size := measureDir(t.Path, 8000)
		t.FileCount = count
		t.SizeBytes = size
		totalBytes += size
	}

	return &AnalyzeResult{
		Disks:          disks,
		Targets:        targets,
		TotalReclaimMB: float64(totalBytes) / (1024 * 1024),
	}
}

func Clean(req CleanRequest) *CleanResult {
	if req.SafeMode && req.MinAgeHours <= 0 {
		req.MinAgeHours = 24
	}
	cutoff := time.Now().Add(-time.Duration(req.MinAgeHours) * time.Hour)

	allow := map[string]CleanTarget{}
	for _, t := range AllowlistedTargets() {
		allow[t.ID] = t
	}

	res := &CleanResult{
		DryRun:      req.DryRun,
		SafeMode:    req.SafeMode,
		MinAgeHours: req.MinAgeHours,
	}

	var totalBytes int64
	for _, id := range req.TargetIDs {
		t, ok := allow[strings.TrimSpace(id)]
		if !ok || t.Path == "" {
			continue
		}
		tr := CleanTargetResult{ID: t.ID, Name: t.Name, Path: t.Path}
		if info, err := os.Stat(t.Path); err != nil || !info.IsDir() {
			res.Results = append(res.Results, tr)
			continue
		}

		visited := 0
		_ = filepath.WalkDir(t.Path, func(p string, d fs.DirEntry, err error) error {
			if err != nil || p == t.Path || d.IsDir() {
				return nil
			}
			visited++
			if visited > 15000 {
				return filepath.SkipAll
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			if req.SafeMode && fi.ModTime().After(cutoff) {
				tr.SkippedSafe++
				return nil
			}
			tr.MatchedFiles++
			if len(tr.SampleFiles) < 8 {
				tr.SampleFiles = append(tr.SampleFiles, fmt.Sprintf("%s (%.1f KB)", filepath.Base(p), float64(fi.Size())/1024))
			}

			if req.DryRun {
				tr.BytesFreed += fi.Size()
				return nil
			}

			if err := os.Remove(p); err != nil {
				tr.SkippedLocked++
				return nil
			}
			tr.DeletedFiles++
			tr.BytesFreed += fi.Size()
			return nil
		})

		totalBytes += tr.BytesFreed
		res.TotalFiles += tr.MatchedFiles
		res.SkippedSafe += tr.SkippedSafe
		res.SkippedLocked += tr.SkippedLocked
		res.Results = append(res.Results, tr)
	}

	res.TotalFreedMB = float64(totalBytes) / (1024 * 1024)
	return res
}

func measureDir(root string, maxFiles int) (int, int64) {
	var count int
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		count++
		if fi, err := d.Info(); err == nil {
			total += fi.Size()
		}
		if count >= maxFiles {
			return filepath.SkipAll
		}
		return nil
	})
	return count, total
}
