package cve

import (
	"context"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/intel"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.1", -1},
		{"1.0.1", "1.0.0", 1},
		{"1.0.0", "1.0.0", 0},
		{"1:1.1.1f", "3.0.0", 1},                         // epoch 1 > epoch 0
		{"1.1.1f-1ubuntu2.21", "1.1.1f-1ubuntu2.22", -1}, // distro backport revision
		{"1.1.1f-1ubuntu2.22", "1.1.1f-1ubuntu2.22", 0},
		{"2.0.0~rc1", "2.0.0", -1},
	}
	for _, tc := range cases {
		got := CompareVersions(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCVEMatchingExactAndIDFormat(t *testing.T) {
	rec := intel.CVERecord{
		ID:           "CVE-2026-12518",
		Package:      "go",
		Ecosystem:    "deb",
		FixedVersion: "1.25.0",
		Severity:     "CRITICAL",
		KEV:          true,
		Summary:      "test cve",
	}
	store := &intel.Store{
		Bundle:   intel.Bundle{CVEs: []intel.CVERecord{rec}},
		CVEByPkg: map[string][]intel.CVERecord{"go": {rec}},
		Meta:     engine.IntelMetadata{Loaded: true, Verified: true, CVECount: 1},
	}
	hf := &facts.HostFacts{
		Host: engine.HostSummary{Distro: "ubuntu"},
		Packages: []facts.Package{
			{Name: "google-chrome", Version: "1.0.0", Ecosystem: "deb"}, // must NOT match "go"
			{Name: "go", Version: "1.24.0", Ecosystem: "deb"},           // MUST match
			{Name: "go", Version: "", Ecosystem: "deb"},                 // empty version skipped
		},
	}

	chk := New()
	findings := chk.Run(context.Background(), &engine.ScanContext{Facts: hf, Intel: store})
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 CVE finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].ID != "CVE-2026-12518:go" {
		t.Fatalf("unexpected finding ID %q (expected no CVE-CVE double prefix)", findings[0].ID)
	}
}
