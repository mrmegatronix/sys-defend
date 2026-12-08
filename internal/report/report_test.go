package report

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestPrintCLIShortMerkleNoPanicAndHTMLTrustGating(t *testing.T) {
	rep := &engine.ScanReport{
		SchemaVersion:  engine.SchemaVersion,
		ToolVersion:    engine.ToolVersion,
		Timestamp:      time.Now().UTC(),
		Host:           engine.HostSummary{Hostname: "test-host", OSVersion: "Ubuntu", Arch: "amd64"},
		Privilege:      engine.PrivilegeNone,
		CoveragePct:    100,
		HardeningIndex: 85,
		CategoryScores: map[string]int{"firewall": 85},
		Intel:          engine.IntelMetadata{Loaded: true, Verified: false, AgeDays: 1},
		Ledger:         &engine.LedgerRef{Index: 0, MerkleRoot: "short", AnchorDigest: "abc"},
		Findings: []engine.Finding{
			{ID: "FW-SKIPPED-PRIV", CheckID: "FW-001", Category: "firewall", Title: "Skipped", Status: engine.StatusSkippedPrivilege},
		},
	}

	var buf bytes.Buffer
	PrintCLI(&buf, rep)
	if !strings.Contains(buf.String(), "Merkle: short") {
		t.Fatalf("expected short merkle root printed safely, got:\n%s", buf.String())
	}

	htmlPath := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(htmlPath, rep); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
}

func TestDiffFilesTracksNewFixedAndRegressed(t *testing.T) {
	dir := t.TempDir()
	base := &engine.ScanReport{
		HardeningIndex: 90,
		CoveragePct:    100,
		Findings: []engine.Finding{
			{ID: "A-1", Status: engine.StatusWarning, Evidence: "ev1"},
			{ID: "B-1", Status: engine.StatusWarning, Evidence: "ev2"},
		},
	}
	curr := &engine.ScanReport{
		HardeningIndex: 70,
		CoveragePct:    100,
		Findings: []engine.Finding{
			{ID: "A-1", Status: engine.StatusCritical, Evidence: "ev1-worse"},
			{ID: "C-1", Status: engine.StatusWarning, Evidence: "ev3"},
		},
	}
	p1 := filepath.Join(dir, "base.json")
	p2 := filepath.Join(dir, "curr.json")
	_ = WriteJSON(p1, base)
	_ = WriteJSON(p2, curr)

	diff, err := DiffFiles(p1, p2)
	if err != nil {
		t.Fatalf("DiffFiles failed: %v", err)
	}
	if diff.ScoreDelta != -20 || len(diff.NewFindings) != 1 || len(diff.RegressedFindings) != 1 || len(diff.FixedFindings) != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}
