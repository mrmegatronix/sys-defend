package ledger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestLedgerAppendAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	rep := &engine.ScanReport{
		Timestamp:      time.Now().UTC(),
		Host:           engine.HostSummary{Hostname: "test-host"},
		HardeningIndex: 92,
		CoveragePct:    100,
		Findings: []engine.Finding{
			{ID: "FW-OK", Category: "firewall", Status: engine.StatusOK, Severity: engine.SeverityInfo, Evidence: "ok"},
		},
	}

	if _, err := Append(dir, rep); err != nil {
		t.Fatalf("append 1 failed: %v", err)
	}
	rep.HardeningIndex = 88
	if _, err := Append(dir, rep); err != nil {
		t.Fatalf("append 2 failed: %v", err)
	}

	count, err := VerifyChain(dir)
	if err != nil || count != 2 {
		t.Fatalf("verify expected 2 valid entries, got count=%d err=%v", count, err)
	}

	// Tamper with audit_chain.jsonl and verify detection
	chainPath := filepath.Join(dir, "audit_chain.jsonl")
	raw, _ := os.ReadFile(chainPath)
	tampered := strings.Replace(string(raw), `"hardening_index":92`, `"hardening_index":100`, 1)
	_ = os.WriteFile(chainPath, []byte(tampered), 0o600)

	if _, err := VerifyChain(dir); err == nil {
		t.Fatalf("expected tamper detection error, got nil")
	}
}
