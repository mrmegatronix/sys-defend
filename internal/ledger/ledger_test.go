package ledger

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
			{ID: "FW-OK", Category: "firewall", Status: engine.StatusOK, Severity: engine.SeverityInfo, Evidence: "ok|pipe"},
		},
	}

	ref1, err := Append(dir, rep)
	if err != nil {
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

	// 1. Tamper with field -> must fail.
	chainPath := filepath.Join(dir, "audit_chain.jsonl")
	raw, _ := os.ReadFile(chainPath)
	tampered := strings.Replace(string(raw), `"hardening_index":92`, `"hardening_index":100`, 1)
	_ = os.WriteFile(chainPath, []byte(tampered), 0o600)
	if _, err := VerifyChain(dir); err == nil {
		t.Fatalf("expected tamper detection error, got nil")
	}

	// 2. Forge entire chain with an attacker keypair -> must fail against pinned local key!
	forgedPub, forgedPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged := Entry{
		Index:          0,
		Timestamp:      time.Now().UTC(),
		Hostname:       "test-host",
		HardeningIndex: 100,
		CoveragePct:    100,
		FindingCount:   1,
		MerkleRoot:     ref1.MerkleRoot,
		PrevRoot:       "GENESIS",
		PrevHash:       "GENESIS",
		PublicKey:      hex.EncodeToString(forgedPub),
	}
	forged.Signature = hex.EncodeToString(ed25519.Sign(forgedPriv, signingPayload(forged)))
	fBytes, _ := json.Marshal(forged)
	_ = os.WriteFile(chainPath, append(fBytes, '\n'), 0o600)
	if _, err := VerifyChain(dir); err == nil {
		t.Fatalf("expected forged-key chain to fail against pinned local key")
	}

	// 3. Corrupt chain must refuse Append instead of resetting to GENESIS.
	_ = os.WriteFile(chainPath, []byte("{corrupt json\n"), 0o600)
	if _, err := Append(dir, rep); err == nil {
		t.Fatalf("expected Append to fail on corrupt chain")
	}

	// 4. Corrupt private key must refuse overwrite.
	badKeyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badKeyDir, "ledger_ed25519.key"), []byte("not-hex"), 0o600)
	if _, err := Append(badKeyDir, rep); err == nil {
		t.Fatalf("expected Append to fail on corrupt private key")
	}
}

func TestLedgerConcurrentAppends(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			rep := &engine.ScanReport{
				Timestamp:      time.Now().UTC(),
				Host:           engine.HostSummary{Hostname: "race-host"},
				HardeningIndex: 80 + n,
				CoveragePct:    100,
				Findings:       []engine.Finding{{ID: "F-1", Category: "net", Status: engine.StatusOK}},
			}
			if _, err := Append(dir, rep); err != nil {
				t.Errorf("concurrent append %d failed: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	count, err := VerifyChain(dir)
	if err != nil || count != 6 {
		t.Fatalf("expected 6 valid chained entries after concurrent appends, got count=%d err=%v", count, err)
	}
}
