package intel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIntelPinnedVerificationAndRollback(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	statePath := filepath.Join(dir, "intel_state.json")

	b := Bundle{
		SchemaVersion: "1.1.0",
		Sequence:      10,
		KeyID:         "k1",
		GeneratedAt:   time.Now().UTC(),
		CVEs: []CVERecord{
			{ID: "CVE-2026-0001", Package: "openssl", Ecosystem: "deb", FixedVersion: "3.0.15", Severity: "CRITICAL", KEV: true},
		},
	}
	SignBundle(&b, priv)
	raw, _ := json.Marshal(b)
	_ = os.WriteFile(bundlePath, raw, 0o600)

	// 1. Self-signed without pinned pubkey must fail closed.
	stUnpinned := LoadWithOptions(bundlePath, LoadOptions{})
	if stUnpinned.Meta.Loaded || stUnpinned.Meta.Verified {
		t.Fatalf("expected unpinned bundle to fail closed, got loaded=%v verified=%v", stUnpinned.Meta.Loaded, stUnpinned.Meta.Verified)
	}

	// 2. With pinned pubkey must succeed and index CVE.
	stVerified := LoadWithOptions(bundlePath, LoadOptions{PubKeyHex: pubHex, StatePath: statePath})
	if !stVerified.Meta.Loaded || !stVerified.Meta.Verified {
		t.Fatalf("expected pinned bundle to verify, warning=%s", stVerified.Meta.Warning)
	}
	if len(stVerified.CVEByPkg["openssl"]) != 1 {
		t.Fatalf("expected openssl indexed in CVEByPkg")
	}

	// 3. Anti-rollback: older sequence must be rejected.
	bOld := b
	bOld.Sequence = 5
	SignBundle(&bOld, priv)
	oldRaw, _ := json.Marshal(bOld)
	oldPath := filepath.Join(dir, "old.json")
	_ = os.WriteFile(oldPath, oldRaw, 0o600)
	stRollback := LoadWithOptions(oldPath, LoadOptions{PubKeyHex: pubHex, StatePath: statePath})
	if stRollback.Meta.Loaded || stRollback.Meta.Verified {
		t.Fatalf("expected rollback bundle to be rejected")
	}

	// 4. AllowUnverified override loads with Verified=false.
	stAllow := LoadWithOptions(bundlePath, LoadOptions{AllowUnverified: true})
	if !stAllow.Meta.Loaded || stAllow.Meta.Verified {
		t.Fatalf("expected AllowUnverified to load with Verified=false")
	}
}
