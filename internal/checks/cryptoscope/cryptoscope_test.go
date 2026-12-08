package cryptoscope

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCryptoScopeScanPathDetectsWeakPrimitives(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "legacy.conf"), []byte("ssl_protocols TLSv1.0 TLSv1.1;\ncipher = RC4\n"), 0o600)

	findings := ScanPath(context.Background(), dir)
	found := false
	for _, f := range findings {
		if f.ID == "CRYPTO-WEAK-PRIMITIVES" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected CRYPTO-WEAK-PRIMITIVES finding, got %+v", findings)
	}
}
