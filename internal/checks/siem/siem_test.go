package siem

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestSIEMFIMAndRootcheck(t *testing.T) {
	root := t.TempDir()
	baseDir := t.TempDir()

	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "dev"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "proc"), 0o755)

	passwdPath := filepath.Join(root, "etc", "passwd")
	_ = os.WriteFile(passwdPath, []byte("root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/tmp:/bin/sh\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "dev", ".hidden_rk"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "proc", "mounts"), []byte("tmpfs /dev/shm tmpfs rw,relatime 0 0\n"), 0o644)

	chk := NewWithPaths(root, baseDir)
	// First run initializes FIM baseline + detects UID 0, /dev/.hidden_rk, /dev/shm mount flags
	f1 := chk.Run(context.Background(), &engine.ScanContext{})
	seen1 := map[string]bool{}
	for _, f := range f1 {
		seen1[f.ID] = true
	}
	for _, want := range []string{"SIEM-FIM-INIT", "SIEM-ROOT-UID0", "SIEM-ROOT-DEV-HIDDEN", "SIEM-SCA-MOUNT-FLAGS"} {
		if !seen1[want] {
			t.Errorf("first run expected %s, got %+v", want, f1)
		}
	}

	// Modify /etc/passwd and confirm FIM drift detection
	_ = os.WriteFile(passwdPath, []byte("root:x:0:0:root:/root:/bin/bash\nmodified:x:1001:1001::/home/m:/bin/sh\n"), 0o644)
	f2 := chk.Run(context.Background(), &engine.ScanContext{})
	foundDrift := false
	for _, f := range f2 {
		if f.ID == "SIEM-FIM-DRIFT" {
			foundDrift = true
		}
	}
	if !foundDrift {
		t.Errorf("second run expected SIEM-FIM-DRIFT, got %+v", f2)
	}
}
