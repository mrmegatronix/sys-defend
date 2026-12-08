package workspacesec

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestWorkspaceSecDetectsIssues(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY=supersecretvalue123\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "fake.js"), []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01}, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte("services:\n  db:\n    password: HardcodedPassword99!\n"), 0o600)

	chk := NewWithRoot(dir)
	findings := chk.Run(context.Background(), &engine.ScanContext{})

	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.ID] = true
	}
	for _, want := range []string{"WS-SENSITIVE-FILES", "WS-DISGUISED-BINARY", "WS-MANIFEST-SECRETS"} {
		if !seen[want] {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}
}
