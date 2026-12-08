package aiagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestHiddenUnicodeAllowsEmojiFlagsBidi(t *testing.T) {
	if containsHiddenUnicode("Hello 👨‍👩‍👧‍👦 world") {
		t.Fatal("standard ZWJ emoji should not be flagged as hidden Unicode")
	}
	if !containsHiddenUnicode("safe text \u202E reversed") {
		t.Fatal("bidi override U+202E must be flagged")
	}
	if !containsHiddenUnicode("tag \U000E0020 smuggling") {
		t.Fatal("Unicode Tag U+E0020 must be flagged")
	}
}

func TestPinnedPackageAndPlaintextHTTP(t *testing.T) {
	if !hasPinnedPackageArg([]string{"-y", "@modelcontextprotocol/server-fs@1.2.3"}) {
		t.Fatal("scoped npm package with version must be treated as pinned")
	}
	if hasPinnedPackageArg([]string{"-y", "@modelcontextprotocol/server-fs"}) {
		t.Fatal("unversioned scoped npm package must be treated as unpinned")
	}
	if hasPinnedPackageArg([]string{"-y", "pkg@latest"}) {
		t.Fatal("@latest must be treated as unpinned")
	}
	if isRemotePlaintextHTTP("http://[::1]:8080/mcp") {
		t.Fatal("IPv6 loopback http://[::1] must not be flagged as remote plaintext")
	}
	if !isRemotePlaintextHTTP("http://localhost.evil.com/mcp") {
		t.Fatal("http://localhost.evil.com must be flagged as remote plaintext")
	}
}

func TestSecretRedactionInEvidence(t *testing.T) {
	dir := t.TempDir()
	skillDir := filepath.Join(dir, "skills", "demo")
	_ = os.MkdirAll(skillDir, 0o700)
	fakeSecret := "ghp_1234567890abcdefghij1234567890abcd"
	content := "---\nname: demo\ndescription: test\n---\n" + fakeSecret + "\n"
	_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0o600)

	chk := NewWithRoots(dir)
	findings := chk.Run(context.Background(), &engine.ScanContext{})
	foundSecret := false
	for _, f := range findings {
		if strings.Contains(f.Evidence, fakeSecret) {
			t.Fatalf("raw secret leaked into finding evidence: %s", f.Evidence)
		}
		if f.ID == "AI-SECRET-EXPOSURE" {
			foundSecret = true
		}
	}
	if !foundSecret {
		t.Fatal("expected AI-SECRET-EXPOSURE finding")
	}
}
