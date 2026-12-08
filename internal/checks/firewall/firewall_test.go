package firewall

import (
	"context"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

func TestFirewallPermissionDeniedEmitsSkippedNotCritical(t *testing.T) {
	chk := New()
	hf := &facts.HostFacts{
		FirewallProfiles:         nil,
		FirewallPermissionDenied: true,
	}
	res := chk.Run(context.Background(), &engine.ScanContext{Facts: hf})
	if len(res) != 1 || res[0].Status != engine.StatusSkippedPrivilege {
		t.Fatalf("expected StatusSkippedPrivilege, got %+v", res)
	}
}

func TestFirewallActiveDefaultDenyIsOK(t *testing.T) {
	chk := New()
	hf := &facts.HostFacts{
		FirewallProfiles: []facts.FirewallProfile{
			{Name: "ufw", Engine: "ufw", Enabled: true, DefaultInbound: "block"},
		},
	}
	res := chk.Run(context.Background(), &engine.ScanContext{Facts: hf})
	if len(res) != 1 || res[0].Status != engine.StatusOK {
		t.Fatalf("expected StatusOK, got %+v", res)
	}
}
