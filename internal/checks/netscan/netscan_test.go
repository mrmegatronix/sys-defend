package netscan

import (
	"context"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/geoip"
)

func TestParseNmapXML(t *testing.T) {
	sample := []byte(`<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port></ports></host></nmaprun>`)
	open, risky, err := ParseNmapXML(sample)
	if err != nil {
		t.Fatalf("ParseNmapXML failed: %v", err)
	}
	if len(open) != 2 || len(risky) != 1 {
		t.Fatalf("expected 2 open and 1 risky port, got open=%v risky=%v", open, risky)
	}
}

func TestParseWireGuardDumpAndTailscaleJSON(t *testing.T) {
	dump := "wg0\tPRIV\tPUB\t51820\toff\nwg0\tPEERPUBKEY123456\t(none)\t1.1.1.1:51820\t0.0.0.0/0\t1700000000\t100\t200\t25\n"
	s := ParseWireGuardDump(dump, &geoip.DB{})
	if s.Interfaces != 1 || s.Peers != 1 || len(s.NoPSKPeers) != 1 || len(s.WildcardPeers) != 1 {
		t.Fatalf("unexpected WireGuard summary: %+v", s)
	}

	tsJSON := []byte(`{"Version":"1.78.0","BackendState":"Running","Self":{"HostName":"node1","KeyExpiry":"","CapMap":{"funnel":[{}]}},"Peer":{"k1":{"HostName":"ext-peer","Online":true,"ShareeNode":true,"CurAddr":"100.64.1.2:41641"}}}`)
	findings := AuditTailscaleJSON(context.Background(), tsJSON, &geoip.DB{}, nil)
	if len(findings) < 4 {
		t.Fatalf("expected key-expiry, funnel, shared, and status findings, got %d", len(findings))
	}
}
