package geoip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGeoIPLoadAndLookup(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "geoip.csv")
	_ = os.WriteFile(csvPath, []byte("cidr,country,city,asn,org\n1.1.1.0/24,AU,Sydney,AS13335,Cloudflare\n"), 0o600)

	db, err := Load(csvPath)
	if err != nil || !db.Loaded {
		t.Fatalf("failed loading GeoIP CSV: %v", err)
	}
	if rec, ok := db.Lookup("1.1.1.1"); !ok || rec.Country != "AU" || rec.Org != "Cloudflare" {
		t.Fatalf("unexpected lookup for 1.1.1.1: %+v ok=%v", rec, ok)
	}
	if rec, ok := db.Lookup("100.114.224.85"); !ok || rec.Country != "TAILNET" {
		t.Fatalf("expected TAILNET for Tailscale CGNAT IP, got %+v", rec)
	}
	if rec, ok := db.Lookup("127.0.0.1"); !ok || rec.Country != "LOCAL" {
		t.Fatalf("expected LOCAL for loopback, got %+v", rec)
	}
}
