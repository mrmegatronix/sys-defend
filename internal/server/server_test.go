package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestDeviceTreeStorageAndDelta(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New server error: %v", err)
	}

	t1 := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)

	_, err = srv.saveScan("local", "nuc-box", &engine.ScanReport{
		Timestamp:      t1,
		HardeningIndex: 72,
		Host:           engine.HostSummary{Hostname: "nuc-box"},
	})
	if err != nil {
		t.Fatalf("saveScan 1 failed: %v", err)
	}
	_, err = srv.saveScan("local", "nuc-box", &engine.ScanReport{
		Timestamp:      t2,
		HardeningIndex: 85,
		Host:           engine.HostSummary{Hostname: "nuc-box"},
	})
	if err != nil {
		t.Fatalf("saveScan 2 failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/scans/tree", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp struct {
		Devices []DeviceTreeNode `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal tree: %v", err)
	}
	if len(resp.Devices) != 1 || resp.Devices[0].ScanCount != 2 {
		t.Fatalf("expected 1 device with 2 scans, got %+v", resp.Devices)
	}
	latest := resp.Devices[0].Scans[0]
	if latest.ScoreDelta == nil || *latest.ScoreDelta != 13 {
		t.Fatalf("expected score delta +13, got %+v", latest.ScoreDelta)
	}
}

func TestConsoleExecStreaming(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New server error: %v", err)
	}
	body := bytes.NewBufferString(`{"command":"echo sys-defend-console-ok"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/console/exec", body)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("sys-defend-console-ok")) {
		t.Fatalf("expected command output in stream, got: %s", rec.Body.String())
	}
}
