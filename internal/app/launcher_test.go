package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/server"
)

func TestAppServerHealthIconAndManifest(t *testing.T) {
	srv, err := server.New(server.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if !isHealthy(ts.URL + "/api/health") {
		t.Fatal("expected /api/health to report healthy")
	}

	resp, err := http.Get(ts.URL + "/icon.svg")
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("expected valid /icon.svg, err=%v resp=%+v", err, resp)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(ts.URL + "/manifest.json")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected valid /manifest.json, err=%v", err)
	}
	_ = resp.Body.Close()
}
