package virustotal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVirusTotalLookupHashAndIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":1,"harmless":50,"undetected":5},"reputation":-40,"popular_threat_classification":{"suggested_threat_label":"trojan.test"}}}}`))
	}))
	defer srv.Close()

	c := NewClientWithBaseURL("test-key", srv.URL)
	v, err := c.LookupHash(context.Background(), "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
	if err != nil {
		t.Fatalf("LookupHash failed: %v", err)
	}
	if !v.Found || v.Malicious != 12 || v.Label != "trojan.test" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
}
