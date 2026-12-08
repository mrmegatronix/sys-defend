package triage

import (
	"context"
	"testing"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func TestParseTriageJSON(t *testing.T) {
	raw := "```json\n{\"verdict\":\"false_positive\",\"confidence\":94,\"reasoning\":\"Benign PulseAudio memfd.\"}\n```"
	got, err := ParseTriageJSON(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got.Verdict != "FALSE_POSITIVE" || got.Confidence != 94 {
		t.Fatalf("unexpected parsed result: %+v", got)
	}
}

func TestVerifyFindingMockCLI(t *testing.T) {
	r := &SecondOpinionRunner{
		GeminiCLI: "gemini",
		ExecFn: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte(`{"verdict":"CONFIRMED","confidence":88,"reasoning":"Root SSH login is enabled."}`), nil
		},
	}
	res, err := r.VerifyFinding(context.Background(), engine.Finding{
		ID:       "EXP-LIN-SSH-ROOT",
		Title:    "SSH Root Login Allowed",
		Status:   engine.StatusWarning,
		Severity: engine.SeverityHigh,
		Evidence: "PermitRootLogin yes",
	}, engine.HostSummary{Hostname: "test-host", OS: "linux"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.Verdict != "CONFIRMED" || res.Confidence != 88 || res.Model != "gemini-cli" {
		t.Fatalf("unexpected triage: %+v", res)
	}
}
