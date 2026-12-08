package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

// SecondOpinionRunner executes an on-demand Gemini second-opinion check for a single finding.
type SecondOpinionRunner struct {
	GeminiCLI string
	APIKey    string
	Model     string
	ExecFn    func(ctx context.Context, bin string, args ...string) ([]byte, error)
}

func NewRunner() *SecondOpinionRunner {
	cli, _ := exec.LookPath("gemini")
	apiKey := os.Getenv("GEMINI_API_KEY")
	if apiKey == "" {
		apiKey = os.Getenv("GOOGLE_API_KEY")
	}
	return &SecondOpinionRunner{
		GeminiCLI: cli,
		APIKey:    apiKey,
		Model:     "gemini-2.5-flash",
	}
}

func (r *SecondOpinionRunner) Available() (bool, string) {
	if r.APIKey != "" {
		return true, "gemini-api:" + r.Model
	}
	if r.GeminiCLI != "" {
		return true, "gemini-cli"
	}
	return false, "none"
}

// VerifyFinding asks Gemini on-demand whether a finding is a real security issue or a false positive.
func (r *SecondOpinionRunner) VerifyFinding(ctx context.Context, f engine.Finding, host engine.HostSummary) (*engine.AITriage, error) {
	prompt := BuildTriagePrompt(f, host)

	var raw string
	var modelUsed string
	var err error

	if r.APIKey != "" {
		raw, err = r.callGeminiAPI(ctx, prompt)
		modelUsed = "gemini-api/" + r.Model
	}
	if (raw == "" || err != nil) && r.GeminiCLI != "" {
		raw, err = r.callGeminiCLI(ctx, prompt)
		modelUsed = "gemini-cli"
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("gemini not available: install `gemini` CLI or set GEMINI_API_KEY")
	}

	parsed, parseErr := ParseTriageJSON(raw)
	if parseErr != nil {
		return &engine.AITriage{
			Verdict:    "NEEDS_REVIEW",
			Confidence: 50,
			Reasoning:  truncate(strings.TrimSpace(raw), 320),
			Model:      modelUsed,
			VerifiedAt: time.Now().UTC(),
		}, nil
	}
	parsed.Model = modelUsed
	parsed.VerifiedAt = time.Now().UTC()
	return parsed, nil
}

func BuildTriagePrompt(f engine.Finding, host engine.HostSummary) string {
	var b strings.Builder
	b.WriteString("You are a senior security triage engineer giving a second opinion on an automated scanner finding.\n")
	b.WriteString("Determine if this finding is a real security issue (CONFIRMED), a false positive / benign system behavior (FALSE_POSITIVE), or ambiguous (NEEDS_REVIEW).\n")
	b.WriteString("Respond ONLY with valid compact JSON matching: {\"verdict\":\"CONFIRMED|FALSE_POSITIVE|NEEDS_REVIEW\",\"confidence\":0-100,\"reasoning\":\"1-2 concise sentences\"}\n\n")
	fmt.Fprintf(&b, "Host: %s (%s %s, kernel %s)\n", host.Hostname, host.OS, host.OSVersion, host.Kernel)
	fmt.Fprintf(&b, "Finding ID: %s | Category: %s | Status: %s | Severity: %s\n", f.ID, f.Category, f.Status, f.Severity)
	fmt.Fprintf(&b, "Title: %s\n", f.Title)
	fmt.Fprintf(&b, "Evidence: %s\n", f.Evidence)
	if len(f.Details) > 0 {
		b.WriteString("Sample Items:\n")
		limit := len(f.Details)
		if limit > 6 {
			limit = 6
		}
		for i := 0; i < limit; i++ {
			d := f.Details[i]
			fmt.Fprintf(&b, "- %s: %s", d.Label, d.Value)
			if d.Location != "" {
				fmt.Fprintf(&b, " (%s)", d.Location)
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (r *SecondOpinionRunner) callGeminiCLI(ctx context.Context, prompt string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if r.ExecFn != nil {
		out, err := r.ExecFn(cctx, r.GeminiCLI, "-p", prompt)
		return string(out), err
	}
	cmd := exec.CommandContext(cctx, r.GeminiCLI, "-p", prompt)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gemini cli failed: %v (%s)", err, truncate(string(out), 200))
	}
	return string(out), nil
}

func (r *SecondOpinionRunner) callGeminiAPI(ctx context.Context, prompt string) (string, error) {
	model := r.Model
	if model == "" {
		model = "gemini-2.5-flash"
	}
	url := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s", model, r.APIKey)
	payload := map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": prompt}}},
		},
		"generationConfig": map[string]any{
			"temperature":      0.1,
			"responseMimeType": "application/json",
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("gemini api HTTP %d: %s", resp.StatusCode, truncate(string(raw), 180))
	}
	var doc struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if len(doc.Candidates) == 0 || len(doc.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty gemini api response")
	}
	return doc.Candidates[0].Content.Parts[0].Text, nil
}

// ParseTriageJSON extracts and validates the JSON object from raw LLM output.
func ParseTriageJSON(raw string) (*engine.AITriage, error) {
	s := strings.TrimSpace(raw)
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return nil, fmt.Errorf("no json object in response")
	}
	s = s[start : end+1]
	var out struct {
		Verdict    string `json:"verdict"`
		Confidence int    `json:"confidence"`
		Reasoning  string `json:"reasoning"`
	}
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, err
	}
	v := strings.ToUpper(strings.TrimSpace(out.Verdict))
	switch v {
	case "CONFIRMED", "FALSE_POSITIVE", "NEEDS_REVIEW":
	default:
		v = "NEEDS_REVIEW"
	}
	conf := out.Confidence
	if conf < 0 {
		conf = 0
	}
	if conf > 100 {
		conf = 100
	}
	return &engine.AITriage{
		Verdict:    v,
		Confidence: conf,
		Reasoning:  truncate(strings.TrimSpace(out.Reasoning), 400),
	}, nil
}

// AgentDispatchResult reports where a "Send to Agent" prompt was dispatched.
type AgentDispatchResult struct {
	OK        bool   `json:"ok"`
	Method    string `json:"method"`
	QueueFile string `json:"queue_file"`
	Prompt    string `json:"prompt"`
	Message   string `json:"message"`
}

// DispatchToAgent writes a structured handoff file and optionally invokes local Antigravity CLI.
func DispatchToAgent(dataDir string, prompt string, target string) AgentDispatchResult {
	if dataDir == "" {
		home, _ := os.UserHomeDir()
		dataDir = filepath.Join(home, ".sys-defend")
	}
	qDir := filepath.Join(dataDir, "agent_queue")
	_ = os.MkdirAll(qDir, 0o700)
	fname := fmt.Sprintf("agent_handoff_%s.md", time.Now().UTC().Format("20060102-150405"))
	qPath := filepath.Join(qDir, fname)
	_ = os.WriteFile(qPath, []byte(prompt), 0o600)

	tgt := strings.ToLower(strings.TrimSpace(target))
	if tgt == "" || tgt == "auto" || tgt == "antigravity" {
		if bin, err := exec.LookPath("antigravity"); err == nil {
			cmd := exec.Command(bin, qPath)
			if err := cmd.Start(); err == nil {
				return AgentDispatchResult{
					OK:        true,
					Method:    "antigravity",
					QueueFile: qPath,
					Prompt:    prompt,
					Message:   "Opened handoff in Antigravity and saved to " + qPath,
				}
			}
		}
	}

	return AgentDispatchResult{
		OK:        true,
		Method:    "queue_file",
		QueueFile: qPath,
		Prompt:    prompt,
		Message:   "Saved agent handoff to " + qPath + " (prompt copied to clipboard).",
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
