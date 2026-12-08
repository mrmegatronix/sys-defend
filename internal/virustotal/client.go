package virustotal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

const DefaultBaseURL = "https://www.virustotal.com/api/v3"

// Verdict summarizes VirusTotal v3 analysis statistics for a hash, IP, or domain.
type Verdict struct {
	Indicator  string `json:"indicator"`
	Type       string `json:"type"` // file, ip_address, domain
	Found      bool   `json:"found"`
	Malicious  int    `json:"malicious"`
	Suspicious int    `json:"suspicious"`
	Harmless   int    `json:"harmless"`
	Undetected int    `json:"undetected"`
	Reputation int    `json:"reputation"`
	Label      string `json:"label,omitempty"`
	Permalink  string `json:"permalink,omitempty"`
}

// Client is a rate-limited VirusTotal API v3 client (never uploads file content).
type Client struct {
	apiKey      string
	baseURL     string
	httpClient  *http.Client
	minInterval time.Duration
	mu          sync.Mutex
	lastReq     time.Time
}

// NewClient initializes a VirusTotal v3 client. API key must come from env/flag, never committed.
func NewClient(apiKey string) *Client {
	return &Client{
		apiKey:      strings.TrimSpace(apiKey),
		baseURL:     DefaultBaseURL,
		httpClient:  &http.Client{Timeout: 10 * time.Second},
		minInterval: 250 * time.Millisecond,
	}
}

// NewClientWithBaseURL allows injecting a mock server URL in unit tests.
func NewClientWithBaseURL(apiKey, baseURL string) *Client {
	c := NewClient(apiKey)
	c.baseURL = strings.TrimRight(baseURL, "/")
	c.minInterval = 0
	return c
}

func (c *Client) Enabled() bool {
	return c != nil && c.apiKey != ""
}

func (c *Client) LookupHash(ctx context.Context, sha256Hex string) (*Verdict, error) {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if len(h) != 64 {
		return nil, fmt.Errorf("invalid SHA-256 hash length (%d)", len(h))
	}
	v, err := c.query(ctx, "/files/"+url.PathEscape(h), "file", h)
	if v != nil {
		v.Permalink = "https://www.virustotal.com/gui/file/" + h
	}
	return v, err
}

func (c *Client) HashFileAndLookup(ctx context.Context, filePath string) (*Verdict, error) {
	f, info, err := safeexec.OpenRegularNoFollow(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size() > 100*1024*1024 {
		return nil, fmt.Errorf("file exceeds 100 MiB hashing limit")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 100*1024*1024)); err != nil {
		return nil, err
	}
	return c.LookupHash(ctx, hex.EncodeToString(h.Sum(nil)))
}

func (c *Client) LookupIP(ctx context.Context, ip string) (*Verdict, error) {
	t := strings.TrimSpace(ip)
	if t == "" {
		return nil, errors.New("empty IP address")
	}
	v, err := c.query(ctx, "/ip_addresses/"+url.PathEscape(t), "ip_address", t)
	if v != nil {
		v.Permalink = "https://www.virustotal.com/gui/ip-address/" + url.PathEscape(t)
	}
	return v, err
}

func (c *Client) LookupDomain(ctx context.Context, domain string) (*Verdict, error) {
	t := strings.ToLower(strings.TrimSpace(domain))
	if t == "" {
		return nil, errors.New("empty domain")
	}
	v, err := c.query(ctx, "/domains/"+url.PathEscape(t), "domain", t)
	if v != nil {
		v.Permalink = "https://www.virustotal.com/gui/domain/" + url.PathEscape(t)
	}
	return v, err
}

func (c *Client) query(ctx context.Context, endpoint, kind, indicator string) (*Verdict, error) {
	if !c.Enabled() {
		return nil, errors.New("VirusTotal API key not configured (set VT_API_KEY env var or --vt-api-key)")
	}

	c.mu.Lock()
	if c.minInterval > 0 && !c.lastReq.IsZero() {
		if wait := c.minInterval - time.Since(c.lastReq); wait > 0 {
			c.mu.Unlock()
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			c.mu.Lock()
		}
	}
	c.lastReq = time.Now()
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &Verdict{Indicator: indicator, Type: kind, Found: false}, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, errors.New("VirusTotal API rate limit exceeded (HTTP 429)")
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("VirusTotal authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VirusTotal API returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
				Reputation            int `json:"reputation"`
				PopularThreatClassif  struct {
					SuggestedThreatLabel string `json:"suggested_threat_label"`
				} `json:"popular_threat_classification"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("invalid VirusTotal JSON response: %w", err)
	}

	st := parsed.Data.Attributes.LastAnalysisStats
	return &Verdict{
		Indicator:  indicator,
		Type:       kind,
		Found:      true,
		Malicious:  st.Malicious,
		Suspicious: st.Suspicious,
		Harmless:   st.Harmless,
		Undetected: st.Undetected,
		Reputation: parsed.Data.Attributes.Reputation,
		Label:      parsed.Data.Attributes.PopularThreatClassif.SuggestedThreatLabel,
	}, nil
}
