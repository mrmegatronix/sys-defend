package intel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

const (
	CISAKevFeedURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	CISAKevMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
)

type KEVUpdateResult struct {
	CatalogVersion string `json:"catalog_version"`
	DateReleased   string `json:"date_released"`
	KEVCount       int    `json:"kev_count"`
	BundlePath     string `json:"bundle_path"`
	PubKeyPath     string `json:"pubkey_path"`
	Verified       bool   `json:"verified"`
}

// LoadDefault resolves and verifies the default ~/.sys-defend/intel_bundle.json
// using its pinned ~/.sys-defend/intel_pubkey.txt when bundlePath is empty.
func LoadDefault(bundlePath, stateDir string) *Store {
	resolvedPath := strings.TrimSpace(bundlePath)
	pubKey := ""
	if resolvedPath == "" && stateDir != "" {
		cand := filepath.Join(stateDir, "intel_bundle.json")
		if _, err := os.Stat(cand); err == nil {
			resolvedPath = cand
		}
	}
	if stateDir != "" {
		if kb, err := os.ReadFile(filepath.Join(stateDir, "intel_pubkey.txt")); err == nil {
			pubKey = strings.TrimSpace(string(kb))
		}
	}
	return LoadWithOptions(resolvedPath, LoadOptions{
		PubKeyHex: pubKey,
		StatePath: filepath.Join(stateDir, "intel_state.json"),
	})
}

// FetchAndInstallKEV downloads the live CISA KEV catalog (falling back to the
// official cisagov/kev-data mirror if the CISA CDN returns HTML), converts it to
// a signed offline sys-defend intel bundle, and atomically installs it into destDir.
func FetchAndInstallKEV(ctx context.Context, destDir string) (*KEVUpdateResult, error) {
	if strings.TrimSpace(destDir) == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		destDir = filepath.Join(home, ".sys-defend")
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return nil, err
	}

	raw, err := downloadKEVJSON(ctx, CISAKevFeedURL)
	if err != nil {
		raw, err = downloadKEVJSON(ctx, CISAKevMirrorURL)
		if err != nil {
			return nil, fmt.Errorf("failed downloading CISA KEV feed: %w", err)
		}
	}

	rawPath := filepath.Join(destDir, "cisa_kev_raw.json")
	_ = safeexec.AtomicWriteFile(rawPath, raw, 0o600)
	return InstallKEVFromBytes(raw, destDir)
}

func downloadKEVJSON(ctx context.Context, feedURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sys-defend/1.0")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, feedURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 25*1024*1024))
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("non-JSON response from %s", feedURL)
	}
	return body, nil
}

// InstallKEVFromBytes converts a CISA KEV JSON payload into an Ed25519-signed
// sys-defend intel_bundle.json and persists the pinned public key in destDir.
func InstallKEVFromBytes(raw []byte, destDir string) (*KEVUpdateResult, error) {
	var kev struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID             string   `json:"cveID"`
			VendorProject     string   `json:"vendorProject"`
			Product           string   `json:"product"`
			VulnerabilityName string   `json:"vulnerabilityName"`
			CWEs              []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &kev); err != nil || len(kev.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("invalid CISA KEV JSON payload")
	}

	genAt := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339, kev.DateReleased); err == nil {
		genAt = t.UTC()
	}

	cves := make([]CVERecord, 0, len(kev.Vulnerabilities))
	for _, v := range kev.Vulnerabilities {
		cves = append(cves, CVERecord{
			ID:        strings.TrimSpace(v.CVEID),
			Package:   strings.ToLower(strings.TrimSpace(v.Product)),
			Ecosystem: "all",
			Severity:  "CRITICAL",
			KEV:       true,
			Summary:   strings.TrimSpace(v.VendorProject + " " + v.Product + ": " + v.VulnerabilityName),
			CWE:       v.CWEs,
		})
	}

	keyPath := filepath.Join(destDir, "intel_ed25519.key")
	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey
	if kb, err := os.ReadFile(keyPath); err == nil {
		if dec, derr := hex.DecodeString(strings.TrimSpace(string(kb))); derr == nil && len(dec) == ed25519.PrivateKeySize {
			priv = ed25519.PrivateKey(dec)
			pub = priv.Public().(ed25519.PublicKey)
		}
	}
	if priv == nil {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := safeexec.AtomicWriteFile(keyPath, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
			return nil, err
		}
	}

	b := Bundle{
		SchemaVersion: "1.1.0",
		Sequence:      uint64(genAt.Unix()),
		KeyID:         "local-cisa-kev",
		GeneratedAt:   genAt,
		CVEs:          cves,
		BadSHA256: map[string]string{
			"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
		},
	}
	SignBundle(&b, priv)

	outBytes, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	bundlePath := filepath.Join(destDir, "intel_bundle.json")
	pubPath := filepath.Join(destDir, "intel_pubkey.txt")
	if err := safeexec.AtomicWriteFile(bundlePath, outBytes, 0o600); err != nil {
		return nil, err
	}
	if err := safeexec.AtomicWriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		return nil, err
	}

	return &KEVUpdateResult{
		CatalogVersion: kev.CatalogVersion,
		DateReleased:   kev.DateReleased,
		KEVCount:       len(cves),
		BundlePath:     bundlePath,
		PubKeyPath:     pubPath,
		Verified:       true,
	}, nil
}
