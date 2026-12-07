package intel

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type CVERecord struct {
	ID            string   `json:"id"`
	Package       string   `json:"package"`   // lowercase substring or exact package name
	Ecosystem     string   `json:"ecosystem"` // windows, deb, rpm, all
	FixedVersion  string   `json:"fixed_version"`
	Severity      string   `json:"severity"`
	KEV           bool     `json:"kev"`
	Summary       string   `json:"summary"`
	CWE           []string `json:"cwe,omitempty"`
}

type Bundle struct {
	SchemaVersion string            `json:"schema_version"`
	GeneratedAt   time.Time         `json:"generated_at"`
	CVEs          []CVERecord       `json:"cves"`
	BadSHA256     map[string]string `json:"bad_sha256,omitempty"` // sha256 -> malware family
	PublicKey     string            `json:"public_key,omitempty"`
	Signature     string            `json:"signature,omitempty"`
}

type Store struct {
	Bundle Bundle
	Meta   engine.IntelMetadata
}

// Load reads an external signed offline threat-intel bundle JSON file.
// If bundlePath is empty, returns an empty Store with an explicit non-loaded metadata notice
// (keeping signatures strictly outside the binary to prevent AV/EDR false-positive quarantine).
func Load(bundlePath string) *Store {
	if strings.TrimSpace(bundlePath) == "" {
		return &Store{
			Meta: engine.IntelMetadata{
				Loaded:  false,
				Stale:   true,
				Warning: "No offline intel bundle loaded; pass --intel <bundle.json> for full CVE/KEV/IOC matching.",
			},
		}
	}

	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return &Store{
			Meta: engine.IntelMetadata{
				Loaded:     false,
				BundlePath: bundlePath,
				Stale:      true,
				Warning:    fmt.Sprintf("Failed to read intel bundle: %v", err),
			},
		}
	}

	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return &Store{
			Meta: engine.IntelMetadata{
				Loaded:     false,
				BundlePath: bundlePath,
				Stale:      true,
				Warning:    fmt.Sprintf("Invalid intel bundle JSON: %v", err),
			},
		}
	}

	verified := false
	if b.PublicKey != "" && b.Signature != "" {
		pubBytes, err1 := hex.DecodeString(b.PublicKey)
		sigBytes, err2 := hex.DecodeString(b.Signature)
		if err1 == nil && err2 == nil && len(pubBytes) == ed25519.PublicKeySize && len(sigBytes) == ed25519.SignatureSize {
			unsigned := b
			unsigned.Signature = ""
			payload, _ := json.Marshal(unsigned)
			verified = ed25519.Verify(ed25519.PublicKey(pubBytes), payload, sigBytes)
		}
	}

	ageDays := int(time.Since(b.GeneratedAt).Hours() / 24)
	if ageDays < 0 {
		ageDays = 0
	}
	stale := ageDays > 7
	kevCount := 0
	for _, c := range b.CVEs {
		if c.KEV {
			kevCount++
		}
	}

	warn := ""
	if stale {
		warn = fmt.Sprintf("DB_STALE: Intel bundle is %d days old (>7 days).", ageDays)
	}
	if !verified && b.Signature != "" {
		warn = "DB_UNVERIFIED: Ed25519 signature verification failed!"
	}

	return &Store{
		Bundle: b,
		Meta: engine.IntelMetadata{
			Loaded:      true,
			BundlePath:  bundlePath,
			GeneratedAt: b.GeneratedAt,
			AgeDays:     ageDays,
			Stale:       stale,
			Verified:    verified,
			CVECount:    len(b.CVEs),
			KEVCount:    kevCount,
			IOCCount:    len(b.BadSHA256),
			Warning:     warn,
		},
	}
}
