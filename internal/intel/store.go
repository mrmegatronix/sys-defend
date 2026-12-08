package intel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
)

type CVERecord struct {
	ID           string   `json:"id"`
	Package      string   `json:"package"`   // exact normalized package name
	Ecosystem    string   `json:"ecosystem"` // windows, deb, rpm, apk, all
	Distro       string   `json:"distro,omitempty"`
	FixedVersion string   `json:"fixed_version"`
	Severity     string   `json:"severity"`
	KEV          bool     `json:"kev"`
	Summary      string   `json:"summary"`
	CWE          []string `json:"cwe,omitempty"`
}

type Bundle struct {
	SchemaVersion string            `json:"schema_version"`
	Sequence      uint64            `json:"sequence,omitempty"`
	KeyID         string            `json:"key_id,omitempty"`
	GeneratedAt   time.Time         `json:"generated_at"`
	CVEs          []CVERecord       `json:"cves"`
	BadSHA256     map[string]string `json:"bad_sha256,omitempty"` // sha256 -> malware family
	PublicKey     string            `json:"public_key,omitempty"`
	Signature     string            `json:"signature,omitempty"`
}

type LoadOptions struct {
	PubKeyHex       string            // Out-of-band pinned Ed25519 public key (hex)
	Keyring         map[string]string // Optional key_id -> hex Ed25519 public key for rotation
	AllowUnverified bool              // Explicit opt-in to load unverified/unsigned bundles
	StatePath       string            // Optional anti-rollback state file path
}

type rollbackState struct {
	MaxSequence    uint64    `json:"max_sequence"`
	MaxGeneratedAt time.Time `json:"max_generated_at"`
}

type Store struct {
	Bundle     Bundle
	Meta       engine.IntelMetadata
	CVEByPkg   map[string][]CVERecord // lowercased package name -> records
	BadSHA256L map[string]string      // lowercased sha256 -> family
}

// BundleSigningPayload produces a deterministic, length-prefixed canonical byte
// representation of Bundle (excluding Signature) immune to JSON map-order or escaping drift.
func BundleSigningPayload(b Bundle) []byte {
	var buf bytes.Buffer
	writeField := func(s string) {
		buf.WriteString(strconv.Itoa(len(s)))
		buf.WriteByte(':')
		buf.WriteString(s)
		buf.WriteByte('\n')
	}
	writeField("sys-defend-intel-v1")
	writeField(b.SchemaVersion)
	writeField(strconv.FormatUint(b.Sequence, 10))
	writeField(b.KeyID)
	writeField(b.GeneratedAt.UTC().Format(time.RFC3339Nano))
	writeField(b.PublicKey)

	cves := make([]CVERecord, len(b.CVEs))
	copy(cves, b.CVEs)
	sort.Slice(cves, func(i, j int) bool {
		if cves[i].ID != cves[j].ID {
			return cves[i].ID < cves[j].ID
		}
		if cves[i].Ecosystem != cves[j].Ecosystem {
			return cves[i].Ecosystem < cves[j].Ecosystem
		}
		return cves[i].Package < cves[j].Package
	})
	writeField(strconv.Itoa(len(cves)))
	for _, c := range cves {
		writeField(c.ID)
		writeField(c.Package)
		writeField(c.Ecosystem)
		writeField(c.Distro)
		writeField(c.FixedVersion)
		writeField(c.Severity)
		writeField(strconv.FormatBool(c.KEV))
		writeField(c.Summary)
		writeField(strings.Join(c.CWE, ","))
	}

	keys := make([]string, 0, len(b.BadSHA256))
	for k := range b.BadSHA256 {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeField(strconv.Itoa(len(keys)))
	for _, k := range keys {
		writeField(strings.ToLower(k))
		writeField(b.BadSHA256[k])
	}
	return buf.Bytes()
}

// SignBundle signs b with priv using canonical BundleSigningPayload and sets PublicKey/Signature.
func SignBundle(b *Bundle, priv ed25519.PrivateKey) {
	pub := priv.Public().(ed25519.PublicKey)
	b.PublicKey = hex.EncodeToString(pub)
	b.Signature = ""
	sig := ed25519.Sign(priv, BundleSigningPayload(*b))
	b.Signature = hex.EncodeToString(sig)
}

// Load reads an external offline threat-intel bundle with default strict options.
func Load(bundlePath string) *Store {
	return LoadWithOptions(bundlePath, LoadOptions{})
}

// LoadWithOptions reads and cryptographically validates an external offline threat-intel bundle.
// Signature verification requires an out-of-band pinned public key (PubKeyHex or Keyring);
// self-asserted PublicKey inside the untrusted JSON file is never trusted as a root of trust.
func LoadWithOptions(bundlePath string, opts LoadOptions) *Store {
	if strings.TrimSpace(bundlePath) == "" {
		return &Store{
			Meta: engine.IntelMetadata{
				Loaded:  false,
				Stale:   true,
				Warning: "No offline intel bundle loaded; pass --intel <bundle.json> --intel-pubkey <hex> for verified CVE/KEV/IOC matching.",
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

	// Resolve pinned trusted public key from out-of-band config/CLI keyring.
	pinnedHex := strings.TrimSpace(opts.PubKeyHex)
	if pinnedHex == "" && b.KeyID != "" && len(opts.Keyring) > 0 {
		pinnedHex = strings.TrimSpace(opts.Keyring[b.KeyID])
	}

	var warnings []string
	verified := false

	if b.Signature == "" {
		warnings = append(warnings, "DB_UNSIGNED: Intel bundle has no Ed25519 signature.")
	} else if pinnedHex == "" {
		warnings = append(warnings, "DB_UNPINNED: No trusted --intel-pubkey supplied; refusing to trust self-asserted bundle key.")
	} else {
		pubBytes, err1 := hex.DecodeString(pinnedHex)
		sigBytes, err2 := hex.DecodeString(b.Signature)
		if err1 != nil || len(pubBytes) != ed25519.PublicKeySize {
			warnings = append(warnings, "DB_UNVERIFIED: Invalid pinned Ed25519 public key.")
		} else if err2 != nil || len(sigBytes) != ed25519.SignatureSize {
			warnings = append(warnings, "DB_UNVERIFIED: Invalid Ed25519 signature encoding.")
		} else {
			if ed25519.Verify(ed25519.PublicKey(pubBytes), BundleSigningPayload(b), sigBytes) {
				verified = true
			} else {
				warnings = append(warnings, "DB_UNVERIFIED: Ed25519 signature verification failed against pinned key!")
			}
		}
	}

	// Anti-rollback protection when a state file is configured.
	if opts.StatePath != "" && verified {
		if err := checkAndUpdateRollback(opts.StatePath, b); err != nil {
			verified = false
			warnings = append(warnings, fmt.Sprintf("DB_ROLLBACK: %v", err))
		}
	}

	ageDays := int(time.Since(b.GeneratedAt).Hours() / 24)
	if ageDays < 0 {
		ageDays = 0
	}
	stale := ageDays > 7
	if stale {
		warnings = append(warnings, fmt.Sprintf("DB_STALE: Intel bundle is %d days old (>7 days).", ageDays))
	}

	// Fail closed unless verified or explicitly overridden with --allow-unverified-intel.
	if !verified && !opts.AllowUnverified {
		return &Store{
			Meta: engine.IntelMetadata{
				Loaded:      false,
				BundlePath:  bundlePath,
				GeneratedAt: b.GeneratedAt,
				AgeDays:     ageDays,
				Stale:       stale,
				Verified:    false,
				Warning:     strings.Join(warnings, " | ") + " (pass --allow-unverified-intel to override)",
			},
		}
	}

	kevCount := 0
	cveIndex := make(map[string][]CVERecord, len(b.CVEs))
	for _, c := range b.CVEs {
		if c.KEV {
			kevCount++
		}
		key := strings.ToLower(strings.TrimSpace(c.Package))
		if key != "" {
			cveIndex[key] = append(cveIndex[key], c)
		}
	}

	badLower := make(map[string]string, len(b.BadSHA256))
	for k, v := range b.BadSHA256 {
		badLower[strings.ToLower(strings.TrimSpace(k))] = v
	}

	return &Store{
		Bundle:     b,
		CVEByPkg:   cveIndex,
		BadSHA256L: badLower,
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
			Warning:     strings.Join(warnings, " | "),
		},
	}
}

func checkAndUpdateRollback(statePath string, b Bundle) error {
	var st rollbackState
	if raw, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(raw, &st); err == nil {
			if b.Sequence > 0 && st.MaxSequence > 0 && b.Sequence < st.MaxSequence {
				return fmt.Errorf("bundle sequence %d < previously seen %d", b.Sequence, st.MaxSequence)
			}
			if !st.MaxGeneratedAt.IsZero() && b.GeneratedAt.Before(st.MaxGeneratedAt) {
				return fmt.Errorf("bundle timestamp %s precedes previously seen %s", b.GeneratedAt.Format(time.RFC3339), st.MaxGeneratedAt.Format(time.RFC3339))
			}
		}
	}
	if b.Sequence > st.MaxSequence {
		st.MaxSequence = b.Sequence
	}
	if b.GeneratedAt.After(st.MaxGeneratedAt) {
		st.MaxGeneratedAt = b.GeneratedAt
	}
	if dir := filepath.Dir(statePath); dir != "" {
		_ = os.MkdirAll(dir, 0o700)
	}
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return safeexec.AtomicWriteFile(statePath, out, 0o600)
}
