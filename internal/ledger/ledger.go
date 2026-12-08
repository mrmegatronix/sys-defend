package ledger

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

type Entry struct {
	Index          int       `json:"index"`
	Timestamp      time.Time `json:"timestamp"`
	Hostname       string    `json:"hostname"`
	HardeningIndex int       `json:"hardening_index"`
	CoveragePct    float64   `json:"coverage_pct"`
	FindingCount   int       `json:"finding_count"`
	MerkleRoot     string    `json:"merkle_root"`
	PrevRoot       string    `json:"prev_root"`
	PrevHash       string    `json:"prev_hash,omitempty"`
	PublicKey      string    `json:"public_key"`
	Signature      string    `json:"signature"`
}

func DefaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".sys-defend"
	}
	return filepath.Join(home, ".sys-defend")
}

func loadOrCreateKeypair(dir string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	privPath := filepath.Join(dir, "ledger_ed25519.key")
	raw, err := os.ReadFile(privPath)
	if err == nil {
		decoded, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(decoded) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("corrupt ledger private key at %s (refusing to overwrite)", privPath)
		}
		priv := ed25519.PrivateKey(decoded)
		pub := priv.Public().(ed25519.PublicKey)
		return pub, priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("failed reading ledger private key %s: %w", privPath, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func loadLocalPublicKey(dir string) (string, error) {
	privPath := filepath.Join(dir, "ledger_ed25519.key")
	raw, err := os.ReadFile(privPath)
	if err != nil {
		return "", err
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("corrupt ledger private key at %s", privPath)
	}
	priv := ed25519.PrivateKey(decoded)
	pub := priv.Public().(ed25519.PublicKey)
	return hex.EncodeToString(pub), nil
}

// ComputeMerkleRoot computes a domain-separated (0x00 leaf / 0x01 internal)
// SHA-256 Merkle root over length-prefixed canonical findings.
func ComputeMerkleRoot(findings []engine.Finding) string {
	if len(findings) == 0 {
		h := sha256.Sum256([]byte("\x00empty-findings"))
		return hex.EncodeToString(h[:])
	}
	sorted := make([]engine.Finding, len(findings))
	copy(sorted, findings)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		if sorted[i].AssetRef != sorted[j].AssetRef {
			return sorted[i].AssetRef < sorted[j].AssetRef
		}
		return sorted[i].Evidence < sorted[j].Evidence
	})

	leaves := make([][32]byte, 0, len(sorted))
	for _, f := range sorted {
		var buf bytes.Buffer
		buf.WriteByte(0x00) // leaf domain separator
		writeLP(&buf, f.ID)
		writeLP(&buf, f.Category)
		writeLP(&buf, string(f.Status))
		writeLP(&buf, string(f.Severity))
		writeLP(&buf, f.AssetRef)
		writeLP(&buf, f.Evidence)
		writeLP(&buf, strconv.Itoa(f.ScorePenalty))
		leaves = append(leaves, sha256.Sum256(buf.Bytes()))
	}

	level := leaves
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			var buf [65]byte
			buf[0] = 0x01 // internal node domain separator
			copy(buf[1:33], level[i][:])
			if i+1 < len(level) {
				copy(buf[33:], level[i+1][:])
				next = append(next, sha256.Sum256(buf[:]))
			} else {
				// Single odd node promoted with distinct 0x02 single-child domain separator
				var single [33]byte
				single[0] = 0x02
				copy(single[1:], level[i][:])
				next = append(next, sha256.Sum256(single[:]))
			}
		}
		level = next
	}
	return hex.EncodeToString(level[0][:])
}

func writeLP(buf *bytes.Buffer, s string) {
	buf.WriteString(strconv.Itoa(len(s)))
	buf.WriteByte(':')
	buf.WriteString(s)
	buf.WriteByte('\n')
}

// signingPayload produces a collision-free length-prefixed canonical byte payload
// including PublicKey and PrevHash.
func signingPayload(e Entry) []byte {
	var buf bytes.Buffer
	writeLP(&buf, "sys-defend-ledger-v2")
	writeLP(&buf, strconv.Itoa(e.Index))
	writeLP(&buf, e.Timestamp.UTC().Format(time.RFC3339Nano))
	writeLP(&buf, e.Hostname)
	writeLP(&buf, strconv.Itoa(e.HardeningIndex))
	writeLP(&buf, fmt.Sprintf("%.2f", e.CoveragePct))
	writeLP(&buf, strconv.Itoa(e.FindingCount))
	writeLP(&buf, e.MerkleRoot)
	writeLP(&buf, e.PrevRoot)
	writeLP(&buf, e.PrevHash)
	writeLP(&buf, e.PublicKey)
	return buf.Bytes()
}

// EntryHash computes the canonical SHA-256 hash of an entry for PrevHash chaining and off-host anchoring.
func EntryHash(e Entry) string {
	var buf bytes.Buffer
	buf.Write(signingPayload(e))
	writeLP(&buf, e.Signature)
	h := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(h[:])
}

func Append(dir string, report *engine.ScanReport) (*engine.LedgerRef, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	// Acquire advisory file lock to prevent concurrent scan corruption.
	lockPath := filepath.Join(dir, "audit_chain.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("failed opening ledger lock: %w", err)
	}
	defer lf.Close()
	if err := lockFile(lf); err != nil {
		return nil, fmt.Errorf("failed acquiring ledger lock: %w", err)
	}
	defer unlockFile(lf)

	pub, priv, err := loadOrCreateKeypair(dir)
	if err != nil {
		return nil, err
	}

	chainPath := filepath.Join(dir, "audit_chain.jsonl")
	prevRoot := "GENESIS"
	prevHash := "GENESIS"
	nextIdx := 0

	entries, err := ReadEntries(chainPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("cannot append to unreadable/corrupt ledger %s: %w", chainPath, err)
		}
	} else if len(entries) > 0 {
		last := entries[len(entries)-1]
		prevRoot = last.MerkleRoot
		prevHash = EntryHash(last)
		nextIdx = last.Index + 1
	}

	entry := Entry{
		Index:          nextIdx,
		Timestamp:      report.Timestamp.UTC(),
		Hostname:       report.Host.Hostname,
		HardeningIndex: report.HardeningIndex,
		CoveragePct:    report.CoveragePct,
		FindingCount:   len(report.Findings),
		MerkleRoot:     ComputeMerkleRoot(report.Findings),
		PrevRoot:       prevRoot,
		PrevHash:       prevHash,
		PublicKey:      hex.EncodeToString(pub),
	}
	sig := ed25519.Sign(priv, signingPayload(entry))
	entry.Signature = hex.EncodeToString(sig)

	line, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(chainPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	return &engine.LedgerRef{
		Index:        entry.Index,
		MerkleRoot:   entry.MerkleRoot,
		PrevRoot:     entry.PrevRoot,
		PrevHash:     entry.PrevHash,
		AnchorDigest: EntryHash(entry),
		Signature:    entry.Signature,
		PublicKey:    entry.PublicKey,
	}, nil
}

func ReadEntries(chainPath string) ([]Entry, error) {
	f, err := os.Open(chainPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("corrupt ledger entry: %w", err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// VerifyChain validates the ledger chain, pinning against the local ledger key if present.
func VerifyChain(dir string) (int, error) {
	return VerifyChainWithKey(dir, "")
}

// VerifyChainWithKey validates chain indices, PrevRoot, PrevHash, Ed25519 signatures,
// key continuity across entries, and pinned public key match.
func VerifyChainWithKey(dir string, pinnedPubKeyHex string) (int, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	chainPath := filepath.Join(dir, "audit_chain.jsonl")
	entries, err := ReadEntries(chainPath)
	if err != nil {
		return 0, err
	}

	expectedPubHex := strings.ToLower(strings.TrimSpace(pinnedPubKeyHex))
	if expectedPubHex == "" {
		if localPub, err := loadLocalPublicKey(dir); err == nil {
			expectedPubHex = strings.ToLower(localPub)
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}

	expectedPrevRoot := "GENESIS"
	expectedPrevHash := "GENESIS"
	for i, e := range entries {
		if e.Index != i {
			return i, fmt.Errorf("ledger index discontinuity at %d (got %d)", i, e.Index)
		}
		if e.PrevRoot != expectedPrevRoot {
			return i, fmt.Errorf("merkle chain break at index %d: expected prev_root %s, got %s", i, expectedPrevRoot, e.PrevRoot)
		}
		if e.PrevHash != "" && e.PrevHash != expectedPrevHash {
			return i, fmt.Errorf("entry hash chain break at index %d: expected prev_hash %s, got %s", i, expectedPrevHash, e.PrevHash)
		}
		entryPubHex := strings.ToLower(strings.TrimSpace(e.PublicKey))
		if expectedPubHex == "" {
			// Pin to first entry's key to enforce continuity when verifying exported chains without local keyfile.
			expectedPubHex = entryPubHex
		} else if entryPubHex != expectedPubHex {
			return i, fmt.Errorf("public key mismatch at index %d: expected pinned key %s..., got %s...", i, shortHex(expectedPubHex), shortHex(entryPubHex))
		}

		pubBytes, err := hex.DecodeString(entryPubHex)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return i, fmt.Errorf("invalid public key at index %d", i)
		}
		sigBytes, err := hex.DecodeString(e.Signature)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return i, fmt.Errorf("invalid signature encoding at index %d", i)
		}
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), signingPayload(e), sigBytes) {
			return i, fmt.Errorf("ed25519 signature verification failed at index %d", i)
		}
		expectedPrevRoot = e.MerkleRoot
		expectedPrevHash = EntryHash(e)
	}
	return len(entries), nil
}

func shortHex(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}
