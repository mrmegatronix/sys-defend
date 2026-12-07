package ledger

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	if raw, err := os.ReadFile(privPath); err == nil {
		decoded, err := hex.DecodeString(string(raw))
		if err == nil && len(decoded) == ed25519.PrivateKeySize {
			priv := ed25519.PrivateKey(decoded)
			pub := priv.Public().(ed25519.PublicKey)
			return pub, priv, nil
		}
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

// ComputeMerkleRoot computes a deterministic SHA-256 Merkle root over findings.
func ComputeMerkleRoot(findings []engine.Finding) string {
	if len(findings) == 0 {
		h := sha256.Sum256([]byte("empty-findings"))
		return hex.EncodeToString(h[:])
	}
	leaves := make([][32]byte, 0, len(findings))
	sorted := make([]engine.Finding, len(findings))
	copy(sorted, findings)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].Evidence < sorted[j].Evidence
	})

	for _, f := range sorted {
		canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d", f.ID, f.Category, f.Status, f.Severity, f.Evidence, f.ScorePenalty)
		leaves = append(leaves, sha256.Sum256([]byte(canonical)))
	}

	level := leaves
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			var buf [64]byte
			copy(buf[:32], left[:])
			copy(buf[32:], right[:])
			next = append(next, sha256.Sum256(buf[:]))
		}
		level = next
	}
	return hex.EncodeToString(level[0][:])
}

func signingPayload(e Entry) []byte {
	s := fmt.Sprintf("%d|%s|%s|%d|%.2f|%d|%s|%s",
		e.Index,
		e.Timestamp.UTC().Format(time.RFC3339Nano),
		e.Hostname,
		e.HardeningIndex,
		e.CoveragePct,
		e.FindingCount,
		e.MerkleRoot,
		e.PrevRoot,
	)
	return []byte(s)
}

func Append(dir string, report *engine.ScanReport) (*engine.LedgerRef, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	pub, priv, err := loadOrCreateKeypair(dir)
	if err != nil {
		return nil, err
	}

	chainPath := filepath.Join(dir, "audit_chain.jsonl")
	prevRoot := "GENESIS"
	nextIdx := 0

	if entries, err := ReadEntries(chainPath); err == nil && len(entries) > 0 {
		last := entries[len(entries)-1]
		prevRoot = last.MerkleRoot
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
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return nil, err
	}

	return &engine.LedgerRef{
		Index:      entry.Index,
		MerkleRoot: entry.MerkleRoot,
		PrevRoot:   entry.PrevRoot,
		Signature:  entry.Signature,
		PublicKey:  entry.PublicKey,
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
		line := sc.Bytes()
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

func VerifyChain(dir string) (int, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	chainPath := filepath.Join(dir, "audit_chain.jsonl")
	entries, err := ReadEntries(chainPath)
	if err != nil {
		return 0, err
	}
	expectedPrev := "GENESIS"
	for i, e := range entries {
		if e.Index != i {
			return i, fmt.Errorf("ledger index discontinuity at %d (got %d)", i, e.Index)
		}
		if e.PrevRoot != expectedPrev {
			return i, fmt.Errorf("merkle chain break at index %d: expected prev_root %s, got %s", i, expectedPrev, e.PrevRoot)
		}
		pubBytes, err := hex.DecodeString(e.PublicKey)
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
		expectedPrev = e.MerkleRoot
	}
	return len(entries), nil
}
