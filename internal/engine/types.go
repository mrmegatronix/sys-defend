package engine

import (
	"context"
	"time"
)

const (
	SchemaVersion = "1.0.0"
	ToolVersion   = "0.1.0"
)

type Status string

const (
	StatusOK               Status = "OK"
	StatusSuggestion       Status = "SUGGESTION"
	StatusWarning          Status = "WARNING"
	StatusCritical         Status = "CRITICAL"
	StatusSkippedPrivilege Status = "SKIPPED_PRIVILEGE"
	StatusError            Status = "ERROR"
)

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type PrivilegeLevel string

const (
	PrivilegeNone     PrivilegeLevel = "none"
	PrivilegeElevated PrivilegeLevel = "elevated"
	PrivilegeSystem   PrivilegeLevel = "system"
)

type ComplianceTags struct {
	CWE   []string `json:"cwe,omitempty"`
	OWASP []string `json:"owasp,omitempty"`
	CIS   []string `json:"cis,omitempty"`
	NIST  []string `json:"nist,omitempty"`
}

type DetailItem struct {
	Label    string `json:"label"`
	Value    string `json:"value"`
	Location string `json:"location,omitempty"`
	Link     string `json:"link,omitempty"`
}

type ReferenceLink struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

type Finding struct {
	ID              string          `json:"id"`
	CheckID         string          `json:"check_id"`
	Category        string          `json:"category"`
	Title           string          `json:"title"`
	Status          Status          `json:"status"`
	Severity        Severity        `json:"severity"`
	Evidence        string          `json:"evidence"`
	Remediation     string          `json:"remediation,omitempty"`
	BreakingRiskPct int             `json:"breaking_risk_pct"`
	BreakingNote    string          `json:"breaking_note,omitempty"`
	AIFixPrompt     string          `json:"ai_fix_prompt,omitempty"`
	Details         []DetailItem    `json:"details,omitempty"`
	References      []ReferenceLink `json:"references,omitempty"`
	Compliance      ComplianceTags  `json:"compliance,omitempty"`
	AssetRef        string          `json:"asset_ref,omitempty"`
	ScorePenalty    int             `json:"score_penalty"`
	Timestamp       time.Time       `json:"timestamp"`
}

type IntelMetadata struct {
	Loaded      bool      `json:"loaded"`
	BundlePath  string    `json:"bundle_path,omitempty"`
	GeneratedAt time.Time `json:"generated_at,omitempty"`
	AgeDays     int       `json:"age_days"`
	Stale       bool      `json:"stale"`
	Verified    bool      `json:"verified"`
	CVECount    int       `json:"cve_count"`
	KEVCount    int       `json:"kev_count"`
	IOCCount    int       `json:"ioc_count"`
	Warning     string    `json:"warning,omitempty"`
}

type HostSummary struct {
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Distro     string `json:"distro"`
	OSVersion  string `json:"os_version"`
	Kernel     string `json:"kernel"`
	CurrentUsr string `json:"current_user"`
}

type AttackPath struct {
	ID          string   `json:"id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	FindingIDs  []string `json:"finding_ids"`
}

type SummaryCounts struct {
	TotalChecks      int `json:"total_checks"`
	ExecutedChecks   int `json:"executed_checks"`
	SkippedPrivilege int `json:"skipped_privilege"`
	OK               int `json:"ok"`
	Suggestions      int `json:"suggestions"`
	Warnings         int `json:"warnings"`
	Critical         int `json:"critical"`
	Errors           int `json:"errors"`
}

type LedgerRef struct {
	Index      int    `json:"index"`
	MerkleRoot string `json:"merkle_root"`
	PrevRoot   string `json:"prev_root"`
	Signature  string `json:"signature"`
	PublicKey  string `json:"public_key"`
}

type ScanReport struct {
	SchemaVersion  string         `json:"schema_version"`
	ToolVersion    string         `json:"tool_version"`
	Timestamp      time.Time      `json:"timestamp"`
	DurationMs     int64          `json:"duration_ms"`
	Host           HostSummary    `json:"host"`
	Privilege      PrivilegeLevel `json:"privilege"`
	CoveragePct    float64        `json:"coverage_pct"`
	HardeningIndex int            `json:"hardening_index"`
	CategoryScores map[string]int `json:"category_scores"`
	Intel          IntelMetadata  `json:"intel"`
	Summary        SummaryCounts  `json:"summary"`
	AttackPaths    []AttackPath   `json:"attack_paths,omitempty"`
	Findings       []Finding      `json:"findings"`
	Ledger         *LedgerRef     `json:"ledger,omitempty"`
}

type ScanOptions struct {
	Categories      []string
	VerifyID        string
	AllowRefresh    bool
	ActiveProbe     bool
	IntelBundlePath string
	LedgerDir       string
	NoLedger        bool
	Timeout         time.Duration
}

type ScanContext struct {
	Options    ScanOptions
	Privilege  PrivilegeLevel
	Facts      any // *facts.HostFacts (kept untyped here to avoid circular imports)
	Intel      any // *intel.Store
	OnProgress func(done, total int, category, name string)
}

type Check interface {
	ID() string
	Name() string
	Category() string
	Platforms() []string // e.g. ["linux", "windows"]
	RequiredPrivilege() PrivilegeLevel
	Timeout() time.Duration
	Run(ctx context.Context, sc *ScanContext) []Finding
}
