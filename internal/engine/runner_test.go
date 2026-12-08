package engine

import (
	"context"
	"testing"
	"time"
)

type mockCheck struct {
	id       string
	cat      string
	priv     PrivilegeLevel
	timeout  time.Duration
	runFn    func(ctx context.Context, sc *ScanContext) []Finding
}

func (m *mockCheck) ID() string                        { return m.id }
func (m *mockCheck) Name() string                      { return "Mock " + m.id }
func (m *mockCheck) Category() string                  { return m.cat }
func (m *mockCheck) Platforms() []string               { return []string{"all"} }
func (m *mockCheck) RequiredPrivilege() PrivilegeLevel { return m.priv }
func (m *mockCheck) Timeout() time.Duration            { return m.timeout }
func (m *mockCheck) Run(ctx context.Context, sc *ScanContext) []Finding {
	return m.runFn(ctx, sc)
}

func TestRunnerRacePanicTimeoutAndScoring(t *testing.T) {
	checks := []Check{
		&mockCheck{
			id:   "OK-1",
			cat:  "firewall",
			priv: PrivilegeNone,
			runFn: func(_ context.Context, _ *ScanContext) []Finding {
				return []Finding{{ID: "FW-OK", Status: StatusOK, Severity: SeverityInfo}}
			},
		},
		&mockCheck{
			id:   "SKIP-1",
			cat:  "exploits",
			priv: PrivilegeElevated,
			runFn: func(_ context.Context, _ *ScanContext) []Finding {
				t.Error("elevated check should have been skipped")
				return nil
			},
		},
		&mockCheck{
			id:   "PANIC-1",
			cat:  "malware",
			priv: PrivilegeNone,
			runFn: func(_ context.Context, _ *ScanContext) []Finding {
				panic("simulated crash")
			},
		},
		&mockCheck{
			id:      "TIMEOUT-1",
			cat:     "updates",
			priv:    PrivilegeNone,
			timeout: 30 * time.Millisecond,
			runFn: func(ctx context.Context, _ *ScanContext) []Finding {
				<-ctx.Done()
				return nil
			},
		},
	}

	r := NewRunner(checks...)
	sc := &ScanContext{Privilege: PrivilegeNone}
	rep := r.Execute(context.Background(), HostSummary{Hostname: "unit-host"}, sc, IntelMetadata{})

	if rep.Summary.SkippedPrivilege != 1 {
		t.Fatalf("expected 1 skipped privilege check, got %d", rep.Summary.SkippedPrivilege)
	}
	if rep.Summary.Errors < 2 {
		t.Fatalf("expected at least 2 error findings (panic + timeout), got %d", rep.Summary.Errors)
	}
	if len(rep.CheckMetrics) != 4 {
		t.Fatalf("expected 4 check metrics, got %d", len(rep.CheckMetrics))
	}
}

func TestCorrelateAttackPathsNoSysctlFalsePositive(t *testing.T) {
	// Sysctl warning alone + weak firewall must NOT trigger PATH-NET-FW-001.
	findings := []Finding{
		{ID: "NET-LIN-SYNCOOKIES", Category: "network", Status: StatusWarning, Severity: SeverityMedium},
		{ID: "FW-DISABLED", Category: "firewall", Status: StatusCritical, Severity: SeverityHigh},
	}
	paths := correlateAttackPaths(findings)
	if len(paths) != 0 {
		t.Fatalf("expected 0 attack paths for sysctl-only warning, got %d", len(paths))
	}

	// Actual exposed risky port + weak firewall MUST trigger PATH-NET-FW-001.
	findings = append(findings, Finding{ID: "NET-RISKY-PORTS", Category: "network", Status: StatusWarning, Severity: SeverityHigh})
	paths = correlateAttackPaths(findings)
	if len(paths) != 1 || paths[0].ID != "PATH-NET-FW-001" {
		t.Fatalf("expected PATH-NET-FW-001, got %+v", paths)
	}
}
