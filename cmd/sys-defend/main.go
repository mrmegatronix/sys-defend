package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/app"
	"github.com/mrmegatronix/sys-defend/internal/checks/aiagent"
	"github.com/mrmegatronix/sys-defend/internal/checks/cryptoscope"
	"github.com/mrmegatronix/sys-defend/internal/checks/cve"
	"github.com/mrmegatronix/sys-defend/internal/checks/exploits"
	"github.com/mrmegatronix/sys-defend/internal/checks/firewall"
	"github.com/mrmegatronix/sys-defend/internal/checks/hardening"
	"github.com/mrmegatronix/sys-defend/internal/checks/malware"
	"github.com/mrmegatronix/sys-defend/internal/checks/netscan"
	"github.com/mrmegatronix/sys-defend/internal/checks/network"
	"github.com/mrmegatronix/sys-defend/internal/checks/pqc"
	proccheck "github.com/mrmegatronix/sys-defend/internal/checks/processes"
	"github.com/mrmegatronix/sys-defend/internal/checks/procsec"
	"github.com/mrmegatronix/sys-defend/internal/checks/siem"
	"github.com/mrmegatronix/sys-defend/internal/checks/software"
	storagecheck "github.com/mrmegatronix/sys-defend/internal/checks/storage"
	"github.com/mrmegatronix/sys-defend/internal/checks/updates"
	"github.com/mrmegatronix/sys-defend/internal/checks/workspacesec"
	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/intel"
	"github.com/mrmegatronix/sys-defend/internal/ledger"
	"github.com/mrmegatronix/sys-defend/internal/report"
	"github.com/mrmegatronix/sys-defend/internal/safeexec"
	"github.com/mrmegatronix/sys-defend/internal/server"
	"github.com/mrmegatronix/sys-defend/internal/virustotal"
)

func allChecks() []engine.Check {
	return []engine.Check{
		updates.New(),
		software.New(),
		storagecheck.New(),
		cve.New(),
		pqc.New(),
		firewall.New(),
		network.New(),
		netscan.New(),
		exploits.New(),
		hardening.New(),
		malware.New(),
		proccheck.New(),
		procsec.New(),
		aiagent.New(),
		cryptoscope.New(),
		siem.New(),
		workspacesec.New(),
	}
}

func validCategorySet() map[string]bool {
	m := map[string]bool{}
	for _, c := range allChecks() {
		m[strings.ToLower(c.Category())] = true
	}
	return m
}

func main() {
	if len(os.Args) < 2 {
		// Double-clicking binary or running with no args launches Desktop App mode directly.
		runApp(nil)
		return
	}

	switch os.Args[1] {
	case "-h", "--help", "help":
		printUsage(os.Stdout)
		os.Exit(0)
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "app":
		runApp(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	case "verify":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: sys-defend verify <check-id> [scan flags...]")
			os.Exit(1)
		}
		forwarded := append([]string{"--verify=" + os.Args[2], "--no-ledger"}, os.Args[3:]...)
		os.Exit(runScan(forwarded))
	case "list-checks":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCATEGORY\tPRIVILEGE\tNAME")
		fmt.Fprintln(tw, "--\t--------\t---------\t----")
		for _, c := range allChecks() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.ID(), c.Category(), c.RequiredPrivilege(), c.Name())
		}
		_ = tw.Flush()
	case "ledger":
		os.Exit(runLedger(os.Args[2:]))
	case "diff":
		os.Exit(runDiff(os.Args[2:]))
	case "db":
		os.Exit(runDB(os.Args[2:]))
	case "vt":
		os.Exit(runVT(os.Args[2:]))
	case "cryptoscope":
		os.Exit(runCryptoScope(os.Args[2:]))
	case "netscan":
		forwarded := append([]string{"--categories=netscan", "--no-ledger"}, os.Args[2:]...)
		os.Exit(runScan(forwarded))
	case "procsec":
		forwarded := append([]string{"--categories=procsec", "--no-ledger"}, os.Args[2:]...)
		os.Exit(runScan(forwarded))
	case "hardening":
		forwarded := append([]string{"--categories=hardening", "--no-ledger"}, os.Args[2:]...)
		os.Exit(runScan(forwarded))
	case "version":
		fmt.Printf("sys-defend v%s (schema %s, commit %s, built %s)\n", engine.ToolVersion, engine.SchemaVersion, engine.Commit, engine.BuildDate)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage(os.Stderr)
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "sys-defend — Cross-Platform System Security & AI Skill Scanner")
	fmt.Fprintln(w, "\nCommands:")
	fmt.Fprintln(w, "  app [--addr host:port] [--data-dir d] Launch Desktop App window (default when run with no args)")
	fmt.Fprintln(w, "  serve [--addr host:port]              Start live dashboard HTTP server (headless)")
	fmt.Fprintln(w, "  scan [flags]                          Run host security & AI skill posture audit")
	fmt.Fprintln(w, "  serve [--addr 127.0.0.1:8765] [--data-dir path] [--intel bundle.json] [--ledger-dir path]")
	fmt.Fprintln(w, "                                        Start live interactive Security & Compliance Dashboard")
	fmt.Fprintln(w, "  verify <check-id> [flags]             Re-run a single check ID without writing to ledger")
	fmt.Fprintln(w, "  list-checks                           List all available audit modules")
	fmt.Fprintln(w, "  ledger verify [--dir p] [--pubkey h]  Verify Ed25519 + Merkle audit chain integrity")
	fmt.Fprintln(w, "  diff [--json] [--fail-on-regression] <base.json> <curr.json>")
	fmt.Fprintln(w, "                                        Compare two JSON scan reports")
	fmt.Fprintln(w, "  db init-sample <bundle.json>          Generate a signed sample offline intel bundle")
	fmt.Fprintln(w, "  db import <bundle.json> --pubkey <h>  Verify and install an offline intel bundle")
	fmt.Fprintln(w, "  netscan [--nmap] [--nmap-target c] [--geoip db]")
	fmt.Fprintln(w, "                                        Run Nmap, WireGuard, Tailscale & GeoIP security scan")
	fmt.Fprintln(w, "  cryptoscope [--path dir]              Run CryptoScope key, cert & weak-cipher audit")
	fmt.Fprintln(w, "  procsec [flags]                       Run Process Security, LOLBin & Runtime Anomaly scan")
	fmt.Fprintln(w, "  hardening [flags]                     Run Lynis-parity Host Hardening & Upgrades audit")
	fmt.Fprintln(w, "  vt <hash|file|ip|domain> <target>     Query VirusTotal API v3 (uses VT_API_KEY env var)")
	fmt.Fprintln(w, "  version                               Show binary version and schema info")
	fmt.Fprintln(w, "\nKey scan flags:")
	fmt.Fprintln(w, "  --categories c1,c2          Filter modules (updates,software-upgrades,storage,cve,pqc,firewall,network,netscan,exploits,hardening,malware,processes,procsec,ai-agent,cryptoscope)")
	fmt.Fprintln(w, "  --nmap / --nmap-target <t>  Enable active Nmap fast scan (default target 127.0.0.1)")
	fmt.Fprintln(w, "  --geoip <csv|json>          Offline GeoIP database for WireGuard/Tailscale/peer enrichment")
	fmt.Fprintln(w, "  --cryptoscope-path <dir>    Directory to scan with CryptoScope (weak ciphers/certs/PQC)")
	fmt.Fprintln(w, "  --vt-enable                 Enable opt-in VirusTotal v3 hash/IP lookups (uses VT_API_KEY)")
	fmt.Fprintln(w, "  --pin <6-digits>            Protect HTML report with 6-digit PIN gate (or SYS_DEFEND_PIN env)")
	fmt.Fprintln(w, "  --intel <path>              Path to signed offline threat-intel bundle JSON")
	fmt.Fprintln(w, "  --intel-pubkey <hex>        Pinned Ed25519 public key (hex) for intel bundle verification")
	fmt.Fprintln(w, "  --allow-unverified-intel    Explicitly allow unsigned/unpinned intel bundles (not recommended)")
	fmt.Fprintln(w, "  --yara-rules <path>         Optional YARA-X ruleset file for staging directory scan")
	fmt.Fprintln(w, "  --json <path>               Write versioned JSON report (mode 0600)")
	fmt.Fprintln(w, "  --html <path>               Write single-file 1080p dark-mode HTML report (mode 0600)")
	fmt.Fprintln(w, "  --ledger-dir <dir>          Directory for Ed25519+Merkle audit chain")
	fmt.Fprintln(w, "  --no-ledger                 Skip appending scan to tamper-evident ledger")
	fmt.Fprintln(w, "  --active-probe              Enable opt-in localhost TLS PQC (X25519MLKEM768) probing")
	fmt.Fprintln(w, "  --allow-refresh             Allow package cache refresh (apt-get update / winget source update)")
	fmt.Fprintln(w, "  --timeout <dur>             Global scan timeout (default 60s)")
	fmt.Fprintln(w, "  --workers <n>               Max concurrent check workers (default auto)")
	fmt.Fprintln(w, "  --fail-on <level>           Exit code 2 if finding >= none|suggestion|warning|critical")
	fmt.Fprintln(w, "  --min-score <0-100>         Exit code 2 if Hardening Index < min-score")
	fmt.Fprintln(w, "  --only-issues               Omit OK findings from CLI stdout summary")
	fmt.Fprintln(w, "  --verbose / --quiet         Control structured stderr logging (slog)")
	fmt.Fprintln(w, "  --log-format text|json      Stderr log format (default text)")
}

func buildLogger(verbose, quiet bool, format string) *slog.Logger {
	if quiet {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	level := slog.LevelWarn
	if verbose {
		level = slog.LevelDebug
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(format, "json") {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cats := fs.String("categories", "", "Comma-separated categories")
	verifyID := fs.String("verify", "", "Run only a single check ID")
	intelPath := fs.String("intel", "", "Path to signed offline threat-intel JSON bundle")
	intelPubKey := fs.String("intel-pubkey", "", "Pinned Ed25519 public key (hex) for intel verification")
	allowUnverified := fs.Bool("allow-unverified-intel", false, "Allow loading unverified intel bundles")
	yaraRules := fs.String("yara-rules", "", "Optional YARA-X ruleset path")
	nmapEnabled := fs.Bool("nmap", false, "Enable opt-in Nmap active port/service scan")
	nmapTarget := fs.String("nmap-target", "", "Target host/CIDR for Nmap scan (implies --nmap)")
	geoipPath := fs.String("geoip", "", "Path to offline GeoIP CSV/JSON database")
	cryptoPath := fs.String("cryptoscope-path", "", "Directory to scan with CryptoScope")
	workspacePath := fs.String("workspace-path", "", "Directory to scan with Workspace Security audit (nikkos-d-check)")
	vtEnable := fs.Bool("vt-enable", false, "Enable opt-in VirusTotal v3 hash/IP lookups")
	vtAPIKey := fs.String("vt-api-key", os.Getenv("VT_API_KEY"), "VirusTotal API key (defaults to VT_API_KEY env)")
	pinCode := fs.String("pin", os.Getenv("SYS_DEFEND_PIN"), "6-digit PIN to lock HTML report (never committed; defaults to SYS_DEFEND_PIN env)")
	pinHash := fs.String("pin-hash", os.Getenv("SYS_DEFEND_PIN_HASH"), "Precomputed salt:sha256 PIN hash for HTML report gate")
	outJSON := fs.String("json", "", "Write versioned JSON report to path")
	outHTML := fs.String("html", "", "Write single-file HTML report to path")
	ledgerDir := fs.String("ledger-dir", "", "Directory for Ed25519+Merkle audit chain")
	noLedger := fs.Bool("no-ledger", false, "Skip appending scan to tamper-evident ledger")
	activeProbe := fs.Bool("active-probe", false, "Enable opt-in localhost TLS PQC probing")
	allowRefresh := fs.Bool("allow-refresh", false, "Allow package cache refresh")
	timeout := fs.Duration("timeout", 60*time.Second, "Global scan timeout")
	workers := fs.Int("workers", 0, "Max concurrent check workers (0 = auto)")
	failOn := fs.String("fail-on", "none", "Exit code 2 if any finding >= none|suggestion|warning|critical")
	minScore := fs.Int("min-score", 0, "Exit code 2 if Hardening Index < min-score")
	onlyIssues := fs.Bool("only-issues", false, "Only print non-OK findings to CLI stdout")
	verbose := fs.Bool("verbose", false, "Enable debug logging on stderr")
	quiet := fs.Bool("quiet", false, "Suppress non-fatal stderr logging")
	logFormat := fs.String("log-format", "text", "Stderr log format: text|json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected positional argument(s): %s\n", strings.Join(fs.Args(), " "))
		return 1
	}

	logger := buildLogger(*verbose, *quiet, *logFormat)

	validCats := validCategorySet()
	var catList []string
	if strings.TrimSpace(*cats) != "" {
		for _, c := range strings.Split(*cats, ",") {
			t := strings.ToLower(strings.TrimSpace(c))
			if t == "" {
				continue
			}
			if !validCats[t] {
				fmt.Fprintf(os.Stderr, "invalid category %q (run `sys-defend list-checks` to see valid categories)\n", t)
				return 1
			}
			catList = append(catList, t)
		}
	}

	if *timeout <= 0 {
		*timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	logger.Debug("collecting host facts", "timeout", timeout.String())
	hf := facts.Collect(ctx)

	stateDir := *ledgerDir
	if stateDir == "" {
		stateDir = ledger.DefaultDir()
	}
	resolvedIntel := strings.TrimSpace(*intelPath)
	resolvedPubKey := strings.TrimSpace(*intelPubKey)
	if resolvedIntel == "" {
		defBundle := filepath.Join(stateDir, "intel_bundle.json")
		if _, err := os.Stat(defBundle); err == nil {
			resolvedIntel = defBundle
			if resolvedPubKey == "" {
				if kb, kerr := os.ReadFile(filepath.Join(stateDir, "intel_pubkey.txt")); kerr == nil {
					resolvedPubKey = strings.TrimSpace(string(kb))
				}
			}
		}
	}
	store := intel.LoadWithOptions(resolvedIntel, intel.LoadOptions{
		PubKeyHex:       resolvedPubKey,
		AllowUnverified: *allowUnverified,
		StatePath:       filepath.Join(stateDir, "intel_state.json"),
	})
	if store.Meta.Warning != "" && *intelPath != "" {
		logger.Warn("threat-intel notice", "warning", store.Meta.Warning)
	}

	sc := &engine.ScanContext{
		Options: engine.ScanOptions{
			Categories:           catList,
			VerifyID:             *verifyID,
			AllowRefresh:         *allowRefresh,
			ActiveProbe:          *activeProbe,
			IntelBundlePath:      *intelPath,
			IntelPubKey:          *intelPubKey,
			AllowUnverifiedIntel: *allowUnverified,
			YaraRulesPath:        *yaraRules,
			NmapEnabled:          *nmapEnabled,
			NmapTarget:           *nmapTarget,
			GeoIPPath:            *geoipPath,
			CryptoScopePath:      *cryptoPath,
			WorkspacePath:        *workspacePath,
			VTEnabled:            *vtEnable,
			VTAPIKey:             *vtAPIKey,
			LedgerDir:            *ledgerDir,
			NoLedger:             *noLedger,
			Workers:              *workers,
			Timeout:              *timeout,
		},
		Privilege: hf.Privilege,
		Facts:     hf,
		Intel:     store,
		Logger:    logger,
	}

	runner := engine.NewRunner(allChecks()...)
	rep := runner.Execute(ctx, hf.Host, sc, store.Meta)

	ledgerFailed := false
	if !*noLedger {
		ref, err := ledger.Append(*ledgerDir, rep)
		if err != nil {
			ledgerFailed = true
			rep.LedgerError = err.Error()
			fmt.Fprintf(os.Stderr, "error: failed to append to tamper-evident ledger: %v\n", err)
		} else {
			rep.Ledger = ref
		}
	}

	report.PrintCLIWithOptions(os.Stdout, rep, report.CLIOptions{OnlyIssues: *onlyIssues})

	if *outJSON != "" {
		if err := report.WriteJSON(*outJSON, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing JSON: %v\n", err)
			return 1
		}
		fmt.Printf("JSON report written: %s\n", *outJSON)
	}
	if *outHTML != "" {
		if err := applyHTMLPinGate(rep, *pinCode, *pinHash); err != nil {
			fmt.Fprintf(os.Stderr, "PIN config error: %v\n", err)
			return 1
		}
		if err := report.WriteHTML(*outHTML, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing HTML: %v\n", err)
			return 1
		}
		fmt.Printf("HTML report written: %s\n", *outHTML)
	}

	if ledgerFailed {
		return 1
	}

	// CI/CD Policy Gating (exit code 2 on policy violation)
	if *minScore > 0 && rep.HardeningIndex < *minScore {
		fmt.Fprintf(os.Stderr, "POLICY FAILED: Hardening Index %d < --min-score %d\n", rep.HardeningIndex, *minScore)
		return 2
	}
	if breached, reason := checkFailOnThreshold(rep, *failOn); breached {
		fmt.Fprintf(os.Stderr, "POLICY FAILED: %s\n", reason)
		return 2
	}
	return 0
}

func checkFailOnThreshold(rep *engine.ScanReport, failOn string) (bool, string) {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "", "none":
		return false, ""
	case "critical":
		if rep.Summary.Critical > 0 {
			return true, fmt.Sprintf("%d CRITICAL finding(s) detected (--fail-on=critical)", rep.Summary.Critical)
		}
	case "warning":
		if rep.Summary.Critical > 0 || rep.Summary.Warnings > 0 {
			return true, fmt.Sprintf("%d CRITICAL / %d WARNING finding(s) detected (--fail-on=warning)", rep.Summary.Critical, rep.Summary.Warnings)
		}
	case "suggestion":
		if rep.Summary.Critical > 0 || rep.Summary.Warnings > 0 || rep.Summary.Suggestions > 0 {
			return true, fmt.Sprintf("%d CRITICAL / %d WARNING / %d SUGGESTION finding(s) detected (--fail-on=suggestion)", rep.Summary.Critical, rep.Summary.Warnings, rep.Summary.Suggestions)
		}
	}
	return false, ""
}

func runLedger(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: sys-defend ledger verify [--dir path] [--pubkey hex]")
		return 1
	}
	fs := flag.NewFlagSet("ledger verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", "", "Ledger directory")
	pubKey := fs.String("pubkey", "", "Pinned Ed25519 public key (hex) to verify against")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	count, err := ledger.VerifyChainWithKey(*dir, *pubKey)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "LEDGER NOT FOUND: %v (run `sys-defend scan` first to initialize the ledger)\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "LEDGER TAMPER DETECTED: %v\n", err)
		return 1
	}
	fmt.Printf("LEDGER OK: Verified %d Ed25519+Merkle chained audit record(s).\n", count)
	return 0
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Output diff result as JSON")
	failOnReg := fs.Bool("fail-on-regression", false, "Exit code 2 if new findings, status regressions, or score drop detected")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: sys-defend diff [--json] [--fail-on-regression] <baseline.json> <current.json>")
		return 1
	}

	res, err := report.DiffFiles(fs.Arg(0), fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "diff error: %v\n", err)
		return 1
	}

	if *asJSON {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			return 1
		}
		fmt.Println(string(b))
	} else {
		fmt.Printf("Hardening Index Delta: %+d | Coverage Delta: %+.1f%%\n", res.ScoreDelta, res.CoverageDelta)
		fmt.Printf("New Findings (%d):\n", len(res.NewFindings))
		for _, f := range res.NewFindings {
			fmt.Printf("  + [%s] %s: %s\n", f.Status, f.ID, f.Title)
		}
		fmt.Printf("Regressed Findings (%d):\n", len(res.RegressedFindings))
		for _, f := range res.RegressedFindings {
			fmt.Printf("  ! [%s] %s: %s\n", f.Status, f.ID, f.Title)
		}
		fmt.Printf("Resolved Findings (%d):\n", len(res.FixedFindings))
		for _, f := range res.FixedFindings {
			fmt.Printf("  - [%s] %s: %s\n", f.Status, f.ID, f.Title)
		}
	}

	if *failOnReg && (len(res.NewFindings) > 0 || len(res.RegressedFindings) > 0 || res.ScoreDelta < 0) {
		return 2
	}
	return 0
}

func runDB(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: sys-defend db <init-sample|import> ...")
		return 1
	}

	switch args[0] {
	case "init-sample":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: sys-defend db init-sample <bundle.json>")
			return 1
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
			return 1
		}
		b := intel.Bundle{
			SchemaVersion: "1.1.0",
			Sequence:      1,
			KeyID:         "sample-local-key-1",
			GeneratedAt:   time.Now().UTC(),
			CVEs: []intel.CVERecord{
				{
					ID:           "CVE-2026-12518",
					Package:      "logi options+",
					Ecosystem:    "windows",
					FixedVersion: "2.7.0",
					Severity:     "CRITICAL",
					KEV:          true,
					Summary:      "Logi Options+ updater service Local Privilege Escalation to SYSTEM",
					CWE:          []string{"CWE-269"},
				},
			},
			BadSHA256: map[string]string{
				"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
			},
		}
		intel.SignBundle(&b, priv)
		raw, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal error: %v\n", err)
			return 1
		}
		if err := safeexec.AtomicWriteFile(args[1], raw, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write error: %v\n", err)
			return 1
		}
		fmt.Printf("Signed sample offline intel bundle written: %s\n", args[1])
		fmt.Printf("Pinned Ed25519 Public Key (--intel-pubkey): %s\n", hex.EncodeToString(pub))
		return 0

	case "import":
		fs := flag.NewFlagSet("db import", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		pubKey := fs.String("pubkey", "", "Pinned Ed25519 public key (hex) required to verify bundle")
		destDir := fs.String("dir", "", "Destination directory (default ~/.sys-defend)")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 1
		}
		if fs.NArg() != 1 || strings.TrimSpace(*pubKey) == "" {
			fmt.Fprintln(os.Stderr, "usage: sys-defend db import --pubkey <hex> [--dir path] <bundle.json>")
			return 1
		}
		srcPath := fs.Arg(0)
		targetDir := *destDir
		if targetDir == "" {
			targetDir = ledger.DefaultDir()
		}
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
			return 1
		}
		store := intel.LoadWithOptions(srcPath, intel.LoadOptions{
			PubKeyHex: *pubKey,
			StatePath: filepath.Join(targetDir, "intel_state.json"),
		})
		if !store.Meta.Loaded || !store.Meta.Verified {
			fmt.Fprintf(os.Stderr, "IMPORT REJECTED: %s\n", store.Meta.Warning)
			return 1
		}
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read error: %v\n", err)
			return 1
		}
		destPath := filepath.Join(targetDir, "intel_bundle.json")
		if err := safeexec.AtomicWriteFile(destPath, raw, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write error: %v\n", err)
			return 1
		}
		fmt.Printf("Verified offline intel bundle imported: %s (%d CVEs, %d KEVs, %d IOCs)\n",
			destPath, store.Meta.CVECount, store.Meta.KEVCount, store.Meta.IOCCount)
		return 0

	case "import-kev":
		fs := flag.NewFlagSet("db import-kev", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		destDir := fs.String("dir", "", "Destination directory (default ~/.sys-defend)")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 1
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: sys-defend db import-kev [--dir path] <cisa_kev_raw.json>")
			return 1
		}
		return runImportKEV(fs.Arg(0), *destDir)

	default:
		fmt.Fprintln(os.Stderr, "usage: sys-defend db <init-sample|import|import-kev> ...")
		return 1
	}
}

func runImportKEV(rawPath, destDir string) int {
	if destDir == "" {
		destDir = ledger.DefaultDir()
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(rawPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		return 1
	}
	var kev struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID             string   `json:"cveID"`
			VendorProject     string   `json:"vendorProject"`
			Product           string   `json:"product"`
			VulnerabilityName string   `json:"vulnerabilityName"`
			ShortDescription  string   `json:"shortDescription"`
			CWEs              []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &kev); err != nil || len(kev.Vulnerabilities) == 0 {
		fmt.Fprintf(os.Stderr, "invalid CISA KEV JSON: %v\n", err)
		return 1
	}

	genAt := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339, kev.DateReleased); err == nil {
		genAt = t.UTC()
	}

	cves := make([]intel.CVERecord, 0, len(kev.Vulnerabilities))
	for _, v := range kev.Vulnerabilities {
		cves = append(cves, intel.CVERecord{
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
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
			return 1
		}
		if err := safeexec.AtomicWriteFile(keyPath, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "key write error: %v\n", err)
			return 1
		}
	}

	b := intel.Bundle{
		SchemaVersion: "1.1.0",
		Sequence:      uint64(genAt.Unix()),
		KeyID:         "local-cisa-kev",
		GeneratedAt:   genAt,
		CVEs:          cves,
		BadSHA256: map[string]string{
			"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
		},
	}
	intel.SignBundle(&b, priv)

	outBytes, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal error: %v\n", err)
		return 1
	}
	bundlePath := filepath.Join(destDir, "intel_bundle.json")
	pubPath := filepath.Join(destDir, "intel_pubkey.txt")
	if err := safeexec.AtomicWriteFile(bundlePath, outBytes, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "bundle write error: %v\n", err)
		return 1
	}
	if err := safeexec.AtomicWriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "pubkey write error: %v\n", err)
		return 1
	}
	fmt.Printf("Signed CISA KEV bundle installed: %s (%d KEVs, catalog %s)\n", bundlePath, len(cves), kev.CatalogVersion)
	fmt.Printf("Pinned Ed25519 Public Key saved:  %s\n", pubPath)
	return 0
}

func applyHTMLPinGate(rep *engine.ScanReport, pin, precomputed string) error {
	if strings.TrimSpace(precomputed) != "" {
		parts := strings.SplitN(strings.TrimSpace(precomputed), ":", 2)
		if len(parts) != 2 || len(parts[1]) != 64 {
			return fmt.Errorf("--pin-hash must be formatted as <salt>:<64-hex-sha256>")
		}
		rep.PinSalt = parts[0]
		rep.PinHash = strings.ToLower(parts[1])
		return nil
	}
	p := strings.TrimSpace(pin)
	if p == "" {
		return nil
	}
	if len(p) != 6 {
		return fmt.Errorf("--pin must be exactly 6 numeric digits")
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return fmt.Errorf("--pin must contain digits 0-9 only")
		}
	}
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		return err
	}
	salt := hex.EncodeToString(saltBytes)
	sum := sha256.Sum256([]byte(salt + ":" + p))
	rep.PinSalt = salt
	rep.PinHash = hex.EncodeToString(sum[:])
	return nil
}

func runCryptoScope(args []string) int {
	fs := flag.NewFlagSet("cryptoscope", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	targetPath := fs.String("path", ".", "Directory to audit for weak crypto primitives, certs, and PQC readiness")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		*targetPath = fs.Arg(0)
	}
	return runScan([]string{"--categories=cryptoscope", "--cryptoscope-path=" + *targetPath, "--no-ledger"})
}

func runVT(args []string) int {
	fs := flag.NewFlagSet("vt", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	apiKey := fs.String("api-key", os.Getenv("VT_API_KEY"), "VirusTotal API key (defaults to VT_API_KEY env)")
	asJSON := fs.Bool("json", false, "Output VirusTotal verdict as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: sys-defend vt [--json] [--api-key KEY] <hash|file|ip|domain> <target>")
		return 1
	}
	client := virustotal.NewClient(*apiKey)
	if !client.Enabled() {
		fmt.Fprintln(os.Stderr, "VirusTotal API key required: set VT_API_KEY env var or pass --api-key")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var (
		verdict *virustotal.Verdict
		err     error
	)
	kind, target := strings.ToLower(fs.Arg(0)), fs.Arg(1)
	switch kind {
	case "hash":
		verdict, err = client.LookupHash(ctx, target)
	case "file":
		verdict, err = client.HashFileAndLookup(ctx, target)
	case "ip":
		verdict, err = client.LookupIP(ctx, target)
	case "domain":
		verdict, err = client.LookupDomain(ctx, target)
	default:
		fmt.Fprintf(os.Stderr, "unsupported vt lookup type %q (use hash|file|ip|domain)\n", kind)
		return 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "VirusTotal error: %v\n", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(verdict, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("VirusTotal [%s] %s | Found:%v | Malicious:%d Suspicious:%d Harmless:%d Undetected:%d | Reputation:%d\n",
			verdict.Type, verdict.Indicator, verdict.Found, verdict.Malicious, verdict.Suspicious, verdict.Harmless, verdict.Undetected, verdict.Reputation)
		if verdict.Label != "" {
			fmt.Printf("  Threat Label: %s\n", verdict.Label)
		}
		if verdict.Permalink != "" {
			fmt.Printf("  Permalink:    %s\n", verdict.Permalink)
		}
	}
	if verdict.Malicious > 0 {
		return 2
	}
	return 0
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8765", "Bind address for live dashboard")
	dataDir := fs.String("data-dir", ".", "Directory to store scan history")
	intelPath := fs.String("intel", "", "Path to signed offline threat-intel JSON bundle")
	ledgerDir := fs.String("ledger-dir", "", "Directory for Ed25519+Merkle audit chain")
	_ = fs.Parse(args)

	srv, err := server.New(server.Config{
		Addr:      *addr,
		DataDir:   *dataDir,
		IntelPath: *intelPath,
		LedgerDir: *ledgerDir,
		Checks:    allChecks(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "server init error: %v\n", err)
		os.Exit(1)
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

func runApp(args []string) {
	fs := flag.NewFlagSet("app", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8765", "Bind address for embedded dashboard server")
	dataDir := fs.String("data-dir", "", "Directory to store scan history & app profile (default ~/.sys-defend)")
	intelPath := fs.String("intel", "", "Path to signed offline threat-intel JSON bundle")
	ledgerDir := fs.String("ledger-dir", "", "Directory for Ed25519+Merkle audit chain")
	noBrowser := fs.Bool("no-browser", false, "Start app server without opening a window")
	_ = fs.Parse(args)

	err := app.Run(app.Options{
		Addr:      *addr,
		DataDir:   *dataDir,
		IntelPath: *intelPath,
		LedgerDir: *ledgerDir,
		NoBrowser: *noBrowser,
		ServerCfg: server.Config{
			Checks: allChecks(),
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "app error: %v\n", err)
		os.Exit(1)
	}
}
