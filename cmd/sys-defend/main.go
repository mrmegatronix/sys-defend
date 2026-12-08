package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/checks/aiagent"
	"github.com/mrmegatronix/sys-defend/internal/checks/cve"
	"github.com/mrmegatronix/sys-defend/internal/checks/exploits"
	"github.com/mrmegatronix/sys-defend/internal/checks/firewall"
	"github.com/mrmegatronix/sys-defend/internal/checks/malware"
	"github.com/mrmegatronix/sys-defend/internal/checks/network"
	"github.com/mrmegatronix/sys-defend/internal/checks/pqc"
	proccheck "github.com/mrmegatronix/sys-defend/internal/checks/processes"
	"github.com/mrmegatronix/sys-defend/internal/checks/software"
	storagecheck "github.com/mrmegatronix/sys-defend/internal/checks/storage"
	"github.com/mrmegatronix/sys-defend/internal/checks/updates"
	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
	"github.com/mrmegatronix/sys-defend/internal/intel"
	"github.com/mrmegatronix/sys-defend/internal/ledger"
	"github.com/mrmegatronix/sys-defend/internal/report"
	"github.com/mrmegatronix/sys-defend/internal/server"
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
		exploits.New(),
		malware.New(),
		proccheck.New(),
		aiagent.New(),
	}
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	case "verify":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: sys-defend verify <check-id>")
			os.Exit(1)
		}
		runScan([]string{"--verify", os.Args[2], "--no-ledger"})
	case "list-checks":
		for _, c := range allChecks() {
			fmt.Printf("%-10s %-10s %-10s %s\n", c.ID(), c.Category(), c.RequiredPrivilege(), c.Name())
		}
	case "ledger":
		runLedger(os.Args[2:])
	case "diff":
		runDiff(os.Args[2:])
	case "db":
		runDB(os.Args[2:])
	case "version":
		fmt.Printf("sys-defend v%s (schema %s)\n", engine.ToolVersion, engine.SchemaVersion)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("sys-defend — Cross-Platform System Security & AI Skill Scanner")
	fmt.Println("Commands:")
	fmt.Println("  scan [--categories c1,c2] [--intel bundle.json] [--json out.json] [--html out.html] [--active-probe] [--no-ledger]")
	fmt.Println("  serve [--addr 127.0.0.1:8765] [--data-dir path] [--intel bundle.json] [--ledger-dir path]")
	fmt.Println("  verify <check-id>")
	fmt.Println("  list-checks")
	fmt.Println("  ledger verify [--dir path]")
	fmt.Println("  diff <baseline.json> <current.json>")
	fmt.Println("  db init-sample <bundle.json>")
	fmt.Println("  version")
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	cats := fs.String("categories", "", "Comma-separated categories (updates,cve,pqc,firewall,network,exploits,malware,ai-agent)")
	verifyID := fs.String("verify", "", "Run only a single check ID")
	intelPath := fs.String("intel", "", "Path to signed offline threat-intel JSON bundle")
	outJSON := fs.String("json", "", "Write versioned JSON report to path")
	outHTML := fs.String("html", "", "Write single-file HTML report to path")
	ledgerDir := fs.String("ledger-dir", "", "Directory for Ed25519+Merkle audit chain")
	noLedger := fs.Bool("no-ledger", false, "Skip appending scan to tamper-evident ledger")
	activeProbe := fs.Bool("active-probe", false, "Enable opt-in localhost TLS PQC probing")
	allowRefresh := fs.Bool("allow-refresh", false, "Allow package cache refresh")
	_ = fs.Parse(args)

	var catList []string
	if strings.TrimSpace(*cats) != "" {
		for _, c := range strings.Split(*cats, ",") {
			if t := strings.TrimSpace(c); t != "" {
				catList = append(catList, t)
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	hf := facts.Collect(ctx)
	store := intel.Load(*intelPath)

	sc := &engine.ScanContext{
		Options: engine.ScanOptions{
			Categories:      catList,
			VerifyID:        *verifyID,
			AllowRefresh:    *allowRefresh,
			ActiveProbe:     *activeProbe,
			IntelBundlePath: *intelPath,
			LedgerDir:       *ledgerDir,
			NoLedger:        *noLedger,
		},
		Privilege: hf.Privilege,
		Facts:     hf,
		Intel:     store,
	}

	runner := engine.NewRunner(allChecks()...)
	rep := runner.Execute(ctx, hf.Host, sc, store.Meta)

	if !*noLedger {
		if ref, err := ledger.Append(*ledgerDir, rep); err == nil {
			rep.Ledger = ref
		}
	}

	report.PrintCLI(os.Stdout, rep)

	if *outJSON != "" {
		if err := report.WriteJSON(*outJSON, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing JSON: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("JSON report written: %s\n", *outJSON)
	}
	if *outHTML != "" {
		if err := report.WriteHTML(*outHTML, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing HTML: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("HTML report written: %s\n", *outHTML)
	}
}

func runLedger(args []string) {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: sys-defend ledger verify [--dir path]")
		os.Exit(1)
	}
	fs := flag.NewFlagSet("ledger verify", flag.ExitOnError)
	dir := fs.String("dir", "", "Ledger directory")
	_ = fs.Parse(args[1:])

	count, err := ledger.VerifyChain(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "LEDGER TAMPER DETECTED: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("LEDGER OK: Verified %d Ed25519+Merkle chained audit record(s).\n", count)
}

func runDiff(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sys-defend diff <baseline.json> <current.json>")
		os.Exit(1)
	}
	res, err := report.DiffFiles(args[0], args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "diff error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Hardening Index Delta: %+d | Coverage Delta: %+.1f%%\n", res.ScoreDelta, res.CoverageDelta)
	fmt.Printf("New Findings (%d):\n", len(res.NewFindings))
	for _, f := range res.NewFindings {
		fmt.Printf("  + [%s] %s: %s\n", f.Status, f.ID, f.Title)
	}
	fmt.Printf("Resolved Findings (%d):\n", len(res.FixedFindings))
	for _, f := range res.FixedFindings {
		fmt.Printf("  - [%s] %s: %s\n", f.Status, f.ID, f.Title)
	}
}

func runDB(args []string) {
	if len(args) < 2 || args[0] != "init-sample" {
		fmt.Fprintln(os.Stderr, "usage: sys-defend db init-sample <bundle.json>")
		os.Exit(1)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
		os.Exit(1)
	}
	b := intel.Bundle{
		SchemaVersion: "1.0.0",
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
		PublicKey: hex.EncodeToString(pub),
	}
	payload, _ := json.Marshal(b)
	b.Signature = hex.EncodeToString(ed25519.Sign(priv, payload))
	raw, _ := json.MarshalIndent(b, "", "  ")
	if err := os.WriteFile(args[1], raw, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Signed sample offline intel bundle written: %s\n", args[1])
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
