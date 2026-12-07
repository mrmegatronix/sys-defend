# sys-defend

Cross-platform (Windows & Linux) Lynis-inspired single-binary (`CGO_ENABLED=0` Go) host security, PQC readiness, CVE/KEV, malware/IOC, and local AI Agent/MCP/Skill auditor.

## Modules
1. **Pending Updates** (`updates`) — `winget` / `apt` / `dnf` / reboot-required checks
2. **CVE & CISA KEV** (`cve`) — Offline signed threat-intel matching against installed inventory
3. **PQC Readiness** (`pqc`) — OpenSSH `mlkem768x25519-sha256`, OpenSSL PQC providers, weak X.509 certs, opt-in `--active-probe` TLS `X25519MLKEM768`
4. **Firewall Policy & Simulator** (`firewall`) — Windows Defender Firewall / `ufw` / `firewalld` / `nftables` + white-box socket reachability simulation
5. **Network Posture** (`network`) — Listening sockets -> PIDs, risky non-loopback ports, Linux `sysctl` checks
6. **Exploits & LPE Hardening** (`exploits`) — Windows/Linux privilege escalation preconditions & OS hardening
7. **Scoped Malware / IOC** (`malware`) — High-signal temp/staging SHA-256 IOC matching, deleted-on-disk binaries, optional `YARA-X` sidecar
8. **Local AI Agent, MCP & Skill Audit** (`ai-agent`) — `SKILL.md` hidden/bidi Unicode smuggling, prompt injection, unsafe exec, YAML frontmatter, and MCP config secret/pinning checks

## Cross-Cutting Features
- **CWE / OWASP / CIS / NIST** compliance tagging on findings
- **Ed25519 + Merkle-tree** tamper-evident audit ledger (`sys-defend ledger verify`)
- **Single-file offline dark-mode HTML report** (`--html`), versioned JSON (`--json`), and semantic baseline diffing (`diff`)

## Build & Usage
```bash
# Build Windows & Linux static binaries
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o dist/sys-defend-windows-amd64.exe ./cmd/sys-defend
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags="-s -w" -o dist/sys-defend-linux-amd64 ./cmd/sys-defend

# Run scan
./sys-defend scan --json report.json --html report.html
./sys-defend ledger verify
```
