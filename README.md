# sys-defend

Cross-platform (Windows & Linux) Lynis-inspired single-binary (`CGO_ENABLED=0` Go) host security, PQC readiness, CVE/KEV, malware/IOC, and local AI Agent/MCP/Skill auditor.

## Audit Modules
1. **Pending Updates** (`updates`) — `winget` / `apt-get` (with cache staleness check) / `dnf` (exit code 100) / reboot-required checks; opt-in `--allow-refresh`
2. **CVE & CISA KEV** (`cve`) — Offline pinned-key Ed25519 threat-intel matching with epoch/revision-aware version comparison & distro scoping (`dpkg`/`rpm`/`apk`/Windows)
3. **PQC Readiness** (`pqc`) — OpenSSH `mlkem768x25519-sha256`, OpenSSL `>= 3.5` / `oqsprovider`, multi-cert X.509 weak signature audit, opt-in `--active-probe` TLS `X25519MLKEM768`
4. **Firewall Policy** (`firewall`) — Windows Defender Firewall (+ GPO overrides) / `ufw` / `firewalld` / `nftables` / `iptables` with privilege-aware skip detection
5. **Network Posture** (`network`) — Listening sockets -> PIDs (`ss` + `/proc/net/tcp` fallback), risky non-loopback ports (DBs, RDP, Docker `2375`, K8s `6443`/`10250`, Ollama `11434`), Linux `sysctl` checks
6. **Exploits & LPE Hardening** (`exploits`) — Linux kernel/SSH (`sshd_config` + `sshd_config.d/*.conf`) & Windows UAC/LSA/SMBv1/Defender GPO/WDigest/unquoted service paths
7. **Scoped Malware / IOC** (`malware`) — TOCTOU-safe (`O_NOFOLLOW`) staging & running-process SHA-256 IOC matching, `/memfd:` fileless detection, `/etc/ld.so.preload`, opt-in `--yara-rules` (`yr`)
8. **Local AI Agent, MCP & Skill Audit** (`ai-agent`) — `SKILL.md`/`AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`.cursorrules` bidi & Unicode Tag smuggling, prompt injection, unsafe exec, redacted secret detection, and MCP version pinning/TLS checks
9. **Network, VPN & GeoIP Scanner** (`netscan`) — Opt-in **Nmap** XML port/service scanner (`--nmap`, `--nmap-target`), **WireGuard** config/PSK/AllowedIPs audit, **Tailscale** security scanner (`tailscale status --json`: Funnel, KeyExpiry, shared peers, Exit Nodes), and offline **GeoIP** CSV/JSON enrichment (`--geoip`)
10. **CryptoScope** (`cryptoscope`) — SSH private key permission/strength audit, X.509 expiration/key-size/signature audit, and weak cryptographic primitive (`MD5`/`SHA1`/`DES`/`RC4`/`ECB`/`TLS<1.2`) + PQC inventory scanner
11. **Process Security Scanner** (`procsec`) — Running process anomaly audit (`sys-defend procsec`): staging-directory execution (`/tmp`, `/dev/shm`, `AppData\Local\Temp`), kernel-thread/hidden-dotfile masquerading, LOLBin/reverse-shell/encoded cmdlines (with secret redaction), `LD_PRELOAD` injection, cryptominer/offensive tools, and opt-in VirusTotal binary hash lookup
12. **Lynis-Parity Hardening & Upgrades** (`hardening`) — Native checks for `SSH-7408`, Redis `DBS-1884/1886`, `AUTH-9230/9286/9328` (`/etc/login.defs`), `HOME-9304`, `NETW-3200` (kernel protocols), `BOOT-5122` (GRUB), `FILE-6310` (partitions), `BANN-7126/7130`, `PKGS-7346` (residual configs), `PRNT-2307` (CUPS), `HTTP-6640/6643` (Apache WAF/DoS), `HRDN-7222` (compilers), and security tooling (`fail2ban`, `auditd`, `aide`, `libpam-tmpdir`, `debsums`, `acct`); all suggestions surface in the dedicated **Upgrades** section in CLI and HTML reports

## VirusTotal v3 & PIN-Coded HTML Report Access
- **VirusTotal API v3:** Set `VT_API_KEY` env var (never commit keys) for standalone lookups (`sys-defend vt <hash|file|ip|domain> <target>`) or opt-in scan enrichment (`--vt-enable`; hashes only, never uploads files).
- **PIN-Coded HTML Login Screen:** Pass `--pin <6-digits>` or set `SYS_DEFEND_PIN` (or precomputed `--pin-hash <salt>:<sha256>`) to wrap `--html` output in a 6-cell segmented PIN gate (`pin-coded-access` standard). PINs are never committed or stored in plaintext.

## Prerequisites & Privileges
- **Build:** Go `1.25+` (`CGO_ENABLED=0`, zero external C dependencies).
- **Execution:** Runs unprivileged (`none`) for inventory, PQC, network, and AI skill audits. Run with `sudo` (Linux) or elevated Administrator (Windows) for complete host firewall (`ufw`/`nft`/`iptables`) and privileged process inspection; unprivileged firewall checks report `SKIPPED_PRIVILEGE` instead of false criticals.

## Build & Quick Start
```bash
# Build static binaries (Linux & Windows amd64/arm64)
make build-all

# Run unit & race tests
make test

# Run scan with JSON + 1080p dark-mode HTML report (written atomically mode 0600)
./dist/sys-defend-linux-amd64 scan --json report.json --html report.html

# Verify Ed25519 + Merkle audit ledger (default ~/.sys-defend)
./dist/sys-defend-linux-amd64 ledger verify
```

## CLI Reference & Exit Codes
| Command | Purpose |
| :--- | :--- |
| `scan [flags]` | Run full or filtered posture audit |
| `verify <check-id> [flags]` | Re-run a single check ID (`--no-ledger` default) |
| `list-checks` | List all audit modules and privilege requirements |
| `ledger verify [--dir p] [--pubkey h]` | Verify Ed25519 signatures, key continuity, and Merkle/entry hash chain |
| `diff [--json] [--fail-on-regression] <base.json> <curr.json>` | Compare two JSON reports (new, regressed, resolved findings) |
| `db init-sample <bundle.json>` | Generate a signed sample offline intel bundle and print its Ed25519 public key |
| `db import --pubkey <hex> <bundle.json>` | Verify signature + anti-rollback and install into `~/.sys-defend/intel_bundle.json` |
| `version` | Print binary version, schema, commit, and build date |

- **Exit Codes:** `0` = pass, `1` = CLI/runtime/ledger error, `2` = CI policy threshold breached (`--fail-on`, `--min-score`, or `diff --fail-on-regression`).

## Offline Threat-Intel Verification & Key Pinning
Threat-intel bundles require an out-of-band pinned Ed25519 public key (`--intel-pubkey <hex>`); self-asserted keys inside untrusted JSON bundles are rejected by default (fail-closed):
```bash
./sys-defend db init-sample sample.json
./sys-defend db import --pubkey <HEX_PUBKEY> sample.json
./sys-defend scan --intel ~/.sys-defend/intel_bundle.json --intel-pubkey <HEX_PUBKEY>
```

## Scoring Model
- Each module starts at `100` and deducts finding penalties (clamped `>= 0`).
- **Hardening Index** is the average of active module scores, capped at `75` if any unresolved `CRITICAL` finding is present.
- **Audit Coverage %** reflects executed vs. total applicable checks.
