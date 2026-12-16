# norn-trace

Offline log analyzer for Microsoft Intune and Windows endpoint management.
Drop an Intune **"Collect diagnostics"** ZIP (or an MDMDiagReport folder, or single
logs) onto it and get a findings page: blockers first, then app/script flows, one
merged timeline and an honest list of what was missing ("Lücke" = gap).

Reports and UI texts are German (the tool is built for a German-speaking ops team);
code, rules format and this README are English.

- **Window** (Windows): drag a ZIP onto the window or the exe, browse findings,
  flows, timeline, sources & gaps and a CMTrace-style log viewer (virtual
  scrolling for millions of lines, error-code tooltips, full-text search, jump
  from a finding to its evidence line). Export to HTML / Markdown / JSON.
- **CLI** (Windows, Linux): `norn-trace analyze …` writes standalone HTML
  (no CDN, light/dark, severity filter), Markdown (ticket text) and JSON.
- **Nothing leaves the machine.** The only network access is the explicit
  self-update against GitHub releases.
- **Masking on by default:** UPNs, SIDs, user paths, DOMAIN\user, serials,
  host/tenant names (incl. values from `dsregcmd /status`) and context-sensitive
  GUIDs are replaced by stable placeholders (`<upn-1>` is always the same user).

## Download

Releases: <https://github.com/bitfroest/norn-trace/releases>

| File | What |
|---|---|
| `norn-trace-x86_64-pc-windows-msvc.exe` | Windows window (portable, needs WebView2, preinstalled on Windows 10/11) |
| `norn-trace-cli-x86_64-pc-windows-msvc.exe` | Windows console tool (drag & drop onto the exe works too) |
| `norn-trace-x86_64-unknown-linux-gnu` | Linux console tool |
| `SHA256SUMS` | checksums, verified by `self-update` |

Two Windows executables on purpose: a GUI-subsystem exe cannot write to the
console it was started from, and a console exe flashes a console window when
double-clicked. The window is for people, the CLI for scripts and tickets.

## CLI

```text
norn-trace <zip|folder|file>                 # drag & drop mode: report next to the input
norn-trace analyze <zip|dir|file...> [--out DIR] [--format html,md,json]
                   [--no-mask] [--last-run] [--rules DIR] [--tz +01:00] [--etl] [--full]
norn-trace codes <0x87D1041C | -2016345060 | 1603>
norn-trace rules [--rules DIR]               # self-test built-in (and extra) rules
norn-trace self-update [--check]
norn-trace version
```

- Drag & drop mode writes `<name>.norn-trace.html/.md/.json` next to the input
  and keeps the console open when started by double-click / drop. Without any
  argument it prints a short how-to.
- Exit code `1` if blockers were found, `2` on usage errors.
- `--last-run`: only events since the last IME agent start (else last 24 h).
- `--full`: keep every line of every text log (default: all IME/PSADT lines,
  MSI key lines plus the lines before each `Return value 3`, warnings/errors of
  everything else).
- `--etl` (Windows only, experimental): decode `.etl` via `tracerpt.exe`.
  Otherwise ETL files are listed as a gap.

## What it reads

| Input | Notes |
|---|---|
| Intune diagnostics ZIP | `(NN) FoldersFiles/Events/RegistryKey/Command …`, `results.xml` as inventory, `(NN) No Results - Error [0x…]` entries become gaps with the decoded code. Tolerates ZIPs whose local/central headers disagree on the UTF-8 flag. |
| Nested archives | ZIP and CAB (MSZIP, LZX; e.g. `mdmlogs-*.cab`, `MpSupportFiles.cab`), up to 4 levels. Quantum CABs and anything unreadable become a gap with the reason. |
| CMTrace logs | IME (`IntuneManagementExtension`, `AppWorkload`, `AgentExecutor`, `AppActionProcessor`, `HealthScripts`), ConfigMgr-style, PSADT v3/v4 (each with its own time-zone convention). Rotated files are merged. |
| Plain logs | ISO / US / German timestamps, MSI verbose logs (midnight rollover), Windows Update `ReportingEvents.log`. |
| `.evtx` | via the `evtx` crate; DeviceManagement-Enterprise-Diagnostics-Provider, ModernDeployment, AAD, MsiInstaller, User Device Registration, Provisioning, Shell-Core in full; System/Application boot markers and level 1–3. |
| `.reg`, `dsregcmd /status`, command outputs | registry exports (IME `Win32Apps` enforcement state with error codes), join/PRT/MDM state. |

## Timeline and flows

All sources are put on one UTC timeline. The device offset is taken from logs
that state it (PSADT, ConfigMgr bias, `+0100` suffixes); otherwise times are
marked "ohne Zeitzonenbezug" and a gap is reported. Backward jumps of more than
90 minutes inside one log are reported as time jumps (files that are not
chronological at all are skipped). Future timestamps are flagged.

Flows are grouped per Win32/WinGet app (policy → download → hash → install →
exit code → mapping → detection) and per script/remediation (detection →
remediation → post-detection), with GUIDs mapped to names from the IME policy
payloads. PSADT logs are linked to their app via the IMECache path.

## Rules

46 YAML rules (21 blocker, 14 warning, 7 context, 4 noise) are embedded;
`--rules DIR` adds or replaces rules (same `id`). Each rule has a severity with
a reason, title, cause, fix and references. Line rules carry their own test
lines; detector rules (reboot pending after 3010, reboot during install, not
detected after success, time jump, dsregcmd not joined / no PRT / no MDM) are
covered by unit tests. See [docs/RULES.md](docs/RULES.md).

## Error codes

`crates/norn-core/data/error-codes.yaml`: 3017 entries / 2941 distinct codes
from 14 Microsoft and PSADT documentation pages (each entry names its source;
see THIRD_PARTY_NOTICES). Unknown HRESULTs are decomposed (severity, facility,
code; Win32 ⇄ `0x8007xxxx`). Rebuild with `tools/gen_codes.py`.

## Self-update

`norn-trace self-update` (and the Update button in the window) asks
`api.github.com/repos/bitfroest/norn-trace/releases/latest`, downloads the asset
for the running binary and `SHA256SUMS`, verifies the checksum and replaces the
running executable. While the repository is private it reports
"kein öffentliches Release erreichbar"; a token can be supplied via
`NORN_TRACE_GITHUB_TOKEN`. There is no code signature yet, only the checksum.

## Building

```sh
cargo test --workspace                 # core + CLI
cargo build --release -p norn-cli      # target/release/norn-trace
# window (own workspace; needs WebView2 on Windows or webkit2gtk-4.1 on Linux)
cargo build --release --manifest-path crates/norn-app/Cargo.toml
```

`scripts/check.sh` runs fmt, clippy (`-D warnings`), tests, the Linux build and
a Windows cross build (`cargo xwin`). The window frontend is plain
HTML/CSS/JS in `crates/norn-app/ui/` (no npm, no build step).

Layout: `crates/norn-core` (engine, no GUI), `crates/norn-cli` (console),
`crates/norn-app` (Tauri 2 window).

## Privacy

Test fixtures are synthetic. Masking is on by default in every output and in the
window; `--no-mask` / the toggle turn it off for the current report only.

## License

MIT © Bitfröst. Third-party notices: [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
