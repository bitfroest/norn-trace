# Changelog

## [0.1.0] - 2026-12-16

First release.

### Added
- Core engine (`norn-core`): Intune diagnostics ZIP, MDMDiagReport folders,
  nested ZIP/CAB (MSZIP, LZX; sequential reader, each folder decoded once),
  CMTrace/IME/PSADT v3+v4/ConfigMgr logs, plain and MSI verbose logs,
  ReportingEvents, `.evtx`, `.reg`, `dsregcmd /status`, command outputs,
  `results.xml` inventory, "No Results" entries as gaps.
- One UTC timeline with time-zone inference, time-jump and future-timestamp
  detection; flows per Win32/WinGet app and per script/remediation with
  GUID → name mapping; clusters of repeated errors.
- 46 YAML rules (embedded, extendable with `--rules DIR`), each tested.
- Error-code database: 3017 entries / 2941 distinct codes from 14 documented
  sources, plus generic HRESULT decomposition.
- Stable masking of personal data, on by default.
- Reports: standalone HTML (light/dark, severity filter, search), Markdown,
  JSON.
- CLI `norn-trace` with `analyze`, `codes`, `rules`, `self-update`, `version`
  and drag & drop mode.
- Window `norn-trace-app` (Tauri 2): drag & drop, findings, flows, timeline,
  sources & gaps, CMTrace-style log viewer with virtual scrolling, code
  tooltips, search/filters, jump to evidence, masking toggle, export, update.
- Self-update from GitHub releases with SHA256SUMS verification.

### Known gaps
- ETL files are decoded only on Windows with `--etl` via `tracerpt.exe`
  (experimental); elsewhere they are reported as a gap.
- Quantum-compressed CABs are not supported (reported as a gap).
- No unit test with a synthetic `.evtx` file yet; the evtx path is exercised
  only by real diagnostics packages.
- Self-update verifies the SHA-256 checksum but there is no code signature.
- The log viewer shows the lines kept by the analysis (all IME/PSADT lines,
  MSI key lines, warnings/errors of other sources); `--full` exists in the CLI
  but not yet as a window option.
- Time-zone inference needs at least one log with an explicit offset; without
  one, times are shown as UTC and flagged.
