# Changelog

## [0.2.0] - 2026-12-16

### Added
- Native ETL reader in `norn-core` (no Windows API, all platforms): buffers,
  logfile header, QPC / system-time / CPU-cycle clocks converted to UTC,
  provider GUID, event ID, level, opcode, task, keyword, PID/TID.
- Payload decoding: TraceLogging completely (self-describing metadata);
  manifest events via schemas embedded in merged traces (pooled across all
  files of a package) or via templates generated from public manifest data
  (`tools/gen_etw_templates.py`); otherwise provider, ID, level and raw fields.
  WPP events are counted and reported as a gap (provider, time range, count).
- ETL events go into timeline, log view and rules; "Quellen & Lücken" shows
  per ETL file: dekodiert / teilweise / WPP-Lücke / leer.
- 9 ETL rules: WU install/scan/download failures, failed WU calls, USO errors,
  Autopilot errors, MDM errors, failed CSP commands, events lost while tracing.
- End-to-end pipeline: every archive level is unpacked into a private temporary
  working folder that is removed after the run; `--keep-extracted DIR` keeps it.
- Window: new main view "Explorer" (folder tree incl. resolved archives with
  finding badges and gap markers, virtual-scrolling reader with highlighted
  finding rows, jump bar and search, detail pane with finding, rule and code
  explanation); evidence links of findings open the Explorer at the line.
- Window option "Alle Zeilen" (same as `--full`).

### Changed
- ETL decoding is on by default; `--no-etl` turns it off. `tracerpt.exe` is
  only a fallback on Windows. `--etl` is accepted and does nothing.
- GitHub Actions bumped to Node-24 versions (checkout v7, upload-artifact v7,
  download-artifact v8).

### Known gaps
- WPP events cannot be decoded (need private TMF/PDB); reported as gap.
- Compressed ETL buffers are not supported (reported as gap).
- Value maps of embedded schemas are not resolved (numbers shown).
- Manifest events of providers without public manifest data show raw fields.
- A temporary working folder left behind by a crash is not cleaned up later.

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
  (experimental); elsewhere they are reported as a gap. (Fixed in 0.2.0.)
- Quantum-compressed CABs are not supported (reported as a gap).
- No unit test with a synthetic `.evtx` file yet; the evtx path is exercised
  only by real diagnostics packages.
- Self-update verifies the SHA-256 checksum but there is no code signature.
- The log viewer shows the lines kept by the analysis (all IME/PSADT lines,
  MSI key lines, warnings/errors of other sources); `--full` exists in the CLI
  but not yet as a window option. (Fixed in 0.2.0.)
- Time-zone inference needs at least one log with an explicit offset; without
  one, times are shown as UTC and flagged.
