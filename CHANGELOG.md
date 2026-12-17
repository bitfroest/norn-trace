# Changelog

## [0.5.2] - 2026-12-17

### Added
- **Source of every message** (issue #2): findings, evidence lines and
  repeated errors name where they come from, so it is clear at a glance
  whether a message belongs to the problem at hand or opens a side issue.
  - Core: new `SourceRef` (`label`, `name`, `path`, `kind`, `channel`,
    `provider`, `unit`, `lines`, `count`, `first`, `last`). `Finding.sources`
    groups all hits of a finding by file (evtx: also channel and provider;
    ETL: also provider), most hits first; `Evidence.source` describes one
    line. Events keep the evtx channel (`Event.channel`).
  - Window: badges next to the finding title (first three, "+N more"),
    a "Source(s)" entry with full paths under Details, badges on evidence
    lines, repeated errors and in the Logs detail; tooltips with the full
    path in the ZIP, line/record/event numbers and period. New copy button
    per finding (title, rule, period, sources, codes; values as shown). The
    rule links under Details are now called "References".
  - HTML report: source badges with tooltip; Markdown: `Source(s):` line per
    finding and `[file:line]` before evidence lines; JSON: `sources` and
    `source`; CLI console summary: `source:` line per blocker.
  - `gen-sample` adds an MSI log in a user's temp folder and an
    AgentExecutor log in a folder named after the tenant ID, both with the
    exit code 1603 of the IME log (one finding, three sources).
- Masking closes path and source leaks found in review: values found
  anywhere (users, hosts, shares, accounts, companies, mail domains) are
  masked as words everywhere incl. folder and file names; profile names
  with blanks or underscores, `OneDrive - <company>`, home shares and
  `homes`/`Documents and Settings`, host-like and DNS-like folder names,
  the device in `DiagLogs-<device>-<timestamp>.zip` (also in the report file
  names), identity-bearing file names, logical source names (clusters,
  timeline, Logs view), the Explorer tree and file view; UNC paths after
  `word:`/`>` and JSON-escaped; `user@x.example.log` keeps its extension;
  `inputs` only the file name; unseen values get a salted hash; Markdown
  escapes HTML in source labels; the window's fold keys no longer contain
  source names.
- Tests: end-to-end test over the gen-sample package (sources unmasked and
  masked, Markdown and HTML), snapshot of the source fields of the masked
  JSON report (`crates/norn-core/src/snapshots/report_sources_masked.json`,
  `NORN_UPDATE_SNAPSHOTS=1` rewrites it), evtx/ETL labels, path masking.

### Changed
- Masking of file paths (`Masker::mask_path`, used for sources, evidence,
  inputs, archives, the Logs and Event Logs views and `events --json`):
  besides the normal masking every GUID in a folder name, the user of a
  profile folder (`C:\Users\<name>`, `C:/Users/<name>`, `Users/<name>`,
  `/home/<name>`, the `Users_<name>_…` folders of MDM packages) is masked;
  the file name stays readable.
- Masking in general: UNC paths (`\\server\share`) get `<host-n>` and
  `<share-n>`; `C:/Users/<name>` with forward slashes is masked like
  `C:\Users\<name>`.

## [0.5.1] - 2026-12-17

### Changed
- Coordinates bar with Mask on: the shown values stay masked (safe for
  screenshots), but the copy buttons and "copy all" now copy the real values
  ("copied (real value)" feedback). They come from a separate window command
  and are not part of the masked report. A "reveal" toggle shows the real
  values in the bar only, until it is closed again (not stored). Reports and
  exports with Mask on stay fully masked. Badge and tooltips explain this.

### Fixed
- Build from the msinfo32 summary no longer repeats the build number
  ("10.0.26100 Build 26100" is now "10.0.26100"); the registry form
  ("26100.2605 (24H2)") still wins when the package has it.

## [0.5.0] - 2026-12-17

### Added
- **Coordinates bar** below the toolbar once a package is loaded: host name,
  OS, build, user (UPN), tenant, Entra device ID, Intune device ID, period
  (first/last event, UTC) and package name; "more" adds FQDN, model, join
  type and tenant ID. Click a value or its copy icon to copy it ("copied"
  feedback); "copy all" copies every coordinate as a text block. Values
  follow the Mask switch.
- New core module `norn_core::coords`: picks each coordinate from the best
  source (`dsregcmd /status`; msinfo32 system summary, English and German;
  enrollment registry: UPN of the Intune enrollment, `EntDMID`, tenant ID;
  `Windows NT\CurrentVersion` and `ComputerName` exports; the `Computer`
  field of the event logs). Missing values are left out. Identifying values
  feed the masker, so they are masked everywhere in the report.
- Reports: the coordinates are at the top of the HTML and Markdown reports
  and in the JSON (`coords`, each with `source`).
- `gen-sample` writes a synthetic `dsregcmd /status`, msinfo32 summary and
  enrollment export (contoso.example); end-to-end test for the coordinates
  and their masking.

### Changed
- Overview (formerly "Findings") grouped by severity: Errors and Failed flows
  first, then Warnings (open); Repeated errors, Gaps, Info and Noise folded.
  Count badges on every group, empty groups hidden. Clicking a failed flow
  opens it in the Flows tab.
- Finding cards fold: title line first; cause and fix when opened; evidence
  and details (rule, period, codes, links) in their own folds.
- Flows tab: "Failed" (open) and "Succeeded / other" (folded) instead of the
  "failed only" checkbox. Sources & gaps: every block is a fold with a count.
- "Expand all / Collapse all" on Overview, Flows and Sources & gaps; open and
  closed states are remembered (localStorage).
- Toolbar: "All lines", "Check for updates" and the theme switch moved into
  the "⋯" menu.

## [0.4.0] - 2026-12-17

### Added
- **Event Logs** tab in the window: every record of every `.evtx` file of the
  package in one table (not only the records the analysis keeps). Filters:
  level (critical/error/warning/information/verbose, with counts), provider
  (substring, suggestions with record counts), event IDs (`4624, 1000-1010,
  !7036`), time range (UTC) and full text; click a column header to sort,
  click again to reverse. Critical/error rows are red, warnings amber. A row
  opens its full record; "open in Explorer" jumps to it in the file reader.
- `norn-trace events <input>`: the same list on the command line
  (`--level`, `--provider`, `--id`, `--from`, `--to`, `--grep`, `--sort`,
  `--desc`, `--limit`, `--json`).
- Progress bar below the toolbar while a package loads (unpacking, parsing,
  timeline, rules), fed by a new progress callback of the analysis
  (`norn_core::progress`).
- Explorer columns are resizable: drag the splitters between tree, reader
  and detail pane; the widths are remembered, double-click resets them.
- `norn-trace gen-sample [--size-mb 600] [--out FILE]`: writes a synthetic
  diagnostics package (CMTrace logs with known findings, an ETL trace with
  value-map and bit-map fields, large binary members) for load tests. It
  contains no real data.
- End-to-end test: enum and flag fields render as `Name (raw)` and
  `A|B (0x..)` in the Explorer (TPM event 1026, AAD event 1014).

### Changed
- Window, CLI, reports and the built-in rule texts are now English
  (`README.de.md` keeps a German README).

## [0.3.2] - 2026-12-17

### Changed
- New app icon: three threads (the norns) join into a timeline. Master in
  `docs/icon.svg` / `docs/icon-1024.png`; `tools/make_icon.py` renders the
  app icons from it (ICO with 16 to 256 px).

## [0.3.1] - 2026-12-16

### Added
- Built-in ETW value map table (`crates/norn-core/data/etw-maps.tsv`):
  value maps and bit maps of the providers norn-trace decodes with built-in
  templates plus Windows Update, USO, Autopilot/Provisioning,
  DeviceManagement-Enterprise-Diagnostics, CSP/ConfigManager and AAD, and the
  map name of each event field. Generated with TDH on GitHub Windows runners
  (`examples/etw_map_dump.rs`, workflow `etw-maps.yml`,
  `tools/merge_etw_maps.py`). Linux and macOS now resolve these maps too, and
  fields of template-decoded events get their value names.
  `NORN_TRACE_NO_BUNDLED_MAPS=1` switches the table off.
- Map resolution order: embedded in the trace > installed on this Windows
  machine (TDH) > built-in table.

### Fixed
- Value maps are resolved per bundle/analysis (cache in the bundle's schema
  pool). Before, the per-process live cache could hand a map embedded in one
  bundle to another bundle analysed later in the same window.

## [0.3.0] - 2026-12-16

### Added
- ETW value maps: enum and flag fields of manifest events are shown as
  `Name (raw)` and bit maps as `A|B (0x..)`. Sources, in this order: maps
  embedded in merged traces (`EVENT_MAP_INFO`, "EventMetadata" class 33),
  then on Windows the manifest of the provider installed on the machine
  (TDH `TdhGetEventMapInformation`). Rules match the name form and the raw
  value. `NORN_TRACE_NO_LIVE_TDH=1` switches the Windows lookup off.
- On Windows, manifest events without embedded schema are decoded with the
  installed provider manifest (TDH `TdhGetManifestEventInformation`) before the
  built-in templates; a live schema that does not fit the payload gives way to
  the template. New decoding kind "manifest-live".
- `examples/explorer_load.rs` (timing and memory of a window-style load) and
  value-map counters in `examples/etl_stats.rs`.

### Changed
- Archives are unpacked in memory and the parsers work on the bytes (`.evtx`
  via `Read + Seek` over the buffer, no copy). No temporary working folder
  any more: the CLI keeps no member contents at all; the window keeps them for
  the Explorer in memory up to 512 MB (`NORN_TRACE_MEM_LIMIT_MB`, one file at
  most a quarter), larger ones in a spill folder removed with the analysis.
- `--keep-extracted DIR` writes every member explicitly to `DIR`.
- Spill folders left behind by a crashed run (marker file, older than one day,
  process gone) are removed by the next run.
- CI runs the tests on Windows as well (incl. the TDH tests).

### Known gaps
- No bundled value-map table: no public manifest dump with value maps under a
  usable license was found (see THIRD_PARTY_NOTICES). Off Windows, fields of
  events decoded with a built-in template stay numeric (closed in 0.3.1).
- WPP events and compressed ETL buffers: unchanged (gap).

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
- Value maps of embedded schemas are not resolved (numbers shown). (Fixed in
  0.3.0.)
- Manifest events of providers without public manifest data show raw fields.
- A temporary working folder left behind by a crash is not cleaned up later.
  (Fixed in 0.3.0.)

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
