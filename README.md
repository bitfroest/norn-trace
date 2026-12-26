# norn-trace

Deutsche Fassung: [README.de.md](README.de.md)

Offline log analyzer for Microsoft Intune and Windows endpoint management.
Drop an Intune **"Collect diagnostics"** ZIP (or an MDMDiagReport folder, or single
logs) onto it and get a findings page: blockers first, then app/script flows, one
merged timeline and an honest list of what was missing (gaps).

Since 0.4.0 the window and the CLI are in English.

- **Window** (Windows): drag a ZIP onto the window or the exe, browse findings,
  flows, timeline, sources & gaps and a CMTrace-style log viewer (virtual
  scrolling for millions of lines, error-code tooltips, full-text search, jump
  from a finding to its evidence line) and an **Explorer**: the real folder
  tree of the package (archives resolved, finding badges, gap markers), a
  reader for every file (ETL/EVTX as decoded rows, findings highlighted, jump
  bar, search) and a detail pane with rule and code explanation.
  Export to HTML / Markdown / JSON.
- **New in 0.6.0: search everything, read more ETL.**
  - **Search all files** (Explorer, field "Search all files…", Enter; CLI
    `norn-trace search <package> <term>`): text logs, `.reg`, XML/HTML/JSON,
    decoded evtx records and ETL events, plus raw ASCII and UTF-16 strings in
    binary files. Hits list file, line/record/event number (or byte offset)
    and context; a click opens the file at the hit. A GUID is found in every
    spelling: with or without braces, `{{…}}`, URL-encoded `%7B…%7D`,
    without dashes and in the Windows Installer packed form of the registry
    (`Installer\Products\<packed>`), case-insensitive. Example: search an MSI
    ProductCode and see at once which app, policy and log it belongs to.
  - **ETL:** rotated trace files (`CloudExperienceHostOobe.etl.001` … `.005`)
    are read. A new built-in schema table (`data/etw-schemas.tsv`, about 8,200
    events of 48 providers, generated with TDH on Windows runners) decodes
    manifest events with field names, event names and value maps, e.g.
    Shell-Core, DeviceManagement-Enterprise-Diagnostics, ModernDeployment and
    ConfigManager2 events that were raw fields before.
  - **`norn-trace etw-dump`** (Windows): writes the schemas and value maps of
    the providers installed on that machine to a table; `analyze
    --etw-schemas FILE` (or `NORN_TRACE_ETW_SCHEMAS`) uses it on any platform.
    `--from <package>` adds every manifest provider of the package's ETL files.
  - New rule **HOTPATCH-MSI-C0000099** (blocker): Hotpatch-Loader event 153
    with NtStatus 0xC0000099 (known issue of hotpatch KB5132043), correlated
    with MSI 1719/1603 and MDM MSI failures; fix text with Microsoft's
    `HotPatchTableSize` workaround. Codes 0xC0000099 and MSI message 1719 in
    the code table. New rules ESP-POLICY-PROVIDERS-TIMEOUT and
    MSI-EVENTLOG-ERROR; root causes are listed before their consequences.
- **New in 0.5.2: where each message comes from.** Every finding shows its
  source next to the title as a small badge: the file in the package
  (`IntuneManagementExtension.log`, `AgentExecutor.log`, an MSI log), for
  event logs the channel (`Event log: Application`,
  `Event log: Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin`),
  for ETL traces the file plus the ETW provider. The tooltip has the full
  path inside the ZIP, the line (text logs), record (evtx) or event number
  (ETL) and the period. Hits of the same rule from several files are listed
  per file (most hits first, "+N more" in the header, all of them under
  Details). Evidence lines, repeated errors and the Logs view carry the same
  badge; the copy button (⧉) of a finding copies title, rule, period, sources
  and codes as a text block.
  - Reports: `Source(s):` line per finding in Markdown, badges with tooltip
    in HTML, `[file:line]` in front of each evidence line.
  - JSON: each finding has `sources` (list), each evidence line a `source`
    object: `label`, `name` (file name), `path` (path in the package),
    `kind` (`log`, `evtx`, `etl`, `registry`, `xml`), `channel` and
    `provider` (evtx/ETL only), `unit` (`line`, `record`, `event`),
    `lines`, `count`, `first`, `last`. `time_basis` says what the time of an
    evidence line or a timeline row (`timeline`, `key_events`) rests on:
    `stated` (UTC or an offset in the entry), `assumed_user` (`--tz`),
    `assumed_package` (offset of other sources in the package), `unknown` (local
    time of the device) or `no_time`. With several devices a row of `timeline`
    has `device`, the name the window shows behind its subject.
  - Findings of one failed installation stand together: the most exact one is
    the main finding, the others are under it. Attempts of an app that failed
    with the same exit code, without a success in between, share one: the most
    exact finding that covers all of them. JSON keeps all findings;
    `belongs_to` (`finding`: position in the list, `rule_id`) names the main
    one, `parts` lists the others there. The numbers in `summary` count main
    findings, `belonging` the rest.
  - CLI: each blocker in the console summary is followed by
    `source: IntuneManagementExtension.log:18, 152, 598 (3×); …`.
  - Masking covers the source paths: folders are masked (user profile incl.
    the `Users_<name>_…` folders of MDM packages, `\\server\share`, every
    GUID, known host and tenant names), the file name stays readable.
  - Every user, host, share, account, company and domain value found anywhere
    (dsregcmd or a pattern hit in any message or path) is masked as a word
    everywhere, also in folder and file names, logical source names, the
    Explorer and the name of the report files (`DiagLogs-<device>-…` counts as
    a host). File names that carry an identity (host, user, GUID) get every
    non-standard part masked; freely chosen file names without a recognisable
    pattern stay visible, so check them before sharing a report. Since 0.6.2
    these other parts are masked in file and folder names only, not in log
    text, so app and installer names in messages stay readable. A company is
    also masked without its legal form (`Fabrikam Tools` of `Fabrikam Tools
    AG`), except for short names and names of ordinary words only. With Mask on,
    `inputs` holds only the file name, not the local path. Placeholders show
    as small chips in the HTML report and the window; copied text keeps
    `<kind-N>`.
- **New in 0.5.0:** a tidier window.
  - **Coordinates bar** at the top: host name, OS and build, serial number, user (UPN),
    tenant, Entra and Intune device ID, period (UTC) and package name, each
    copyable with one click, plus "copy all" as a text block (more: FQDN,
    model, join type, tenant ID). Taken from `dsregcmd /status`, msinfo32,
    the enrollment registry and the event logs; missing values are left out.
    With Mask on the bar shows placeholders (screenshot-safe), but the copy
    buttons copy the real values; "reveal" shows them in all views of the
    window until closed (since 0.6.2; before only in the bar). Reports and
    exports stay masked.
  - **Overview** grouped by what has to be done: action required, failed flows,
    check first; repeated errors, gaps, historical, resolved and informational
    findings and noise are folded. Every group shows its count; empty groups are
    hidden. Each finding says whether it needs action (yes, no, check first), what
    it does to the device (none, limited, blocks, unknown) and why. That is no
    second severity: a script with an error blocks nothing and still needs action.
    The head names what has to be fixed. Reports, command line and JSON
    (`effect`, `action`, `action_reason`, `group`, `summary.overview`) say the same.
  - Foldable sections everywhere (findings, evidence, flows, sources & gaps)
    with "Expand all / Collapse all"; the window remembers what was open.
  - The same coordinates are at the top of the HTML/Markdown reports and in
    the JSON (`coords`).
- **New in 0.4.0:**
  - English UI and CLI.
  - Resizable Explorer columns: drag the splitters; the widths are remembered.
  - Progress bar while a package is loading.
  - New **Event Logs** tab: all EVTX entries in one table, filterable by
    level, provider, event ID, time range and full text, sortable by column,
    errors and warnings highlighted. Since 0.6.3 rows can be selected
    (click, Ctrl+click, Shift+click, Ctrl+A) and copied like Event Viewer's
    "Copy details as text" (Ctrl+C) or as TSV for Excel (Ctrl+Shift+C).
- **CLI** (Windows, Linux): `norn-trace analyze …` writes standalone HTML
  (no CDN, light/dark, severity filter), Markdown (ticket text) and JSON.
- **Nothing leaves the machine.** The only network access is the explicit
  self-update against GitHub releases.
- **Masking on by default:** UPNs, SIDs, user paths, DOMAIN\user, accounts
  behind `/user:`, `/u:` and `schtasks /ru` on a command line, serials,
  host/tenant names (incl. values from `dsregcmd /status`), UNC host and share
  names and context-sensitive GUIDs are replaced by stable placeholders
  (`<upn-1>` is always the same user), also in versions, app IDs, package names
  and OS facts from the registry. In file paths (sources, evidence,
  inputs) every GUID and user folder is masked too; the file name stays
  readable.
- **Secrets removed:** passwords, tokens, keys, cookies, authorization headers,
  credentials in URLs and on command lines, private keys and recovery passwords
  in logs, event records, ETL events, registry exports and cached scripts become
  `<redacted:KIND>`, with the patterns of
  norn-collect. They are found by their form or by the name next to them, so
  this is no guarantee: look through a report before you share it. The report
  counts them per kind, without those norn-collect has replaced already; "reveal" shows names again, never a secret. With
  masking off (`--no-mask`, toggle) texts are shown as they are in the package;
  what norn-trace derives from them (flows, app state, remediation output)
  stays without secrets. With masking on, a search hit that exists only in
  the raw bytes of an evtx or ETL file is listed with the search term alone, and
  so is a hit in another binary file next to a very long run of characters.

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
norn-trace analyze <zip|dir|file...> [--out DIR] [--format html,md,json,llm]
                   [--no-mask] [--last-run] [--rules DIR] [--tz +01:00] [--no-etl] [--full]
                   [--keep-extracted DIR] [--etw-schemas FILE] [--names FILE]
norn-trace events <zip|dir|file...> [--level error,warning] [--provider X] [--id 1000-1010,!7036]
                  [--from 2026-12-01] [--to "2026-12-02 18:00"] [--grep TEXT]
                  [--sort time|level|provider|event_id|channel|file] [--desc] [--limit N] [--json]
                                             # all evtx records, filtered/sorted
norn-trace search <zip|dir|file> <term> [--no-mask] [--json] [--etw-schemas FILE]
                                             # full-text search over all files of a package
norn-trace etw-dump [FILE] [--from PACKAGE] [--provider GUID|NAME] [--no-messages]
                                             # Windows: ETW schema table for --etw-schemas
norn-trace gen-sample [--size-mb 600] [--out FILE]   # synthetic test package (no real data)
norn-trace codes <0x87D1041C | -2016345060 | 1603>
norn-trace rules [--rules DIR]               # self-test built-in (and extra) rules
norn-trace self-update [--check]
norn-trace version
```

- Drag & drop mode writes `<name>.norn-trace.html/.md/.json` next to the input
  and keeps the console open when started by double-click / drop. Without any
  argument it prints a short how-to.
- Exit codes of `analyze` and of the drag & drop mode:

  | Code | Meaning |
  |---|---|
  | `0` | every input was read, no blocker found (warnings are possible). A file in it that is damaged or too large does not change the code; the head and `summary.incomplete_files` say so |
  | `1` | blockers found; the head also names an input that could not be read |
  | `2` | the call is wrong, or a file is missing or cannot be written |
  | `3` | no blocker found, but at least one input could not be analysed: cut off, empty, no archive, nothing readable in it. The report is written all the same and says why. JSON: `summary.analysed` is `false` when nothing at all could be read, `summary.not_analysed` lists the inputs with the reason |

  `events` and `search` end with `3` when nothing could be read; `search` with `1`
  when it finds nothing.
- `--last-run`: only events since the last IME agent start (else last 24 h), for each
  device.
- `--full`: keep every line of every text log (default: all IME/PSADT lines,
  MSI key lines plus the lines before each `Return value 3`, warnings/errors of
  everything else).
- ETL files are decoded natively on every platform (default). `--no-etl`
  skips them (they are then listed as a gap). On Windows `tracerpt.exe` is
  used only as fallback when a file cannot be read natively.
- Archives (nested ZIP/CAB) are unpacked in memory; the parsers read the
  bytes directly, nothing is written to disk. What goes beyond the memory
  budget (see below) waits compressed. `--keep-extracted DIR` writes the
  unpacked tree to `DIR` (must be empty or new) and keeps it.
- The window keeps every member of the package for the Explorer: in memory up
  to 512 MB in total (one file at most 128 MB); members beyond that go to a
  private spill folder in the temp directory that is removed when the analysis
  is closed. The analysis reads them from there, one after the other, instead of
  holding a second copy. `NORN_TRACE_MEM_LIMIT_MB` changes the budget. A file
  that is gone from there before its turn is listed as a gap, and so is a file of
  an input folder that has another size by then. On Linux and macOS only you can
  open the spill folder; on Windows it is in the temp folder of your profile.
  Spill folders left behind by a crash are removed by the next run after one day.

## What it reads

| Input | Notes |
|---|---|
| Intune diagnostics ZIP | `(NN) FoldersFiles/Events/RegistryKey/Command …`, `results.xml` as inventory, `(NN) No Results - Error [0x…]` entries become gaps with the decoded code. Tolerates ZIPs whose local/central headers disagree on the UTF-8 flag. |
| Nested archives | ZIP and CAB (MSZIP, LZX; e.g. `mdmlogs-*.cab`, `MpSupportFiles.cab`), up to 4 levels. Quantum CABs and anything unreadable become a gap with the reason. |
| CMTrace logs | IME (`IntuneManagementExtension`, `AppWorkload`, `AgentExecutor`, `AppActionProcessor`, `HealthScripts`), ConfigMgr-style, PSADT v3/v4 (each with its own time-zone convention). Rotated files are merged. |
| Plain logs | ISO / US / German timestamps, MSI verbose logs (midnight rollover; month/day or day/month order from the logs of the same device, unclear dates are listed as a gap), Windows Update `ReportingEvents.log`. |
| `.evtx` | via the `evtx` crate; DeviceManagement-Enterprise-Diagnostics-Provider, ModernDeployment, AAD, MsiInstaller, User Device Registration, Provisioning, Shell-Core in full; System/Application boot markers and level 1–3. |
| `.etl` | own reader (no Windows API): buffers, logfile header, QPC/system-time/CPU-cycle clocks to UTC. TraceLogging events are decoded completely from their self-describing metadata; manifest events with the schema embedded in the trace (merged traces, shared across all files of a package), on Windows with the manifest of the provider installed on the machine (TDH), otherwise with the built-in schema table generated with TDH on Windows runners (`data/etw-schemas.tsv`) or a template from public manifest data, or with a schema table from `norn-trace etw-dump` (`--etw-schemas`); rotated files (`*.etl.001`) are read too; other manifest events show provider, ID, level and raw fields. Value maps (`valueMap`/`bitMap`) are resolved from the maps embedded in the trace, on Windows from the installed manifest, otherwise from a built-in table generated with TDH on Windows (`data/etw-maps.tsv`, also on Linux/macOS): `Name (raw)` and `A\|B (0x..)`; rules still match the raw value. WPP events (need private PDB/TMF) are a reported gap with provider, time range and count. "Sources & gaps" shows per ETL: decoded / partial / WPP gap. By default warnings/errors, failure codes and key WU/USO/Autopilot steps are kept; `--full` keeps all events. |
| Patch My PC client logs | `PatchMyPCIntuneLogs\PatchMyPC-SoftwareUpdateDetectionScript.log`/`SoftwareDetectionScript.log` (`~[app version]~[Found:…]~[Purpose:…]` lines), `PatchMyPC-ScriptRunner.log`, install logs in `PatchMyPCInstallLogs`, rotated `.lo_`: every line kept. "Patch My PC" section: one row per app (checked version, state, last check, last installation, disappeared or no longer checked), installations with product, version and exit code, earlier versions folded (see [Patch My PC log reference](https://docs.patchmypc.com/get-help/log-reference-guide)). |
| `.reg`, `dsregcmd /status`, command outputs | registry exports (IME `Win32Apps` enforcement state with error codes), join/PRT/MDM state. |

## Timeline and flows

All sources are put on one UTC timeline. The device offset is taken from logs
that state it (PSADT, ConfigMgr bias, `+0100` suffixes) or from the log of
norn-collect; otherwise times are
marked as having no time-zone reference and a gap is reported. With several devices
each has its own: none takes the one of another. Only files given one by one next to a
single package share its offset, and the report says so. A file that ends in the
middle of its last entry is a gap as well, with the line. A finding that rests on the
order of two entries says so if the zone of one of them is not known and they are close
enough for it to matter; `uncertain_order` in the JSON report has the pair. Backward jumps of more than
90 minutes inside one log are reported as time jumps (files that are not
chronological at all are skipped). Future timestamps are flagged.

Flows are grouped per Win32/WinGet app (policy → download → hash → install →
exit code → mapping → detection) and per script/remediation (detection →
remediation → post-detection), with GUIDs mapped to names from the IME policy
payloads. PSADT logs are linked to their app via the IMECache path. "Context"
says which account the last attempt ran with (system or user) and whether
administrator rights were there or missing, as far as the log tells it.

Every attempt to install or uninstall an app is listed for itself: detection,
applicability (with the requirement that was not met), download, installation,
exit code, detection afterwards. Its state is `succeeded`, `failed` or
`unknown`; `unknown` names the stage that is not in the logs and does not mean
failed. The enforcement state of the registry is shown at the attempt it
reports. Dependencies and supersedence come from the policies in the agent log;
an app that waits for a dependency says for which one.

A failed flow says when it failed last and whether that is a problem of today:
`active`, `recurring` (failed on several days without a success in between),
`historical` (more than 7 days before the end of the package) or `unknown` (the
log gives no time). A later check without an installation does not change it.

### Remediations

The "Remediations" section lists every Intune Remediation (proactive
remediation, IME "HealthScripts") the package shows, failing first. Every run
is read as one unit (detection, remediation, detection afterwards, each with
exit code, start and duration). The state comes from the last run with a
result: `compliant`, `not compliant` (detection only), `remediated`,
`remediation failed`, `script error` (syntax error, result not readable),
`timeout` (only with an explicit event) or `unknown`; earlier runs are listed
as history and never override it. The details show the output/error text of
each script, whether the problem is still present, and the last runs.
Sources: `HealthScripts.log`, `AgentExecutor.log`, the registry key
`HKLM\SOFTWARE\Microsoft\IntuneManagementExtension\SideCarPolicies\Scripts\Reports\<user>\<policy>\Result`
(part of the Intune diagnostics ZIP) and, when present,
`IMECache\HealthScripts\<policy>_<ver>\*.ps1` (first lines and SHA-256).

The device does not store the display name of a remediation, only its GUID.
When its script writes a transcript, the name of that file is shown next to the
GUID as a hint (`Remediation 1a2b3c4d · Contoso_CleanCacheV1`).
Without a name, "Find this policy" gives the Graph query for exactly this GUID
and what the package knows about it, for somebody with access to the tenant: in
the reports at the ones that failed, in the window at each one with a copy
button. norn-trace itself sends nothing.
To see names, export them once and pass the file with `--names FILE` (window:
"⋯ → Load names (CSV/JSON)…"):

- Graph Explorer (or `Invoke-MgGraphRequest`), permission
  `DeviceManagementScripts.Read.All`:
  `GET https://graph.microsoft.com/beta/deviceManagement/deviceHealthScripts?$select=id,displayName`
  → save the JSON response as is (follow `@odata.nextLink` for more than one page).
- Or any CSV with an id and a name column (`id,displayName`, `;` or tab
  separated), e.g. built from the Intune admin center (Devices → Scripts and
  remediations; the id is in the URL of a remediation) or from
  `GET …/deviceAppManagement/mobileApps?$select=id,displayName` for apps and
  `GET …/deviceManagement/deviceManagementScripts?$select=id,displayName` for
  platform scripts.

Names are admin catalog names (like app names); with Mask on they are masked
like app names.

## Rules

87 YAML rules (26 blocker, 31 warning, 22 context, 8 noise) are embedded;
`--rules DIR` adds or replaces rules (same `id`). Each rule has a severity with
a reason, title, cause, fix and references. `effect` and `action` say what it does
to the device and whether somebody has to do something; a rule of your own
without them loads as well, the report then says that it is not known. Line rules carry their own test
lines; detector rules (restart pending, also after 3010, reboot during install, not
detected after success, apps installed again and again, remediations needed
again on every run, time jump, dsregcmd not joined / no PRT / no MDM) are
covered by unit tests. ETL rules (`ETL-*`, source `etl:*`) catch Windows Update
install/scan/download failures with their result code, USO errors, Autopilot
and MDM errors, failed CSP commands and events lost while tracing. See [docs/RULES.md](docs/RULES.md).
Rules can name the affected thing (`subject`), pull related events of any
source from a time window around each hit into the finding (`correlate`) and
mark themselves as a probable consequence of an earlier rule (`follows`). A rule
of the kind `together` lists groups of evidence that count only when several of
them stand within a time window for the same user; it never claims a cause. The
built-in one (`SIGN-IN-USER`) points out a possible sign-in problem when at least
two of the token broker, the user token of the MDM sync and the Primary Refresh
Token fail for one user within an hour. It needs the System log to know who was
signed in. Trouble of the network, a proxy, DNS or certificates is added where a
shared error code, the name of a sign-in server or a repeated sequence ties it to
the sign-in.

Rules can also part what the lines show (`observation`) from possible reasons
(`hypotheses`), each with a pattern that confirms it or rules it out. Only an
entry of the same operation counts, not one that is merely close in time. Where
the package says two different things about the same thing, the report shows both
with file and line.

The `fix` of a rule is one text or a list of steps with effort and risk. What the
package answers already is shown with file, line and time instead of the step: the
proxy of WinHTTP and of the user, the free space on the system drive, a restart
since then, or an entry of the same installation. An answer has to be about the same
device and user and close enough in time; in doubt the step stays and says why. Steps
that rest on a cause in the log come first, then what several sources support,
assumptions, and general troubleshooting, which is only an addition once there is
something better. A fix stands before a workaround, and a finding that is resolved
has nothing to repair. The JSON report has this as `advice` (`steps`, `answered`,
`rows`); `fix` there is still the text of the rule. The design rules behind this are in [docs/DESIGN.md](docs/DESIGN.md).

## Report sections for the next step

Besides findings, flows and the timeline the Markdown report and the
`--format llm` export (`<name>.norn-trace.llm.md`, masked unless `--no-mask`,
at most ~190 KB) contain:

- **Restarts**: whether the device waits for a restart, from the facts of
  norn-collect: yes, only a weak sign (files to be renamed at the next start), no
  sign, or unknown. A package that does not say it is unknown, not a no. Also in
  the HTML report, on the command line and above the timeline of the window.
  Below it the restarts in the System log: when, who asked for it or that it was a
  crash, and the Windows updates that needed it. An update that was only installed
  around that time is called just that.
- **Which source the report follows**: several sources can answer the same question,
  and they do not always agree. Is the app installed, did the update install, is
  the user signed in to Entra ID, is a restart still due: each answer names the
  source it follows and the ones that say otherwise, with value, time, file and
  line, and the better sources the package does not have. The order of the sources
  and the reason for each place are in [docs/RULES.md](docs/RULES.md). It decides
  only for the same thing, the same user and the same moment; further apart, the
  newer result counts, and a state without a time never stands against an entry with
  one. A better source that said otherwise earlier, and a newer attempt without a
  result, are named. No finding changes because of it. The Markdown and HTML reports and the
  window list 20 answers per question, the command line and the handoff 10 of those
  where sources disagree, and each every one that stands for a contradiction; the JSON
  report has all (`questions`).
- **Failure chains**: the same steps in the same order in two attempts or more of one
  app, or two installations of one update, with the number of attempts, the first and
  the last one. A step is an entry a rule reports. This is an order that was observed,
  not a cause. Other devices, users, accounts, revisions and clocks are never put
  together; an attempt that is not in the logs as a whole is not compared, but counted.
  Attempts that succeeded in the end can be a chain too; it says so and stands last.
  Five are listed in the handoff and on the command line, 20 in the Markdown report. The
  HTML report and the window list them above the timeline (20, the others folded). A row
  that is a step has a double line at its edge and a mark such as "chain 1 · 2/12"
  (attempt 2 of 12), which leads to the chain; an attempt there leads to its first
  entry, in the window in the log. The
  JSON report has all of them as `chains`: `number`, `kind` (`app`, `update`), `subject`,
  `device` (only with several), `context`, `steps` (`rules`, `text`, `count`), `result`, `runs`, `first`, `last`,
  `time_basis`, `other_runs`, `not_compared`, `run_list` (the newest ten: `number`,
  `start`, `events`), `runs_left_out`, and the lines of the other reports as `head`,
  `order` and `note`. A row of `timeline` that is a step has `chain` with the number of
  the `chain`, the `run` and the `step`.
- **Needs investigation**: at most five of the unmatched errors, each with two
  independent signs that a look is worth it: still active in the last 24 hours of
  the package, connected with an app, an update or the sign-in that failed,
  connected with an open finding, repeated. The number alone is never enough.
  Each says why it is there and what to check next. These are no findings: their
  effect is not known and they change no number and no exit code. Also in the HTML
  report, on the command line and in the window.
- **Unmatched errors**: event-log errors no rule covers, grouped by
  provider + event ID (+ process or code), with count, first/last time and one
  example. First those that name an app or update that failed, then by time
  distance to the nearest blocker, component of a finding and frequency; errors
  last seen more than 7 days before the end of the package come last;
  at most 50 groups, the rest is counted, never silently dropped.
- **App deployment state**: MDM `EnterpriseDesktopAppManagement` MSI apps and
  IME Win32 apps from registry dumps: ProductCode/app ID, name (from
  MsiInstaller events), status text, last error with code text, creation time.
- **OS/patch level**: build and UBR, hotpatch-related values and policies,
  KB numbers mentioned in the package.

The `llm` export adds a short header for an assistant and every event of all
sources within ±15 minutes of each blocker. At its size limit the rows of these
timelines are cut first, and counted; completeness and gaps stay.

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
that no public release is reachable; a token can be supplied via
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
HTML/CSS/JS in `crates/norn-app/ui/` (no npm, no build step). Its tests in
`crates/norn-app/ui-test/` (`scripts/check.sh ui`) run in a headless Chrome under
the policy of the window; they need Node 22 and Chrome or Chromium and are skipped
without them.

Layout: `crates/norn-core` (engine, no GUI), `crates/norn-cli` (console),
`crates/norn-app` (Tauri 2 window).

## Privacy

Test fixtures are synthetic. Masking is on by default in every output and in the
window; `--no-mask` / the toggle turn it off for the current report only.

## License

MIT © Bitfröst. Third-party notices: [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
