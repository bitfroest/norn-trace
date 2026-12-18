# Design

## Design principles

These rules decide how norn-trace grows. A change that breaks one of them
needs a reason in its pull request.

1. **Generic before specific.** A single real case (a log package, a support
   ticket) is a test case, never the shape of the code. Knowledge about one
   failure (a provider, an event ID, a code, a known issue) lives in data:
   `rules/builtin.yaml`, `data/error-codes.yaml`, the ETW schema and map
   tables. Rust code only implements mechanisms that every rule can use.
2. **Correlation is a rule field, not code.** The mechanisms are:
   - `subject`: a capture group that names the affected thing (process, app,
     product code) in the finding title.
   - `correlate`: events of any source matching a regex within a time window
     (`before`/`after` minutes) around each hit become evidence of the
     finding.
   - `follows`: a finding is marked as the probable consequence of earlier
     rules when one of them hit up to `within` minutes before it.
   - `rank`: order within a severity, so a root cause is listed before its
     consequences.
   Detectors (Rust) are reserved for checks a regex cannot express (state
   across lines, clock arithmetic, dsregcmd fields).
3. **Noise is suppressed by rules and data.** False positives are fixed with
   the rule's `not` pattern, a `noise`/`context` rule with a reason, or a
   code-table entry. No `if provider == …` in code.
4. **Order by evidence, not by name.** Lists the user reads first (findings,
   unmatched errors, the LLM export) are sorted by severity, time distance to
   the nearest blocker and frequency. Never by a hard-coded provider or event
   ID.
5. **Nothing disappears silently.** Every limit (groups, rows, bytes) reports
   what it left out; unreadable input becomes a gap with its reason.
6. **Show what no rule knows.** Event-log errors no rule covers are listed
   ("Unmatched errors"), next to the app deployment state and the OS/patch
   level, so a person or an assistant can find causes the rule set does not
   know yet.
7. **Tests are synthetic and cover several scenarios.** Every mechanism is
   tested with invented data and with more than one failure scenario (for the
   handoff: a hotpatch/MSI case, a Win32 1603 install with failed detection,
   an ESP timeout caused by a certificate/policy step). Real log packages are
   acceptance runs outside the repository; their content (serial numbers,
   tenant, users, host names, product codes of a customer) never goes into
   code, tests, commits or issues.
8. **Private by default.** Reports and exports are masked unless the user
   turns masking off; the search masks its context the same way.

## Remediations (IME HealthScripts)

What the client keeps, and what `remediations.rs` reads:

- `HealthScripts.log` (CMTrace). A run starts with `[HS] Processing policy
  with id = <policy>` (optionally `for user <id>`; the all-zero user is the
  system context). Then `[HS] exit code of the script is N` (detection),
  `[HS] the pre-remdiation detection script compliance result for <policy>
  is True|False` (typo as written by the IME), `[HS] remediation script exit
  code is N`, another `exit code of the script is N` (detection afterwards)
  and `[HS] the post detection script result for <policy> is True|False`.
  `std output = …` / `err output = …` lines follow the exit code of their
  script and are attributed to that phase. Versions come from
  `IMECache\HealthScripts\<policy>_<ver>` paths or `PolicyVersion` fields,
  the context from `for user`, `RunAsAccount`/`ExecutionContext` or
  "run as system/user", the schedule from a `RunSchedule` JSON fragment,
  names from `PolicyName`/`DisplayName` next to the policy id in a JSON
  fragment. Error/timeout lines make the run an error. The wording differs
  between IME versions; patterns are lenient and each variant has a parser
  test. Note: the "pre-remediation compliance result" line has been reported
  to disagree with the detection exit code in some IME versions
  (community report), so both values are shown.
- Registry `HKLM\SOFTWARE\Microsoft\IntuneManagementExtension\SideCarPolicies\Scripts\Reports\<user>\<policy>\Result`,
  value `Result`: JSON of the last reported result (`PreRemediationDetectScriptOutput`,
  `PreRemediationDetectScriptError`, `RemediationScriptErrorDetails`,
  `PostRemediationDetectScriptOutput/Error`, `Info.FirstDetectExitCode`,
  `Info.RemediationExitCode`, `Info.LastDetectExitCode`, `ErrorCode`,
  `RemediationStatus`). Values from the logs win; the registry fills gaps.
  Platform scripts use the same tree; a key is only taken when the policy is a
  known remediation or the JSON has remediation fields.
- `C:\Windows\IMECache\HealthScripts\<policy>_<ver>\` holds the scripts in
  clear text (`detect.ps1`/`remediate.ps1`, other names accepted). They are
  rarely part of a diagnostics package; when they are, the report shows the
  first lines and the SHA-256.
- The display name is not on the device. It comes from a names file
  (`--names`, Graph export of `deviceHealthScripts`).

Sources: Microsoft Learn, "Use Remediations to detect and fix support issues"
(<https://learn.microsoft.com/en-us/intune/device-management/tools/deploy-remediations>);
scloud.work, "How to troubleshoot Intune remediation scripts locally"
(<https://scloud.work/en/how-to-troubleshoot-intune-remediation-scripts-locally/>,
IMECache folder, `Reports\<user>\<policy>\Result` with `*Output` fields);
Graph resource `deviceHealthScript` (beta,
<https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-devicehealthscript?view=graph-rest-beta>).

## Patch My PC client logs

Files whose path has a part starting with `patchmypc` (folders
`PatchMyPCIntuneLogs`, `PatchMyPCInstallLogs`, `ProgramData\PatchMyPC`, or
file names `PatchMyPC-*.log` in `%Temp%`) keep every line (`pmpc::PATH_MARKERS`,
data, no per-file code). Locations: Patch My PC, "Log Reference Guide"
(<https://docs.patchmypc.com/get-help/log-reference-guide>).

- Detection scripts (`PatchMyPC-SoftwareUpdateDetectionScript.log`,
  `PatchMyPC-SoftwareDetectionScript.log`, rotated `.lo_`): one line per check,
  `MM/dd/yyyy HH:mm:ss~[<app>*  <version>]~[Found:True|False]~[Purpose:Detection|Requirement]~[Context:<account>)]~[Hive:<path>]`.
  The plain-text reader takes the US timestamp; `pmpc.rs` reads the bracketed
  fields. `Detection` = the target version is installed, `Requirement` = an
  older version is installed (the update applies). State per app/version from
  the last result of each purpose; "not found after install" needs an install
  (ScriptRunner run or install log matched by name or version digits) between
  the first check and the last detection, while the requirement still holds.
- `PatchMyPC-ScriptRunner.log` (CMTrace): runs from `Starting ScriptRunner`,
  `Running update file: …`, `Installation finished. Exit code: N` /
  `End of installation. Exit code is: N`, `End of Script Runner. Exit code is: N`.
- Install logs: MSI verbose (`Product: … --`, `success or error status: N`).
- Other `timestamp | text` logs in these folders (e.g. custom remediation
  logs) are read by the generic plain-text reader (ISO/US/German timestamps).
- Masking: `Context:<host>$` and `Device name:` → host, `Context:<domain>\<user>` → user.
