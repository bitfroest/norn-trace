# Changelog

## [Unreleased]

### Added
- **Failure chains** (#48): the same steps in the same order in two attempts or more
  of one app, or two installations of one update, are one chain with its number of
  attempts, the first and the last one. A step is an entry a rule reports, with its
  code. Kept apart are devices, users, accounts, revisions, install and uninstall, and
  entries on another clock. An attempt that is cut off by the log, runs beside another
  one of the same app, or has an entry without a time is not compared, and the chain
  says how many of these there are, and how many attempts went another way. In doubt
  there is no chain. It is an observed order and is called that; what a finding follows
  from is said by `follows` and the hypotheses as before. The HTML report and the window
  list the chains above the timeline, and a row that is a step has the number of its
  chain and attempt, which leads to the chain; an attempt there leads to its first
  entry. The timeline gets no additional row, unless it is cut at its limit: the steps
  of the listed attempts are then there behind it. Attempts that succeeded in the end
  can be a chain as well; it says so and stands behind those that fail. Also in the
  Markdown report, the handoff, on the command line and as `chains` in the JSON report; a row of
  `timeline` that is a step has `chain` (number of the chain, the attempt and the step).
  Severity, state, numbers and exit code do not change.
- **The fix of a rule can be a list of steps** (#49), each with `effort` and `risk`.
  The built-in rules for the network, disk space and restarts have such lists, as
  have exit code 1603, the failed action of the Windows Installer, the hotpatch
  problem and Patch My PC. A rule with one text stays as it is, also in your own rule
  files. A faulty list is refused when the rules are loaded, with rule, step and reason.
- **What the package answers is not asked again** (#49). A step can say what answers it:
  a fact (proxy of WinHTTP, proxy of the user, free space on the system drive, a start
  of Windows since then, a System event log that covers the time) or an entry of the
  same installation. The report then shows the answer with file, line and time instead
  of the advice. It counts only for the same device, the same user where it is about
  one, and close enough to the failure; else the step stays and says why. It also stays
  where the package does not show when a setting was read or whose it is. With no
  proxy for WinHTTP and one for the user, a failed connection leads to the question
  which of them the service uses. The output of `netsh winhttp show proxy` is read
  for this; its lines were left out before. The sentence "Network settings in this
  package" at network findings knows it now as well.
- **Advice in the order of what it rests on** (#49): a cause proven by the log, one that
  several sources support, an assumption, general troubleshooting; within that the
  fix before a workaround, then effort and risk. General steps such as a test as SYSTEM
  are named an addition once there is a better one, also at the finding with the exit
  code when the Windows Installer says that a newer version is installed. A reason
  that an entry confirms, such as a full disk, brings its own fix. Resolved findings
  have no repair advice.
  The same words stand in every report, the handoff, the window and now also on the
  command line. The JSON report has them as `advice` of a finding: `steps` (`text`,
  `level` 1 to 4, `basis`, `effort`, `risk`, `workaround`, `addition`, `open_because`),
  `answered`, `rows` and `resolved`. The handoff writes the same advice once and refers
  to it at later findings. `fix` is still the text of the rule; for a
  list it holds the steps that always apply. Severity, state, numbers and exit code
  stay as they are.
- **The JSON report says what the time of an entry rests on** (#51): `time_basis`
  at each line of evidence, in `timeline` and in `key_events`. `stated`: the entry
  names UTC or its offset. `assumed_user`: the offset of `--tz`. `assumed_package`:
  the offset of other sources of the package. `unknown`: the local time of the
  device, the "?" or "local" of the other reports. `no_time`: the entry has none.
  The other fields are as before.
- **A file that ends in the middle of its last entry is a gap** (#51), with file and
  line: a CMTrace record without its end, a line that ends in its time, a line of the
  Windows Installer without its time. An event log that ends before the last block
  its header names is one, too; it was read without a word before. A missing line
  break at the end, an empty file or a rotated log is none. There is one gap per file
  at most, and none where another one says that the file is damaged or was cut by the
  collector. The gap says that this is normal for a log that was written to while it
  was copied; it lowers no finding and changes neither the head nor the exit code.
  Only the lost blocks of an event log count as an incomplete source, as every cut
  file does: what rests on that log can be rated one level lower.
- **A finding whose order rests on uncertain times says so** (#51), in one sentence with
  both places and their times, in every output that shows its assessment: a failure and
  the success that resolves it or seems to come before it, a restart and what asked for
  it, and what a rule finds near or before its lines (`correlate`, `follows`, `needs`).
  Only where the time zone of one of the two is known and that of the other is not, and
  they are no more than 14 hours apart, the most a zone can be off. Nothing is said for
  two lines of one file, for two local times, or where another entry settles the order:
  a later success, a failure that is certainly behind every success, or a second start.
  The JSON report has the sentence, the number of pairs and the two entries as
  `uncertain_order` of the finding. Severity, state, confidence, numbers and exit code
  stay as they are.
- **The report says which source it follows where several answer one question**
  (#47): is the app installed, did the update install, is the user signed in to
  Entra ID, is a restart still due. The order of the sources is data
  (`data/source-order.yaml`), each place with its reason and, where there is one,
  the documentation; what is not documented stands there as an assumption. Each
  answer names the source it follows and the ones that say otherwise, with value,
  time, file and line, and the better sources that are missing in the package or
  have no entry about it. The order decides only for the same thing, the same user
  and the same moment (the same attempt of an app, or the minutes of the question);
  further apart, the newer result counts, and a newer result of the same source
  replaces the older one. A state stored without a time never stands against an
  entry with one. Where the time zone of one side is not known, no source is
  followed. The section is in every report, on the command line and in the window,
  as `questions` in the JSON report. No finding, number or exit code changes; an
  answer names the findings that rest on a source it does not follow. It also says
  when a better source said otherwise earlier, when a newer attempt has no result yet,
  and when a name and an id are taken for the same user. Sources whose place rests on
  an assumption have a star. The handoff has one line for a question without a dispute.
- **A contradiction is shown once** (#47): one that such an answer covers is no
  longer repeated under "Contradicting evidence", and it is listed whatever the length
  of the list. The list `contradictions` in the
  JSON report still has all of them, with `answered_by` where a question shows it.
- **Rules can part what they observe from what may have caused it** (#46):
  `observation`, and `hypotheses` with a pattern that confirms or rules each one
  out, its source in the documentation and test lines. A rule with `cause` alone
  stays as it is. A faulty hypothesis is refused when the rules are loaded, with
  the rule, the hypothesis and the reason: no observation, no source, no pattern,
  a pattern that matches every line, an unknown field.
- **A hypothesis becomes a confirmed cause only through an entry of the same
  operation** (#46): the same attempt of the same app and user, the same run in a
  log of the Windows Installer, or the value a rule names (`operation`), and within
  the minutes of the rule. An entry of another app or user, outside the window,
  without a certain time or only close in time confirms nothing. A message in a log
  of the Windows Installer counts only where the installation stopped at the action
  it is about, not where the installer went on or took everything back; if several
  runs of it failed in one attempt, or it ran again after the failure, the messages
  explain their run and not the attempt. One that an entry
  rules out is listed as ruled out. Both for the same operation is shown as
  contradicting entries and not as a cause; if several are confirmed, all are
  listed. Findings have `statements` for this in the JSON report, and the same rows
  in Markdown, HTML, the handoff for an assistant, the command line and the window.
  Each names its lines with file and line number, also those that rule something
  out: up to three, and how many more there are. The handoff, whose size is
  limited, writes the same undecided reasons out once.
  Severity, state, numbers and exit code do not change.
- **Contradicting evidence is shown, with file and line of both sides** (#46), in a
  section of its own in every report and as `contradictions` in the JSON report:
  the exit code the package wrote against the one the agent got for the same
  attempt, a failure within minutes after a success of the same thing (rule field
  `contradicted_by`, so far for updates and for products of the Windows Installer
  in the event logs), and an error state stored in the registry against the last
  attempt of the same revision and session. Not counted: the exit code of a removal
  within an installation, a stored state without a result, and a stored "not
  detected" that a later check in the log explains. Neither side is preferred. A success
  after a failure still resolves it and is no contradiction.
- **Ten built-in rules name possible reasons with their proof** (#46): exit code
  1603, an exit code without a mapping, a failed PSAppDeployToolkit run, return
  value 3, MsiInstaller errors in the Application log, an app that is not detected
  after a success, a failed download of an app, and failed downloads and
  installations of updates. They were chosen by importance and by what a log can
  prove; how often they occur was not measured. Each reason and code is documented
  by Microsoft. Reasons that were only listed as common, without a source, are no
  longer part of `cause` of 1603, of the download of an app and of failed updates.
- **Whether the device waits for a restart** (#43), from the facts norn-collect
  notes: RebootPending of Windows servicing, RebootRequired of Windows Update, a
  new computer name, UpdateExeVolatile, Configuration Manager. New rule
  RESTART-PENDING. PendingFileRenameOperations alone is called a weak sign and is
  context (RESTART-FILE-RENAMES). A package that does not say it (another tool, an
  old collector, a value that is missing or that the collector could not read) is
  "unknown", never "no restart needed".
  A section Restarts in all reports, a line on the command line and above the
  timeline of the window. JSON: `restarts.pending`.
- **3010 in the logs of the toolkit and of the Windows Installer** counts for
  REBOOT-PENDING-3010, too (#43), also where the toolkit keeps the code to itself
  or no app is known. The same installation in several logs is one hit, with the
  lines of each log as evidence.
- **Restarts of Windows with the updates they belong to** (#43): when Windows went
  down and started, the program that asked for it, or that it was a crash. An update
  is named with a restart when Windows wrote before it that the update needs one
  (servicing event 4, Windows Update 21 and 22), and whether it is installed
  after it. A request long before the shutdown is named with its time, not as the
  one. After a restart by Windows Update without such an entry, updates
  installed in the next 30 minutes are named as "near in time only". A table in
  all reports and above the timeline of the window, the last restart on the command
  line. JSON: `restarts.list`, `restarts.left_out`. Programs and reason codes of
  Windows Update are in `data/restarts.yaml`.
- **Errors during a shutdown** (#43): network errors and failed installations that
  Windows wrote between going down and starting again say so, with both times.
  Severity and action stay as they are until a later success of the same app for
  the same user is in the package, as before. No shutdown is assumed after a
  crash, with fast startup or hibernation, or where the log is cut off. JSON:
  `during_shutdown` per finding.
- **Hits that are in no day** stand next to the bar of a finding (#50): "23 without
  a time", and those before or after the days shown. The bar says "Lines per day"
  where a hit of the finding is not one line, since the days then do not add up to
  its count. JSON: `untimed_hits`, `later_hits` and `per_day_unit` per finding.
- **Needs investigation** (#70): at most five of the errors no rule knows, above
  the full list, which stays as it is. An entry needs two signs that do not rest on
  the same thing: still active at the end of the package, connected with an app, an
  update or the sign-in that failed, connected with an open finding, repeated. The
  number alone is never enough: an error with thousands of entries is only there
  for another reason and stands last. Entries of one request (same activity ID, or
  same provider and code within seconds, or always one right behind the other) are one; one event ID with many codes does
  not take the places of the others. Each says why it is there, what
  to check next and that its effect is not known, with provider, event ID, error
  code, count, rate, first and last time, service or process; what the entries do
  not give is named. No finding: numbers, head and exit codes are the same. In all
  reports, the LLM export, on the command line and in the window; an empty group
  is not shown. JSON: `needs_investigation`.
- **Rules for entries that count only together** (#42): with `together:` a rule
  lists groups of evidence of several components. Enough different groups within a
  time window, for the same user, are one finding with a line per group and its
  place. It is at most a warning, never more than "possible", and says that the
  root cause is not established. Entries without a certain time or user do not
  count, the finding says how many. The single findings stay and are not counted
  twice. A faulty rule is refused with the reason. JSON: `components` per finding,
  only where there are any; `belongs_to` also names such a finding.
- **Possible sign-in problem of the user** (#42), rule SIGN-IN-USER: the Web Account
  Manager, the user token of the MDM sync and the Primary Refresh Token; at least two
  of them fail for the same user within an hour. A warning at most, the root cause is
  not established. No finding from one of them alone, from the token of the device,
  while nobody was signed in, without a network, or where the user or the time is not
  known. Nothing but errors of the connection, each time for no longer than an hour, is
  context, also when only one component is left without them. A sync that merely asks
  for the user (0xCAA10001, 0xCAA2000C) is no failure. Who signs in within two minutes
  after a failed PRT counts for it, too: two possible users are none.
- **Network, proxy, DNS and certificates** stand in the same finding (#42) when
  something ties them to the sign-in: the same error code, the name of a sign-in
  server, or the same order three times within five minutes. The line of the group
  says which. With only one component of the sign-in the finding is context, without
  any there is none.
- **What a finding does and whether it needs action** (#69), next to its severity:
  `effect` on the device (none, limited, blocks) and `action` (yes, no, check
  first) with the reason in one sentence. Both follow from the rule and the state
  of the finding, there is no score. What is resolved or historical needs no
  action; what the entries cannot tell stays unknown. A script with an error is
  "limited, yes" and no blocker. Of the findings of one failed installation the most
  exact one decides: "exit code 1603" does not ask for a repair where the log of
  the installer names a newer version. Severities, numbers and exit codes are the
  same as before. JSON: `effect`, `action`, `action_reason` and `group` per finding.
- Rules say it with `effect:`, `action:` and `action_reason:`; all built-in rules do.
  Rules of your own without them load as before. Their effect is unknown and their
  action "check first", for the severities context and noise "no" (#69).
- **Key events** (#71): a short timeline of what happened on the device:
  restarts, app attempts with their result, remediation runs that changed
  something, MDM syncs, update installations, first and last hit of each finding.
  Repeats with the same result are one row with a count, a failure and its later
  success name each other. A section in the Markdown and HTML report, a filter of
  the timeline in the window. At most 300 rows; beyond that successful
  update installations go first, then the oldest. JSON: `key_events`,
  `key_events_left_out`. Which entries of the event logs count is in
  `data/key-events.yaml`.
- **Failed flows say when they failed last** (#113) and carry the standing of
  the findings: active, recurring, historical or unknown. The time is the one of
  the last failed attempt; a later check that only finds the app still missing
  does not count. In the window (overview and flows), in all reports and the LLM
  export. Historical ones are muted and stand behind the current ones, and the
  number of failed flows says how many of them are historical. JSON: `standing`
  and `last_failed` per flow, `summary.flows_failed_historical`.
- **Apps that are installed again and again** (#117): a finding from 5
  installations within 7 days for the same app, revision and session. Success
  over and over is a hint, not an error; success that the detection never finds
  and the same error code every time are warnings. An installation only the log
  of the package knows is counted by the name of the package, and the finding
  says so. An uninstallation in between ends the series.
- **Remediations that succeed and are needed again on the next run** (#116): a
  finding from 3 such cycles in a row, with period, exit codes and output of the
  last one. Compliant right after the remediation (something sets it back) and no
  detection after it in the logs (effect not known) are two different findings; a
  missing detection never counts as a failed one. A series that ended is resolved
  or historical.
- Rules can set the limits of these series with `repeat:`.
- **Findings of one failed installation stand together** (#118): one main finding
  per failed attempt, the others under it with their evidence. The main one is the
  most exact: the failed action of the Windows Installer, then the exit code, then
  the message of the toolkit, then the one of the agent. Joined only within the same attempt of
  the same app, never by the time alone; when in doubt they stay apart. Attempts
  with different main findings part a finding, each part is judged by its own
  lines. The numbers in the head count main findings and say how many more belong
  to them. JSON keeps all findings: `belongs_to` (position and rule of the main
  finding), `parts`, `summary.belonging`.
- The log of the Windows Installer gets its app, where the log names the package
  folder of the app or the attempt names the log (#118).
- Rules can say with `installation:` how exactly they explain a failed
  installation.
- Rule **MSI-NEWER-VERSION** (#115): an installation that stops because a newer
  version is there has its own cause and advice. "Likely" from the name of the
  failed action alone, "confirmed" with the message of the installer beside it.
- **Time zone rule of the collector** (#61): when `system.json` of norn-collect
  has the section `timezone` (bitfroest/norn-collect#20), entries without a zone
  get the offset of their own day instead of the one of the day of collection,
  and the time note says so. Packages without it are read as before.
- **The report checks itself** (#72): numbers in the head against the lists,
  entries later than the end of the package or its collection, times without a
  zone, findings and flows listed twice, one entry that is resolved for one
  finding and open for another, "confirmed" without evidence, and tokens of the
  masking that were cut. What contradicts the rest is listed under "Gaps" as
  "Contradiction in this report".

- A known company is masked without its legal form, too: `Fabrikam Tools` gets
  the placeholder of `Fabrikam Tools AG`. Short names (under 7 characters) and
  names made of ordinary words only (`Global Services AG`, `Explorer AG`) stay as
  they are, since they would be replaced all over the logs (#128).

### Changed
- **Large packages take less memory** (#125). The bytes of a file are released as
  soon as it is parsed, not at the end of the analysis. Files beyond the memory
  budget (`NORN_TRACE_MEM_LIMIT_MB`) are read from the spill folder when it is
  their turn, those of a folder and of `--keep-extracted` from where they are; the
  budget covered the Explorer only. A file that cannot be read then is a gap with
  its reason, and so is a file of an input folder that has another size by then.
  Members whose names differ in case only no longer overwrite each other in the
  spill folder on Windows, and on Linux and macOS only the user can open that
  folder. The command line still writes nothing of an archive to disk: what is
  beyond the budget waits compressed in memory. Lines of a log that are not kept
  no longer take room until the end; that was the largest part of all. The members
  of a CAB are taken over one by one, not all of a folder at once. The last check
  of the report looks at it part by part, not at a second copy of the whole.
- **The head says what has to be done** (#69): "No blockers. 3 things to fix: ..."
  instead of "No blockers, 4 active warning(s)", then how many findings have to be
  checked first. What could not be read stands before every sentence that says that
  there is nothing. The findings that need action come first, then those to check,
  each by severity. JSON: `summary.overview` counts the findings by what has to be
  done (action required, check first, historical, resolved, informational); a
  finding of which it is not known has the group "check first". The text of
  `summary.verdict` is another one, its meaning is the same.
  Apps and scripts that failed lately without an open finding are counted in the
  head, too, before it says that there is nothing (`summary.failed_without_finding`).
- The reports, the command line and the window are grouped by what has to be done
  and not by severity (#69). What needs action or has to be checked first stands
  open; historical, resolved and informational findings are folded, also blockers
  among them. The severity stands at each finding, the filters of the HTML report
  are the same. The command line lists the findings that need action next to the
  blockers. Rules of severity context that ask for a look are in the LLM export.
  An LLM export that is cut at its size limit says at its beginning what is missing.
- **A package that cannot be read no longer looks like a healthy device** (#129).
  A ZIP that is cut off, an empty file, a file that is no archive, an archive or
  folder without files and files without a single entry get a head of their own,
  "Nothing could be analysed", with the reason in plain words, in the window, the
  command line and all reports. New exit code `3`: no blocker found, but an input
  could not be analysed. Of several inputs the readable ones are analysed, and the
  head names the others. JSON: `summary.analysed`, `summary.not_analysed`.
  A package that could be read only in part says so next to "No blockers", also
  for a CAB nested too deep, which was left out without a word. `events` and
  `search` say it on stderr. JSON: `summary.incomplete_files`.
- **An app that fails the same way again is one finding** (#138). Attempts with
  the same exit code and no success in between have one main finding with the
  right last date, the same as in the flow of the app. An MSI log that is left of
  one attempt only gives a part of that finding; it made a second blocker before.
  Two apps, two codes, two users and failures before and after a success stay apart, and what
  failed before the success is resolved. A part shows its assessment in the
  Markdown report and on the command line, and the LLM export has the rows around
  an attempt that only a part is about.
- **An app that is not found after a successful installation is one finding**
  (#134), not one for the code the agent reports (INSTALL-NOT-DETECTED) and
  another one for what its detection found (DETECTION-AFTER-SUCCESS). The one that
  knows all attempts is the main one, the other stands under it; where only one of
  them hits, it stands alone. Rules can say so with `installation: detection`.
- MSI-RETURN-VALUE-3 quotes the message of the installer right before the failed
  action ("Error 1920. Service ... failed to start."), with its line as evidence.
  A message that is about another action or installation is not quoted (#135).
- MSI-RETURN-VALUE-3 counts failed installations, not lines: the first action
  that fails counts, `ExecuteAction` and `INSTALL` behind it are evidence. The
  assessment names the action (#115).

### Fixed
- **An entry of another device decides no hypothesis** (#147). With several packages in
  one analysis, an entry about the same app within the time window could confirm or
  rule out a hypothesis of a finding on another device, and its fix then stood there as
  proven by the log. An entry now counts only for its own device, also where one of
  another device stands before it. Two packages of one device belong together if both
  name it (serial number, Intune or Entra device ID, host name); if one does not, the
  hypothesis stays open. A single package, a folder and loose files of one folder are
  one device as before. Two packages that share one name while each has another one the
  other does not know stay apart: it can be the name of an image. The answers to steps
  use the same check, so two packages of one device can answer each other's steps now.
- **What happened on another device no longer changes a finding** (#147). With several
  packages in one analysis, a success of the same app on one device resolved the failure
  on another, a restart of one counted as the restart another was waiting for, and an
  installation or a start of the agent on one cut off the attempt on another. The same
  held for `correlate`, `follows`, `needs`, `matters_with`, contradictions and repeated
  installations. Each of them now looks at one device, so a series on two devices is
  listed once for each.
- **A success on one device no longer hides the failure on another** (#148). With
  several devices in one analysis the list of apps and scripts had one entry for all of
  them, with the outcome of the last attempt anywhere. Now each device has its own
  entry, with its outcome, attempts, history and account. Every report and the window
  name the device next to the app (`flows[].device` in JSON, masked as elsewhere): by
  its host name, else by another name of the device, else by its package. The same `id`
  can therefore stand in `flows` more than once, and the head counts each entry. With
  one device nothing changes and the field is not there.
- **A stored state is compared with the logs of its own device** (#148). The error the
  registry of one device keeps contradicted the attempts of the same app on another,
  or stood at them as their result. The tables of the stored states name the device
  where there are several (`apps[].device` in JSON).
- **Remediations have an entry for each device** (#148). A policy had one list of runs
  for all devices of an analysis: a compliant run on one hid the failed remediation on
  another, runs at the same time could take each other's lines, and scripts and stored
  results went to whichever device had runs. State, runs, scripts, results and the
  errors of `AgentExecutor.log` now stay with their device (`remediations[].device` in
  JSON). The name of a policy is still taken from any of them.
- **Rules with `together` look at one device** (#148). Groups of evidence of the same
  user on two devices could make one finding, and the sign-ins, the starts of Windows
  and the network of one device decided what counted on another. Each device has its own
  windows now, and a finding for each.
- **Questions that one device answered for all of them** (#148):
  - *Which source the report follows* gives an answer for each device
    (`questions[].answers[].device` in JSON). An app that is missing on one and
    installed on another was one question, and the newer result won.
  - *Restart pending* took the newest package, so its "no sign" hid the device that
    waits. One that waits decides the state now, the text names each device with a
    sign, and each has its finding.
  - Only the last output of `dsregcmd` was judged; now it is the last one of each
    device. An output made as the computer account excuses only its own device.
  - `--last-run` starts at the last start of the agent of each device.
  - A time in the future, and a jump of the clock the System log rules out, are
    measured by the event logs of the same device.
  - The network settings a finding names are those of its device.
  - The list of restarts and the short timeline: an update of one device was recorded
    with the restart of another, and two starts in the same minute were one. Each row
    names its device.
  - A line that two devices wrote in the same second was taken for a copy of a rotated
    log and dropped on one of them, for example the start of an installation. It stays
    on both now; copies in two packages of one device are still read once.

  A finding without entries names its device (`findings[].device` in JSON).
- **Two inputs with the same names in them are told apart** (#148). Two unpacked
  packages given as folders, or two archives of the same name, had the same paths. The
  local times of one were read with the time zone of the other, a pending restart was not
  seen or was the one of the other package, and entries both had were counted more than
  once. With several folders, or files of the same name, each path in the report now
  begins with as much of the folders above as tells them apart. One folder and archives
  with different names are written as before.
- The short timeline has the first and the last hit of a finding for each device it is
  about (#148), with the hits of that device. The entries of a finding can be of several.
- A row of the timeline in the window and in the HTML report names its device behind the
  subject if there are several (#148), as the other lists do. The search finds it by that name. `timeline[]`
  has `device` in JSON then. With one device nothing changes.
- An app state the registry has in two packages of one device is listed once (#148), unless
  it changed in between. The copy could answer the question whether the app is installed
  with "installed" next to the "not installed" of the logs.
- **Two masked packages are not one device** (#148) because both call theirs `<host-1>`.
- **JSON: `id` alone is no key any more** in `flows`, `apps` and `remediations`, it is
  `id` and `device`. A script that looks an app up by its `id` finds the first of several
  when more than one device was read. With one device nothing changes.
- **A package without a time zone no longer takes the one of another device** (#149). With
  two packages in one analysis, one of them without a zone, its local times were read with
  the offset, the zone rule or the nearest log of the other and could be wrong by
  hours, without a word. Only what the same device says counts now. If there is nothing,
  the times stay as they are in the log, marked "?", and the report has a gap that names
  the device. Two packages of one device still share the zone, as does a file next to a
  single package unless it names another device; next to packages of several devices it
  has none, and neither if both state offsets more than an hour apart. A zone that comes
  only from what lies next to it is a gap in the report that names both. `--tz` counts for
  all devices as before. An output of dsregcmd in an archive
  read next to a folder also got the time at which the package in the folder was made.
- **Day or month of an MSI log is no longer decided by the logs of another device** (#149).
  `05/08/2026` could become August because an installation on the other device ran at that
  minute or wrote its dates that way. Without an answer from its own device the date is
  listed as unclear.
- A failure chain names its device as the other lists do (`chains[].device` in JSON), and
  the attempts it says were not compared are those of this device (#148).
- An anchor in the HTML report stands there once, also when a rule has several findings:
  "(see RULE)" leads to the first one, with several devices to the first one about the
  same device (#149).
- **Patch My PC is read for each device** (#148). Checks and installations of the same
  app on several devices were one row: a check that found it on one resolved the failed
  installation on another, and two runners at the same time took each other's lines.
  `pmpc.apps`, `checks`, `runs` and `installs` have `device` in JSON where there are
  several.
- A restart during an installation names the line of that restart (#51). Where another
  entry had the very same time, that one could stand in the evidence.
- **Packages with many attempts of one app are analysed much faster** (#47): for each
  line of each finding the assessment looked at every attempt again, and it did so
  anew for each pair of findings. It asks an index now. The findings stay the same.
- LLM export at its size limit: *Completeness of the package* and *Gaps* stood at the
  end and were cut off. They always stay now; the rows of the timelines around the
  blockers make room and are counted. Gaps that alone would take more than half of it
  are then listed up to there and counted. The limit holds for the whole text with
  its notes (#142).
- Long texts are masked before they are shortened, as in *Needs investigation*: the
  example of an entry in *Unmatched errors*, the evidence, the timeline, the rows around
  a blocker, the examples of KB numbers, the errors of Patch My PC runs and the rows of
  the lists in the window (#143).
- The same for texts that were shortened while the package was read (#146): outputs,
  errors, registry values and script lines of remediations, the message of the
  installer in an assessment, the text around a hit of the search at both ends, and
  messages over 4000 characters in the view of the event logs. A name at such an end
  lost its last letters and stayed.
- The marks in the bar beside the text of the Explorer sit at the height of their
  rows. All of them lay on top of each other at the upper end, because the policy of
  the window drops style attributes in HTML. They also stay right when the file was
  loaded while another view was shown (#130).
- The window goes on while a file dialog is open (Export, Open, Folder, names
  file); it did not answer until the dialog was closed. One file dialog at a time: a
  second click says so. An export holds the package and the Mask setting of the click,
  also when something else is opened before the file is saved (#131).
- "from" and "to" of the Event Logs look like the fields beside them; in the dark
  theme they were white with almost white text (#132).
- In a narrow window the actions of the header go to a second row. Open, Folder, Mask
  and Export were cut off below 1153 px, the window may be 900 px wide. Escape closes
  the menus and gives the focus back to their button. The sides of the Explorer give
  way, so its details are not cut off either (#133).
- "Check for updates" asks before it loads a new version. The question was blocked
  without a message and the update started at once (#131).
- The account behind `/user:` and `/u:` on a command line (`net use`, `runas`) is
  masked like other accounts: `DOMAIN\name`, `name@domain` and a plain name, with
  and without quotes. Built-in accounts, variables and paths stay readable. A
  password behind an account in quotes with a blank in it
  (`net use \\server\share /user:"DOMAIN\two words" ...`) stayed readable and is
  removed now. A plain name that is an ordinary word (`/user:install`) is masked
  there only, not all over the logs (#136).
- The password of a scheduled task (`schtasks`, behind `/rp`) is removed: with and
  without quotes, whichever of `/ru` and `/rp` comes first, also written with a dash
  or a colon, and as a list of arguments. A star, a variable and a missing value
  stay as they are. The account behind `/ru` is masked like the one behind `/user:`
  when the line shows the command by another of its switches; built-in accounts and
  ordinary words stay readable. A command written over several lines is read as one,
  also when the password or the account stands on a line below its switch (#141).
- The same holds for every other command whose value is removed (#144): a switch
  named like a secret, `ConvertTo-SecureString`, `net use`, `net user`, `-p` next to
  `-u`, and an account behind `/user:`. A list of arguments goes on behind a comma, and
  the element behind a switch in quotes is its value. A value that a caret joins with
  the next line is removed on both. A name in Markdown code at the
  end of a line, an entry of a log and the next switch are no value.
- Removing secrets could end the program at a value in escaped quotes that are never
  closed, when a letter outside ASCII comes right behind it (#141).
- UTF-16 text behind an ANSI log: a value with a letter such as `ä` in it is removed
  as a whole, not only up to that letter (#141). The same for characters outside
  Latin-1, such as Greek, Chinese or an emoji (#145).
- "Secrets removed" no longer counts the placeholders norn-collect has set
  (`https://name:<redacted:url-password>@host`), of whatever kind. A text that
  only looks like one, or has something glued to it, is removed and counted as
  before (#137).
- Removing secrets is done in one pass (#97). Values that only a second pass over
  the masked text took go in the first one now: behind a quote that belongs to
  another value, behind a name glued to a value, behind a switch next to a
  placeholder, in a command inside another value. The run time stays linear.
- Forms of secrets norn-collect removes already are removed here, too: values
  with a quote inside a word (`"it's ..."`), long blocks in quotes, a token on the
  line below `Bearer`, here-strings behind an open value, the password of a
  command inside another value, properties of a merge module (`PASSWORD.<id>`)
  next to other values. An ordinary field on the line below "Basic" stays
  readable (#97).
- A value in quotes that was cut off no longer ends at a quote on a line below that
  opens the next value (`Its value is '`, `the password is '`): that value stayed
  readable when it began with a mark, and the lines between were lost (#97).
- A known name (host, user, company, ...) directly behind `<` or behind an escape
  that is written out (`\n`, `\r`, `\t`, `\u003c`, `%20`) is masked, too. It stayed
  readable there. Placeholders such as `<user-3>` stay as they are (#124).
- "Unmatched errors" in the reports: groups that differ only in the error code
  changed places from run to run. The code decides now, so two reports of one
  package can be compared (#127).
- The name of a field that sticks to a password replaced before
  (`"<redacted:password>status="5"`) stays readable (#114).
- An installation that stands in the log of the agent and in the log of the
  package was counted twice when two users installed at the same time, when the
  start was not in the log of the agent any more, and when the agent was
  restarted while the installer ran (#117).
- A long line is no longer cut in the middle of a token of the masking
  (`<redacted:passw`); the token goes as a whole (#72).
- Successful update installations of the System event log (event 19) are read. They
  were left out as mere information, so a failed update stayed open although it
  was installed later (#71).
- The assessment of a finding names its times in the same time zone as the head
  of the finding; it used UTC next to local times (#113).
- "Return value 3" of an MSI action was explained as system error 3,
  `ERROR_PATH_NOT_FOUND`. It is the result of the action (failed) and no longer
  looked up; exit codes are explained as before (#115).
- The success of one user no longer resolves the failure of another one (#140). For
  an app installed in the session of a user, only a later success of the same user
  counts; an app installed for the device counts for everyone, as before. If the
  logs do not name the account, a failure of one user stays open when only another
  one got the app. An app that is installed for one user and still failed for
  another one says so next to its outcome (reports and window, JSON:
  `still_failed` per flow), and the key events do not pair the two.
- Failed actions in German MSI logs ("Rückgabewert 3") are found (#115).
- Long addresses, paths and script lines in an open remediation break in a narrow window.
  The whole view had to be scrolled sideways before. Copied text has no additional
  line breaks.

## [0.8.0] - 2026-12-24

In short: every attempt of an app is listed for itself, the report says who ran
something and how complete the package is, remediations and scripts without a
name say what they are about, and more forms of secrets are masked.

Known limit: in rare forms with an open or nested quote a value can stay
readable that a second pass would mask (#97). Look at a report before you pass
it on.

### Added
- **Hits per day** (#50): every finding shows a small bar over the period of the
  package, at most its last 60 days. A day that none of its logs covers is
  hatched: no hit there says nothing. JSON: `per_day` and `earlier_hits`.
- Platform scripts show who ran them (system or user) and the result the agent
  reports ("policy result = ..."); without an exit code in the log they stayed
  "Started". A run that goes on in another thread than the one of its start gets
  its script and user from its result line. Rules can ask for the account of their lines with `context:` (#45).
- The lines of `AgentExecutor.log` that belong to a remediation have the account
  of its run, so rules with `context:` see them. Both logs name the same process;
  where two processes write at the same time the account stays unknown (#45).
- **Every attempt of an app stands for itself** (#39). An attempt goes from the
  check over download, installation and exit code to the detection afterwards,
  told apart by app, revision and session of the agent. It is `succeeded`,
  `failed` or `unknown`; unknown names the stage that is not in the logs
  (restart in the middle, start lost by the rotation, log ends) and is never
  counted as failed. HTML report and window fold the earlier attempts and show
  the last one, Markdown and LLM export list them ("App attempts"). JSON:
  `attempts` per flow.
- **Applicability is a stage of its own** (#39), with the requirement that was
  not met where a line of the check names it. An app that was only checked shows
  its detection and its applicability.
- **Dependencies and supersedence** of an app, from the policies in the agent
  log, and the dependency that keeps an app from being installed (#39). JSON:
  `relations` per flow.
- The enforcement state of the registry names the attempt it reports, and the
  attempt shows it, when revision, session and error code agree (#39). JSON:
  `stored` per attempt, `attempt` per app state.
- Agents before `AppWorkload.log` (steps in `IntuneManagementExtension.log`,
  no handler lines) give the same stages, including the detection afterwards
  (#39).
- **Find this policy** (#74): a remediation without a name shows the Graph query
  for its id, its context, runs, last state and exit codes, and the first line of
  its detection output. In the reports at the ones that failed, in the window at
  each one, with a copy button. JSON: `lookup`.
- **Remediations without a name say what they are about** (#74). The client does
  not know the display name, but many scripts write a transcript named after
  them. The name of that file stands next to the short id in the reports and in
  the window ("Remediation 1a2b3c4d · Contoso_CleanCacheV1"). It is a hint, not
  the name: a name from the logs, the registry or a names file replaces it.
  JSON: `script_log` per remediation.
- **Apps and platform scripts without a name say what they are about** (#82): an
  app by the name its package writes into the log of PSAppDeployToolkit, a script
  by the file of its transcript. The hint stands next to the id with its source,
  never as the name, also in the flows of remediations. JSON: `hint` per flow.
- **Completeness of the package per area** (#44): apps and scripts, enrollment,
  updates, sign-in and restarts are `complete`, `partly` or `missing`, with the
  source that decides it. The head names the areas that are not complete, the
  table stands above the gaps, in the reports, the LLM export and the window.
  JSON: `areas` and `summary.coverage`. A file that could not be unpacked or is
  too large names its source in the gap.
- **Findings name the gaps that concern them** (#44): a source the finding was
  read from, or needs for its conclusion, is damaged or cut off, or a needed one
  is missing. The confidence is then one level lower, never below possible; what
  its own entries confirm stays confirmed. Rules say what they need with
  `needs_sources`. JSON: `gaps` per finding.
- **Period of a log** (#44): the agent logs and the System event log are written
  all the time. If one of them ends more than a day before the other, that is a
  gap of the new kind `period` and makes its area `partly`. If it begins later,
  the area says from when on there are entries. JSON: `notes` per area.
- **Kind of a gap** (#44, first part): missing, damaged or unreadable, cut off,
  not decoded, not read, time, collector. The reports and the window list the
  gaps kind by kind, so damaged and cut-off files stand together. JSON: `kind`
  and `sources` (the logical sources a gap concerns) per gap; `source`, `first`
  and `last` (time of the first and last entry kept) per source.
- Records and blocks of an event log that cannot be read are a gap with their
  number; they were only a remark in the list of sources (#44).
- The coordinates take host name, OS, build, model, serial number (new), user,
  join type and tenant from the `system.json` of norn-collect where `dsregcmd`,
  the registry and msinfo32 say nothing (#9).
- Files of a kind that is not read are a gap with their number and extensions (#9).
- "Device state" says who ran `dsregcmd`: system or user and, where the output
  tells it (after a failed hybrid join), whether with administrator rights (#45).
- The head of the report names when the package was collected ("Collected
  (UTC)", JSON: `coords`), from the log of norn-collect or the name of an Intune
  download (`DiagLogs-…Z.zip`) (#65).
- **Account of app installations** (#45, first part). Every flow says whether
  its last attempt ran as system or as user, read from the session line of the
  installer; "unknown" if the log names none. Shown as "Context" in the flows
  of the Markdown and HTML report and in the window; each attempt keeps its
  session in its steps. JSON: `execution` per flow, remediation and run with
  `account`, `elevated`, `user_id` and `evidence` (the event that says so).
  `context` of remediations stays as it was.
- The log of a PSAppDeployToolkit package says who ran the installation, session
  by session, and whether administrator rights were missing. An app flow takes
  it where the agent does not name the account, and rules with `context:` see
  the lines of these logs (#45).
- The accounts in the log of a PSAppDeployToolkit package ("Current User is
  [...]", the logged on users) are masked in every report, also when nothing
  else in the package names the user (#45).
- **Rules can ask who ran it** (#45): `context: system | user | elevated |
  not-elevated` under `match`. It holds for the lines of an app attempt or a
  remediation run. Lines whose account the package does not state are no hits;
  their number is a gap. A wrong word is an error when the rules are loaded.

### Changed
- The account something ran with is told in the same words in every view (#45):
  "system", "user", "user, not elevated", "user, elevated" or "unknown", for app
  attempts, flows, remediations and their runs, in the reports, the LLM export
  and the window. The rights were in the JSON only. The LLM export lists the
  failed flows with it. `context` of remediations in the JSON is unchanged.
- **Order of "Unmatched errors"** (#32): errors that name an app or update that
  failed in the package come first, then the nearest to a blocker, among about
  equally near ones those of a component with an open finding; historical errors
  (last seen more than 7 days before the end of the package) come last. The
  report says why. JSON: `historical`, `failed`, `in_finding` per group.
- Window: the coordinates bar says "redacted" or "revealed", and the button next
  to it "reveal" or "redact", without the eye and monkey icons (#76).

### Fixed
- The Windows command line program starts on a Windows without the Visual C++
  runtime; `vcruntime140.dll` was missing there (#112). The window always did.
- The window shows the source of a finding in its head again, also while the
  finding is folded (#2). Since 0.7.0 it stood only inside. Files of one kind are
  one badge.
- A password by position or told in words behind an open quote is judged again
  when a value further on its line was replaced: one pass finds what so far only
  a second one did (#97).
- Lines without an app id right after the rotation of an agent log are assigned
  to the app of their thread; an exit code there was lost (#39).
- The assessment of a finding, the KB list and the timelines around the blockers
  call the times of a package without any time zone "local", like the rest of
  the report; they said "UTC". Where only some logs have no zone, the times of
  those are marked "?" there, too (#83).
- `dsregcmd` run as SYSTEM on a French or Spanish Windows is told as "system",
  like in the log of a PSADT package, and no longer as unknown (#45).
- Every time in the reports names its zone. Missing were the column "App log" of
  the app tables, the steps, stages and earlier attempts of the flows (JSON:
  `flows[].steps[].time`, `flows[].history[].time`, `apps[].log_state`) and the
  failed Patch My PC installations (#65).
- Entries without a zone from the hour that is repeated at the end of daylight
  saving time keep the order of their file: the offset changes where the clock of
  the file steps back in the night of the change, not at the nearest reference
  point (#61).
- With packages of norn-collect from several devices in one run every file takes
  its offset from its own package (#61).
- The time note names both sources when some entries took their offset from
  PSADT/ConfigMgr timestamps and others from the log of the collector (#61).
- Markdown and LLM text: a token of the masking (`<domain-1>`) outside of code
  is escaped everywhere; in findings, gaps, names and headings a viewer took it
  for an HTML tag and dropped it, so a masked address read like a broken one.
  The head explains the tokens. A lone carriage return in an output no longer
  ends the code span around it (#66).
- Account names and domains that `system.json` of norn-collect states
  (`process_user`, `console_user`, `domain`) are masked everywhere, also in the
  Explorer; before only the UPN was. Built-in accounts and common domains such
  as `AzureAD` stay readable (#9).
- "Device state" lists equal outputs of `dsregcmd /status` once and names file
  and account; of any other output only the lines that differ (#67).
- Masking: the name of a secret glued to a replaced token stays when its value
  stands behind a blank and a quote that is never closed, so that the value is
  masked once a later value on the line is (#64).
- Masking: the values in the sentences of a verbose Windows Installer log about
  an added, modified or deleted property (`PROPERTY CHANGE: ...`) are masked
  when the property is named like a secret (#105).
- Masking: properties of a merge module, whose names carry the id of the module
  behind a dot, are masked like the same name without it: in the property list
  and the sentences of a Windows Installer log, on a command line and in the
  other places a name is read. A word behind the dot (`password.length`) stays
  (#106).
- Masking: a password by position (`net use`, `net user`) whose quote is never
  closed is masked up to the name of the field behind it when that field has its
  value in quotes (#107).
- One broken remediation is one finding: `SCRIPT-STDERR` yields to
  `REMEDIATION-SCRIPT-ERROR`, `REMEDIATION-FAILED` and, for output from before
  the good run, `REMEDIATION-FAILED-BEFORE` of the same policy. The error output
  stays there as evidence; the count is still the number of runs (#68).
- A row of one sign outside ASCII (box drawing, bullets) among the first lines of
  UTF-16 behind 8-bit text is read as what it is, not as `P%P%P%` (#7).
- Text appended in another encoding: lines without Latin characters (Chinese,
  Japanese), short lines, a part that begins with another character or a byte
  order mark, and a row of one sign are read in their own encoding, and a first
  line in UTF-8 with few ASCII characters is no longer read as UTF-16 (#7).
- A missing source is told by the name of the source, no longer by a word
  anywhere in the path of another file (#44). The System event log counted as
  there with any other event log in a folder like `System32`, the IME logs with
  any file in a folder named after the IntuneManagementExtension, as Intune
  diagnostics have it. The expected sources are data now (`data/areas.yaml`).
- Text appended to a file in another encoding (UTF-16 behind ANSI or UTF-8, and
  the other way round) is read; its entries were lost without a note. Bytes that
  are no text in the encoding of their part are listed under "Gaps" (#7).
- Text logs without a time zone in a package of norn-collect take the offset the
  collector noted (`generated` in `collector-log.json`); they were sorted as UTC.
  The time note of the report names the source (#10).
- Rotated and renamed text logs (`x.log.1`, `x.log.old`, `x.log.bak`) are read,
  as the source they belong to (#9).
- The texts norn-collect writes from its `system.json` (`Diagnostics/Device.txt`
  … `Restart.txt`) are data files, no logs: a line such as `result: failed` of
  the update history is no longer a repeated error (#9).
- Raw search hits in binary files next to a value of more than 4 KB with blanks
  in it no longer show its end: up to 64 KB on each side are scanned, and in a
  longer text, and next to a token of more than 4 KB without a name, the search
  term stands alone (#13).
- The unit tests give the same result on Windows machines that have the ETW
  providers of the test data installed (#53).
- A value without quotes no longer takes the name of the next secret that is
  glued to it (`|`, `/`, `#`, `+`) when the value of that name goes on behind it:
  the rest of a value of several words was left readable. A name glued to a
  replaced token stays only when its value is masked, else both go (#52).

## [0.7.0] - 2026-12-23

### Added
- **Patch My PC: what applies now** (#14). One row per app with the version
  checked now, its state, the last check and a remark: last installation with
  exit code, an app that disappeared ("26.1.45 no longer found since …, last
  found …"), an app that is no longer checked. Installations, install logs and
  all earlier versions ("superseded") are folded below. JSON: `pmpc.apps`; per
  check `current`, `superseded_by`, `last_found`, `lost`, `product_codes`,
  `changes` with time and result; per run `vendor`, `product`, `version`,
  `action`, `app_id`, `log`, `failed`, `resolved`, `gone_after`.
- Rules `PMPC-INSTALL-FAILED` (warning) and `PMPC-INSTALL-FAILED-RESOLVED`
  (context: the app was found or installed again later) with exit code and time.
- **State of a finding**: active, recurring, historical (last seen more than 7
  days before the end of the package), resolved or unknown (no time stored). A
  later success resolves a failure: same app, same update, same product, same
  installer log. A resolved finding moves to Context and names the event. The
  head of the report counts the active ones first; each finding shows first
  seen, last seen and the last success (#40).
- **Evidence of a finding**: confirmed, probable, possible or insufficient
  evidence, with the reason in a sentence. Only a confirmed cause is headed
  "Cause", the others "Likely cause" or "Possible cause" (#41, #31).
- An assessment for this package stands first in every finding, for example
  whether the restart asked for by 3010/1641 took place, or that an internal
  Windows Update code belongs to no failed scan, download or installation (#23, #43).
- App flows show assignment, detection, download, installation, exit code,
  detection afterwards and the final state of the last attempt; stored states
  of an app are kept apart by user and revision (#30).
- Connection errors name the proxy settings found in the package.
- New rules: failed update installations of the System log (event 20) (#38);
  MDM sync without connection, over with the next good sync (#34).
- Rule fields `resolved_by`, `needs`, `matters_with`, `confidence`, `restart`,
  `network`, `code_context` and sentences for `correlate` (docs/RULES.md).
- The window suggests a file name with host name and day when a report is saved
  (`norn-trace-report_<host>_<day>.html`); with Mask on day and time only.
- **Secrets are masked** (#4): passwords, tokens, keys, cookies, authorization
  headers, credentials in URLs, proxy settings and command lines, private keys
  and recovery passwords become `<redacted:KIND>` in every output. The patterns
  come from norn-collect (`norn_core::secrets`). The report counts them per kind
  (JSON: `secrets`), without values; "reveal" cannot bring them back.
- With Mask on, the search looks through the text without its secrets: a secret
  is no hit, and nothing next to a hit shows one.
- Registry strings written as bytes (`hex(2)`, `hex(7)`) are scanned after
  they were decoded.
- A binary value of a registry export with no byte on its first line (`hex:\`,
  a long name) is masked with all its lines.
- The line below such a value that holds no bytes keeps its beginning; the name of
  a secret on it was cut and its value left readable.
- A value in quotes that are not closed on its line is masked to the end of the
  line, or to the closing quote a few lines further down; here-strings of
  PowerShell too (#12).
- A value whose closing quote is missing no longer takes the name of the next
  secret with it, which left the value of that name readable (#12).
- The name behind such a value stays whole, with its quote or as a switch
  (`--DbPassword`).
- Indented lines below such a value go with it when its line is full: a second
  value on that line may have been wrapped.
- A value told in words (`the password is "…`) behind a quote that stays open is
  masked when an address follows on its line, too.
- A password by position (`net use`, `net user`) behind a quote that is closed
  on a later line, with text behind it that ends no command, is masked on its
  line (#12).
- A value that begins with a token of its own (a JWT, an access token) is masked
  as a whole, not only the token (#12).
- The name of a secret that is glued to such a token without a blank
  (`|`, `/`, `+`) stays, and its value is masked: the rest of a value of several
  words was left readable.
- A search hit in a binary file next to a run of characters longer than the part
  that is searched for secrets shows the search term alone (#13), and so does a
  hit on a line of nothing but base64 (a line of a private key).
- Names are masked in the version, app ID and package of an app and in the OS
  facts as well; version numbers, GUIDs and product codes stay readable.
- **Hosts of proxy settings and of cloud resources are masked**: proxy servers,
  exceptions and the address of the proxy script, and hosts with a name the
  customer chose (`<name>.blob.core.windows.net`, `<name>.sharepoint.com`,
  `<name>.vault.azure.net` and the like).

### Changed
- Patch My PC states: `up to date` is now `installed`; new are `install failed`,
  `no longer found` and `not checked after install`.
- A single failed Windows update is a warning, no blocker.
- The sources of a finding are one line; files of one kind are put together
  ("WindowsUpdate.*.etl, 161 files, 6313×"), the single files are folded (#23).
- Codes show their general Windows text first; the text of a component
  (Windows Update, MDM enrollment) follows only where that component logged it (#27).
- With masking off, evidence, timeline, Explorer, search and Event Logs show the
  text of the package as before; texts derived from it (flows, app state,
  remediation output, repeated errors) stay without secrets.
- With Mask on, the names of the log sources in the window, the sources of
  "Unmatched errors" and provider and channel in the event list are masked too.

### Fixed
- **Remediations: state per run** (#16, #17, #21, #22). The call of `agentexecutor.exe`
  names a `….timeout` file and is no timeout any more. Each run (detection,
  remediation, detection afterwards) is read as one unit with exit codes, start
  and duration; three script starts no longer count as three runs, and the result
  or the error text of one policy is no longer given to another. States: compliant, not compliant,
  remediated, remediation failed, script error, timeout, unknown, from the last
  run with a result; earlier runs are history. JSON: `run_list`, `history`,
  `problem_present`, `result_run`; the values of `state` have changed.
- Remediations: `RunAsAccount` 1 is system, 2 is user; the `RemediationExitCode`
  of the result JSON does not replace the exit code of the script (#18).
- Remediations: the output of a script is shown in full from AgentExecutor.log;
  HealthScripts.log has only its last line, which often is not the reason (#17).
- Remediations: a detection script with a syntax error and a result that could
  not be read are a script error, not "not compliant" or "compliant" (#19).
- `REMEDIATION-FAILED` and `SCRIPT-STDERR` look at the run (#20): failures of the
  last run are warnings, earlier ones context (`REMEDIATION-FAILED-BEFORE`), broken
  scripts `REMEDIATION-SCRIPT-ERROR`; error output with exit code 0 is context
  (`SCRIPT-STDERR-EXIT-0`). One finding per script. The flow outcome of a
  remediation is that of its last run.
- **Patch My PC logs** (#14): runs of ScriptRunner 2.1.67 and later show their
  setup file; installations are matched by product and version instead of
  digits in the file name, so the exit code appears at the right app and only
  there; a product code in the detection line no longer splits an app into two
  rows; device and user checks of the same app are kept apart; harmless "module
  name" lines are counted apart from warnings; logs of other scripts in the
  same folders are listed as such.
- **MSI logs of systems that write the day first** (`30/07/2026`) had no time,
  and `05/08/2026` the wrong one. The order now comes from the log, other logs
  of the same minute, the file time or the other MSI logs; without any of these
  the log is listed under "Gaps". Applies to every MSI log.
- A package whose logs state no time zone says "local" instead of "?" and
  "UTC". The constant `+000` of the Patch My PC branding log is no zone; it
  used to reduce the period of the package to that log.
- False alarms: a timed-out step of a deployment script was an installer
  timeout; "not detected" after an uninstall was a failure; internal trace
  lines of the setup experience were Autopilot blockers; clearing leftover
  blocks was a failed update download; reading a CSP node that does not exist
  was a failed command; "no updates" (0x80240024) was an orchestrator error (#24, #25, #29, #33, #35, #36).
- 0x8024001E is compared with shutdowns instead of being a failed download (#29).
- 0x80070002 no longer points to the Intune package by itself (#28).
- Timeouts of other services (MDM sync, certificates) are no app download (#34).
- dsregcmd run as the computer account no longer reports a missing PRT of the
  user, and an empty MdmUrl counts only if the device is not managed (#26).
- A time jump is a warning only if the System log does not rule it out (#37).
- **Known names were not masked at all in a package with very many names** (#11),
  and masking took far longer the more names there were. Names are looked up
  one by one now.
- A private key without its end no longer takes ordinary lines, or the name of
  the next field of a record, with it. An encrypted key without its end is
  masked as a whole.
- A secret that goes on over several fields of a record no longer takes the names
  of these fields with it.
- Lines that stand several times in one log are real repetitions and are counted;
  only the copy of a rotated log is merged.
- A finding of a remediation names the reason of its last run.
- Report on a narrow window: long source names no longer widen the page.

## [0.6.6] - 2026-12-18

### Added
- **Patch My PC client logs** are read as core sources (every line kept, in
  the timeline): files under folders or with names starting with `PatchMyPC`
  (`PatchMyPCIntuneLogs`, `PatchMyPCInstallLogs`, `C:\ProgramData\PatchMyPC`,
  `%Temp%\PatchMyPC-*.log`), rotated `.lo_` files included.
- **"Patch My PC" section** (HTML, Markdown, LLM export, JSON, window tab):
  per app and version the last `Purpose:Detection` result (target version
  found) and `Purpose:Requirement` result (older version found, the update
  applies), number of checks, first/last check, context and the exit code of
  a matching install; state `not found after install`, `update needed`,
  `not installed`, `up to date`, `not applicable`, problems first.
  ScriptRunner runs (version, update file, install and runner exit code,
  errors) and install logs (MSI product, `success or error status`) are
  listed too. Timeline rows of these logs carry the app and version.
- Masking: the computer account in `Context:<host>$` and `Device name:` of
  the Patch My PC logs is masked as host, a `Context:<domain>\<user>` as user.

## [0.6.5] - 2026-12-18

### Added
- **Remediations section** (HTML, Markdown, LLM export, JSON, window tab
  "Remediations"): one row per Intune Remediation (IME HealthScripts) policy
  GUID with name (if known), version(s), run context (system/user), number of
  runs, first/last run, detection result before remediation (compliant / not
  compliant, exit code), whether the remediation script ran and its exit
  code, the detection result afterwards, the latest `std output`/`err output`
  of each script (max. 600 characters), errors and timeouts and an overall
  state (`error`, `failing`, `issue`, `unknown`, `remediated`, `ok`), failing
  first. Sources: `HealthScripts.log` (`[HS]` lines), the registry result the
  IME reports (`SideCarPolicies\Scripts\Reports\<user>\<policy>\Result`:
  `PreRemediationDetectScriptOutput/Error`, `RemediationScriptErrorDetails`,
  `PostRemediationDetectScriptOutput/Error`, exit codes) and cached scripts in
  `IMECache\HealthScripts\<policy>_<ver>\` (first lines and SHA-256). Each
  row links to its timeline lines; the CLI prints failing remediations.
- Timeline rows, findings and flows of a remediation carry a label: its name,
  or `Remediation 1a2b3c4d (<guid>)` when the name is unknown.
- **Names for GUIDs**: `analyze --names FILE` (repeatable) and in the window
  "⋯ → Load names (CSV/JSON)…" read CSV (`id,name`, any header like
  `id,displayName`, `;`/tab separated, or two columns without header) or
  JSON (Graph export `{"value":[{"id":…,"displayName":…}]}`, arrays,
  `{guid: name}` maps). The names apply to remediations, apps and scripts;
  the name of a remediation is not stored on the device.

## [0.6.4] - 2026-12-18

### Fixed
- `%%<n>` insertion strings are resolved per provider. 0.6.3 read every
  `%%<n>` as a Win32 code, which is wrong for most providers (e.g.
  Security-Auditing uses `msobjs.dll` strings: `%%1938` is a token elevation
  type, not Win32 error 1938). Now: Service Control Manager → Win32 text;
  Security-Auditing → a small table with sourced values only (token
  elevation types `%%1936`–`%%1938` of event 4688); all others stay as they are.
- Masking: event data user fields (`SubjectUserName`, `TargetUserName`,
  `TargetOutboundUserName`, any `…UserName`, `AccountName`,
  `SamAccountName`) are masked as users, also when the value is a number;
  machine accounts (`…$`) as hosts. Well-known principals (SYSTEM, LOCAL
  SERVICE, NETWORK SERVICE, ANONYMOUS LOGON, DWM-…, UMFD-…, `-`) stay
  readable. Names found this way are masked everywhere in text.

### Added
- Window: the detail pane below the Logs and Event Logs tables is resizable
  (drag the splitter, arrow keys on the focused splitter, double click =
  default size); the height is remembered.

## [0.6.3] - 2026-12-18

### Added
- **Event Logs: select and copy rows like in Event Viewer.** Click selects,
  Ctrl/Cmd+click toggles, Shift+click selects a range, Ctrl+A selects all
  filtered rows. Ctrl+C or "⧉ copy" copies the selected events in the layout
  of Event Viewer's "Copy details as text" (Log Name, Source, Date, Event ID,
  Task Category, Level, Keywords, User, Computer, Description with the full
  message), one block per event; Ctrl+Shift+C or "TSV" copies tab-separated
  values with a header for Excel. At most 5000 rows per copy. With Mask on
  the copy is masked unless "reveal" is on.

### Changed
- Event log insertion strings `%%<n>` that name a known Win32 message are
  shown as `<n> (<text>)`, e.g. `%%1069` → `1069 (The service did not start
  due to a logon failure.)`, in every view and report. Unknown references
  stay as they are. Rendered message templates per event ID are not added.
  (Applied to every provider; corrected in 0.6.4.)

## [0.6.2] - 2026-12-18

### Changed
- **Readable masked text.** Parts that are learned only from an
  identity-bearing file name (kind `name`, e.g. the product and packaging
  words next to a host name in `Tool_1.0_XYZ_<host>.log`) are masked in file
  and folder names only, no longer as words in every message. App names,
  installer names and other identifiers in log text stay readable. Real
  identities (user, host, UPN, domain, tenant, account, share, serial) are
  still masked everywhere.
- Placeholders (`<kind-N>`, `<kind-xHHHH>`) are shown as small chips in the
  HTML report and in every view of the window (findings, details, timeline,
  logs, event logs, Explorer). Copied and searched text still contains
  `<kind-N>`; Markdown, LLM and JSON exports are unchanged.
- Window: "👁 reveal" in the coordinates bar now shows the real values in all
  views of the window (not only the bar). Not stored; reports, exports and
  their clipboard copies stay masked.
- Coordinates: the Windows Autopilot placeholder accounts `fooUser@…` and
  `autopilot@…` (pre-provisioning, self-deploying) no longer count as the
  user. A real UPN from another source wins; without one the bar shows
  *Enrollment: device only, Autopilot placeholder account …*. Masking keeps
  the account name and masks its domain (`fooUser@<domain-1>`).

## [0.6.1] - 2026-12-18

### Added
- **Report sections for the next step** (Markdown report and the new
  `--format llm`):
  - *Unmatched errors*: event-log errors no rule covers, grouped by
    provider + event ID (+ process or code), with count, first/last time and
    an example, sorted by time distance to the nearest blocker, then by
    frequency; at most 50 groups, the rest is counted.
  - *App deployment state*: MDM `EnterpriseDesktopAppManagement` MSI apps and
    IME Win32 apps from registry dumps (ProductCode/app ID, name from
    MsiInstaller events, status text per the EnterpriseDesktopAppManagement
    CSP, last error with code text, creation time).
  - *OS/patch level*: build/UBR, hotpatch values and policies, mentioned KBs.
- `--format llm` writes `<name>.norn-trace.llm.md`: assistant header,
  findings, the sections above and every event of all sources within ±15
  minutes of each blocker; masked by default, at most ~190 KB.
- Generic rule fields `subject` (capture names the affected thing),
  `correlate` (attach events of any source from a time window around each
  hit) and `follows` (mark as probable consequence of earlier rules).
  `docs/DESIGN.md` describes the design principles.
- XML/JSON/HTML/CSV files are read as data files (OS facts from MDM
  diagnostics reports) and searchable.
- Registry dumps with `DWORD:`/`QWORD:`/`MULTI_SZ:` values (MDM diagnostics
  format) are read.

### Changed
- `HOTPATCH-MSI-C0000099` is a plain regex rule using `subject` and
  `correlate`; the special detector is gone. `ESP-POLICY-PROVIDERS-TIMEOUT`
  names its cause via `follows`.
- Code text of an app's last error prefers the general meaning
  (Win32/HRESULT/NTSTATUS) over component-specific tables.

### Fixed
- Masking no longer replaces common file-name parts such as `device` or
  `policy` and date-stamped parts of file names.

## [0.6.0] - 2026-12-18

### Added
- **Search over all files of a package.** Explorer: field "Search all
  files…" (Enter) lists hits per file with line/record/event number or byte
  offset and context; a click opens the file at the hit. CLI:
  `norn-trace search <package> <term> [--json] [--no-mask]`. Searched: text
  logs, registry exports, XML/HTML/JSON/CSV, decoded evtx records and ETL
  events, raw ASCII and UTF-16LE strings in binary files (and in evtx/ETL
  files whose decoded rows do not show the text). A GUID query matches every
  spelling: braces, `{{…}}`, `%7B…%7D`, without dashes, the Windows Installer
  packed GUID; ASCII case-insensitive. Context is masked when Mask is on.
  Core: `search::{needles, Index, search}`.
- **ETW schema table.** `examples/etw_map_dump.rs` and the new
  `norn-trace etw-dump` (Windows) write complete manifest schemas (`S` lines:
  event name, channel, fields with in/out type, length/count references,
  structs, map names; message texts only in `etw-dump`) next to the value
  maps. The workflow `etw-maps.yml` merges them (`tools/merge_etw_schemas.py`)
  into the built-in `data/etw-schemas.tsv` (Windows Server 2025 26100 and
  2022 20348 runners: 8,197 event schemas of 48 providers, no message texts).
  Decoder order for events without embedded schema: installed manifest
  (Windows) > `--etw-schemas` table > built-in schema table > built-in
  template; the first one that fits the payload wins.
- `analyze --etw-schemas FILE` (repeatable, also `search`) and
  `NORN_TRACE_ETW_SCHEMAS`: load an `etw-dump` table of another Windows
  build. `etw-dump --from <package>` adds every manifest provider used in the
  package's ETL files, `--provider GUID|NAME` single providers.
- Rotated ETL files (`name.etl.001` … `.etl.9999`) are read as ETL; logical
  source without the rotation number.
- Rule **HOTPATCH-MSI-C0000099** (blocker, detector
  `hotpatch_msi_c0000099`): Hotpatch-Loader "Hotpatching failed … NtStatus:
  0xc0000099" per process, with the Windows Installer (11719/Error 1719,
  1033 with 1603, 11708) and MDM MSI failures (1924,
  EnterpriseDesktopAppManagement LastError/Status) from 2 minutes before to
  15 minutes after it as evidence. Fix: Microsoft's workaround for the known
  issue of KB5132043 (`HotPatchTableSize` = 0x2000, restart).
- Rule **ESP-POLICY-PROVIDERS-TIMEOUT** (blocker): ESP device preparation
  "PolicyProvidersInstallation_TimedOut" (a policy provider such as the IME
  did not report). Its title names an earlier root cause
  (HOTPATCH-MSI-C0000099 or MSI-EVENTLOG-ERROR up to 3 hours before).
- Rule **MSI-EVENTLOG-ERROR** (blocker): failed installations of MsiInstaller
  in the Application log (11xxx with "Error NNNN"/"Installation failed",
  1033 with a status other than 0/3010/1641).
- Rule **NOISE-AUTOPILOT-JSON** (noise): WIL traces 0x8007000D from the
  Autopilot JSON helpers (`jsonhelpers.cpp`/`jsonreader.cpp`).
- Rules have an optional `rank`: within one severity, higher rank first
  (root cause before consequence), then hit count.
- Code table: 0xC0000099 STATUS_ALLOTTED_SPACE_EXCEEDED ([MS-ERREF] NTSTATUS)
  and Windows Installer message 1719.
- Built-in value map table refreshed by the same runner dump (114 maps of 49
  providers, before 62).

### Fixed
- INSTALL-TIMEOUT no longer fires on the ESP policy-provider timeout
  (`PolicyProvidersInstallation_TimedOut`).
- ESP-TIMEOUT no longer fires on reading/applying the ESP timeout value
  (`ESPTimeOutValueRetrieval_*`, `ESPTimeOutValue_Applied`).
- ETL-AUTOPILOT-ERROR ignores the Autopilot JSON helper traces (were up to
  several hundred blocker hits per package).

### Changed
- ETL keep filter: field names no longer count as failure words
  (`Error Code=0x0` alone does not keep an event); failure codes and message
  texts still do.

### Measured
- Intune Autopilot diagnostics CAB (83 files, 17 ETL with 98,988 events):
  0.5.2 read 12 of 17 ETL files and decoded 88.7 % of their events fully
  (86.2 % of all ETL events of the package); 0.6.0 reads all 17 and decodes
  98.9 % (manifest events with raw fields only: 10,343 → 498; WPP: 562,
  unchanged).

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
