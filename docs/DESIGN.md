# Design

## Design principles

These rules decide how norn-trace grows. A change that breaks one of them
needs a reason in its pull request.

1. **Generic before specific.** A single real case (a log package, a support
   ticket) is a test case, never the shape of the code. Knowledge about one
   failure (a provider, an event ID, a code, a known issue) lives in data:
   `rules/builtin.yaml`, `data/error-codes.yaml`, `data/areas.yaml` (sources
   a package is expected to hold, areas that need them), `data/key-events.yaml`
   (event-log entries of the short timeline), `data/source-order.yaml` (which
   source answers a question first), `data/restarts.yaml` (programs
   and reasons of Windows Update in a restart), the ETW schema and map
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
   - `together` (`together.rs`): instead of a line match, groups of evidence that
     mean something only when enough different ones stand within a time window, on
     the same device for the same user. One finding with a line per group. Closeness
     in time is no cause, so the finding is at most a warning, never more than "possible", and
     says that the root cause is not established. Only entries with a certain time
     and a known user count: the user the record itself names (`UserID`), else the
     only one signed in at that time by the event log. The finding tells how many
     entries it left out and why. Entries while nobody was signed in, or while
     something of `only_while` was missing, do not count. The findings of the single
     entries stay and are not counted once more (`belongs_to`). Both fields are
     taken while the file is read; only blocks that can hold them are decoded a
     second time, the events are not kept twice.
     `before_sign_in`: an entry right before a sign-in can be about it; if somebody
     else is signed in already (a switch of users), its user is not known. A failed
     attempt at the lock screen without a sign-in after it cannot be told from one of
     the user who is signed in; the finding says so.
     `passing`: codes that go away by themselves; if there is nothing else and it was
     over within the window each time, the finding is context. A group with nothing
     but such codes does not make up the number of groups either: if too few are left
     without it, the finding is context and says so.
     Groups with `supporting` are about the device (network, proxy, DNS,
     certificates). Standing close is not enough for them: `linked_by` and `names`
     say what ties an entry to the others (the same error code, a name in the text, a
     sequence that comes again and again), and the line of the group names it, always
     by entries of the same finding. Where the others stand on both sides there is no
     order, so what comes all the time makes no sequence. They
     never make a finding, or a warning, on their own.
     What counts as a failed sign-in is in the rule `SIGN-IN-USER`. The result of
     dsregcmd states no time and the name of its user, not the SID, so it never
     counts; the finding only names it.
   - `observation` and `hypotheses` (`evidence.rs`): what the lines show, and
     possible reasons with a pattern that confirms one or rules it out. `cause`
     stays how the lines are read. Each hypothesis names its source in the
     documentation; a pattern that matches every line is refused, because it would
     turn a guess into a proof.
   - Hypotheses are judged after the hits are assessed (`evidence::judge`), in one
     pass over the events that keeps indexes only. A finding is about cases:
     attempts of an app, runs in an MSI log, else single lines. An entry decides
     for the case it belongs to, never by time alone; lines of another user of the
     same app do not belong, and times are compared only on the same clock (both
     with a known zone, or both the local time of the device). Where attempts of an
     app overlap, a line belongs to none. Each device has cases of its own, so an
     entry of another one never comes into the choice. A message in a log of the Windows
     Installer ("Error 1722") decides only if the next result in its run is a
     failure and the first one: the installer goes on after some errors and writes
     others during the rollback. So the thinned out log keeps the next result and
     the actions started after such a message. With more than one failed run in an attempt, or a
     run after the failed one, each run is a case of its own. The numbers of cases are part of the
     report, so that one confirmed case does not stand for all. The result changes
     neither severity nor `confidence`, which is about `cause`.
   - Contradictions of the package (`contradict.rs`) are listed with both sides and
     without a verdict: exit code of the package and of the agent in one attempt, a
     failure shortly after a success with the same key (`contradicted_by`), and the
     stored state of an app against its last attempt. The stored state has no time,
     and the report says so. One that reports an earlier attempt is no
     contradiction, nor is one without a result (a new attempt waits or runs), a
     "not detected" that a later check shows as well, or the exit code of a removal
     the package ran before its installation. `check.rs` is something else: it looks for statements of the
     report itself that do not fit.
   - Which source is followed (`questions.rs`) is data as well:
     `data/source-order.yaml` has the questions and the order of their sources, each
     with its reason. `questions/read.rs` reads the last result of each source about
     one thing and one user, `judge` compares them. Of results about the same moment
     (the same attempt, or the minutes in the table) the best source counts, else
     the newer one. Entries of one source whose times cannot be compared both stay. A
     look at the device (`kind: state`) before a change (`change`) is out of date, however close; without a time it never stands against an entry
     with one. A `weak` source is followed only alone. Clocks that cannot be compared
     leave the question open. Users of an app are kept apart as in `users.rs`; the
     agent knows a user by an id and `dsregcmd` by a name, so they count as one only
     where the package has one of each.
   - An answer changes no finding, no severity and no state. It names the findings
     that rest on a source it does not follow. A contradiction whose two sides
     are listed in an answer is marked (`answered_by`) and shown there only; one side
     that a newer result replaced is not listed. `Remark` says what else has to be
     known, such as a newer attempt without a result.
   - `fix` (`advice.rs`) is one text or a list of steps with `effort` and `risk`. A
     step can name what answers it (`answered_by`), the hypothesis it removes
     (`fixes`) or facts it needs (`only_with`). An answer is an entry of the same
     operation, judged as for hypotheses, or a fact (`advice/facts.rs`), and it
     stands with its place instead of the step. In doubt the step stays and says
     why: the package has more than one input, archive or host name, or files next to
     a ZIP file; it knows more than one user, or does not show that the account that
     made it is the one signed in (settings of a user only); the fact is further from
     the last entry of the finding than `within`, or on another clock; one of the
     entries of the finding has no time, because that can be the last one; the package
     says different things, also where nobody knows when one of them was so. A rule needs one step that nothing
     can answer or hide, so a finding never ends up without advice.
   - Two devices can install the same app at the same time, so entries belong together
     only if they are of the same device (`devices.rs`, `Event::device`). Most logs do
     not name theirs; it goes by where a file comes from. One package is one device,
     whatever is packed in it and whatever names stand in it, because Autopilot renames
     devices. A folder or an archive holds more than one only if it holds several
     packages: ZIP files with a log of the agent, packages of the collector, or folders
     side by side that each have such a log and name different devices. Files given one
     by one are of one device unless logs of the agent come from different folders;
     next to a package nobody knows whose they are. Two packages are of the same
     device if both name it: the first of serial number, Intune device ID, Entra device
     ID and host name that both state decides. If they share a name and each has another
     one that the other does not know, that proves nothing: event logs can still have the
     name of the image both were installed from. If one does not name its device they
     count as two, and a hypothesis stays open. A placeholder of a masked package
     (`<host-1>`) is no name: the first device of every package is called that. Folders side by side without a name of
     the device count as one: a single folder must not lose anything. The step of an
     answer that another device would give stays, and says so. A fact that is no entry
     (a setting, a restart) needs more, see above: one input, one archive, one name.
   - The path of an entry begins with its input, or two unpacked packages would have the
     same paths and the same roots: a rotated copy would count twice, and the clock and
     the facts of one package would stand for the other. A file is called by its name, one
     folder by nothing; several folders, and files of the same name, get as much of the
     folders above as tells them apart (`input.rs`, `labels`).
   - A log next to its own package stays an input of its own, also where every line of it is
     in the package too. Its attempts are then listed twice, once for the package and
     once for "single files". The other way would be to drop equal lines; but then two
     devices that write the same line in the same second lose one, without a word. A
     second entry that says where it is from can be seen, a missing one cannot.
   - The time zone comes from the device itself too (#149): what a collector noted, its
     zone rule and the logs that state an offset count for the entries of the same device,
     in all of its packages. The devices are known before the times are resolved, so
     nothing has to be guessed for that. A device that says nothing keeps its local
     times: they stand in the common timeline as if they were UTC, with "?" behind them
     and `time_basis` `unknown`, just as text logs next to an event log do when it is
     read alone. Leaving them out or putting them at the end would hide them, and
     every other place would be a guess as well. The report has a gap for each of these
     devices, because `--tz` counts for all of them: the zone of one is to be corrected by
     reading it alone. The order against another device can then be off by hours; nothing
     but the timeline puts entries of two devices in an order.
     One exception is an assumption: files given one by one next to a single device use its
     clock, and it theirs (`Devices::clocks`), as before. Mostly such a file was copied from
     that device and has no zone of its own. It ends where both name themselves and are
     two, with more than one device beside the files, and where the offsets they state are
     more than an hour apart: that is not summer and winter of one zone. One that has
     its zone only from the other gets a gap that names both, so that no time
     has the zone of another device without a word. In everything else they still
     count for themselves.
     "?" and "local" are two statements: "local" stands only where no time of the
     whole report has a zone, so all of them can be compared by the clock on the wall.
     Next to a device with a known zone it is "?", also if the package read alone would show
     "local": the time is the same, but it must not be compared with those above and
     below it, and "local" would read as if it could.
     Day or month of an MSI log is decided by the logs of the same device too
     (`parse/msidate.rs`), with the same exception: two devices can have two formats.
   - The same holds for everything that is put together by app, name, code or time:
     attempts and what cuts them off, successes that resolve or contradict a failure,
     `correlate`, `follows`, `needs`, `matters_with`, series of installations, MSI logs
     and restarts. `Flow::on` gives an app as one device had it. The states and
     results the registry stores belong to the device of their file and are compared
     only with its logs; the same state in two packages of one device is there once. A remediation has an entry for each device too, with the runs,
     scripts and stored results of that device; only the name of a policy counts for
     all. A rule with `together` has its windows for each device and user, and what was
     there at a time (sign-ins, network, starts of Windows) is asked of that device.
     The same goes for what the package says as a whole: the questions of
     `questions.rs`, a pending restart, dsregcmd, `--last-run`, the network settings
     behind a finding, the list of restarts and what counts as a time in the future. A finding without
     entries carries the number of its device (`Hit::device`), so that two devices
     with the same one have two.
   - The list of apps and scripts has an entry for each device (`of_each_device`), not
     one with several outcomes. An entry is a whole: outcome, standing, attempts,
     account and last exit code belong together, and everything that lists or counts
     flows keeps working with it. One entry with the worst outcome would have to say for
     each of these fields whose it is. The price: `id` alone is no key any more, it is
     `id` and `device`. The entry is the one the device would have if it was read alone;
     only names of apps are taken from all of them. `device` is there only with several
     devices: the host name, else another name of the device, else the package; two that
     would be called the same get their package as well. The names of every device are
     known to the masker, not only those shown in the head. A chain (`chains.rs`) and a
     row of the timeline (`TimelineRow`) name their device the same way.
   - A finding that matches lines stays one for the same rule and app, with the hits of all
     devices; whose they are say its lines, and the short timeline has its first and last
     hit for each device. What decides about it (a success, a restart, a start of the
     agent) counts only on the device of the line.
   - The output of a tool has no time: it was read when the package was made. That
     moment is the last time of the package, or later if the collector or the time of
     the file says so. A file that is older than the package counts from its own time.
     With neither a time of the file nor one of the collector it answers nothing,
     because the logs can end days before the package was made. An entry without a time
     in a log answers nothing either: it can be as old as the log. The time of a file
     has no zone, so 14 hours to either side stay open.
   - The output of `netsh winhttp show proxy` is taken while the file is read, because
     its lines are no entries. Only a file that holds this output and nothing else
     counts; a script or a log with the same words does not.
   - `within` is a day unless the rule says otherwise. Proxy settings change rarely, and
     the answer names its time. Free space changes with every download, so the built-in
     rules give it two hours.
   - Order of the steps (`advice::Level`): 1 the log proves the cause (the finding is
     confirmed, or the hypothesis is), 2 facts of two sources or more lead to the step,
     3 assumption, 4 general troubleshooting. Within a level the fix comes before a
     `workaround`, then effort, then risk. With a step of level 1 or 2, also at a
     finding that says more exactly why the same installation failed, level 4 is
     named an addition. It is never left out.
   - Level 2 asks for sources that do not depend on each other. All files of one log
     are one source, and so is all that one facts file says: what is wrong there is wrong
     in both. The output of `netsh` and the log of the agent are two. The failure itself
     is not counted; it is what has to be explained.
   - The handoff (`--format llm`) has a limit. Advice that an earlier finding has word
     for word is replaced by a reference to the rule of that one: all of it, or what the
     package answers. A step a finding does not share is always written out.
   - A resolved finding has no steps. `fix` in the JSON report stays the text of the
     rule, `advice` is what holds for this package.
   Detectors (Rust) are reserved for checks a regex cannot express (state
   across lines, clock arithmetic, dsregcmd fields).
3. **Noise is suppressed by rules and data.** False positives are fixed with
   the rule's `not` pattern, a `noise`/`context` rule with a reason, or a
   code-table entry. No `if provider == …` in code.
4. **Order by evidence, not by name.** Lists the user reads first (findings,
   unmatched errors, the LLM export) are sorted by severity, time distance to
   the nearest blocker and frequency; findings that need action come before those
   to check first and before the rest. Unmatched errors also by age (historical
   ones last), by whether they name an app or update that failed in the package,
   and by whether their component gave the evidence of an open finding. Never by
   a hard-coded provider or event ID.
   Severity does not say what to do, so a finding has two more values
   (`action.rs`): its effect on the device and whether it needs action, with one
   sentence why. They follow from the rule and the state of the finding and are no
   score. The order of the tests: resolved, noise, cannot be answered, background,
   historical, without a time, then what the rule says. A rule without the fields
   is not guessed from its severity. For one failed installation the most exact
   finding about the last attempts decides, also for the findings above and below
   it.
5. **Nothing disappears silently.** Every limit (groups, rows, bytes) reports
   what it left out; unreadable input becomes a gap with its reason. An input
   of which nothing could be read stands in the head as well (`report.rs`, one
   sentence for every output), and the command line has an exit code for it: no
   finding is a result only where something was read. If a file in an input is
   damaged, too large or nested too deep, the head says how many next to "No
   blockers"; the exit code stays the same. Where nothing has to be done, the head
   says first what could not be read and what failed without an open finding.
   The finished report is read once more (`check.rs`): what contradicts the
   rest of it is a gap, too. The check knows only the report, not how it was
   made. Texts are shortened with `model::cut`, which leaves tokens whole.
6. **Show what no rule knows.** Event-log errors no rule covers are listed
   ("Unmatched errors"), next to the app deployment state and the OS/patch
   level, so a person or an assistant can find causes the rule set does not
   know yet.
   Groups of them are tied to one entry (`investigate.rs`) only by what the
   entries themselves show: the activity ID of a request, or the same provider
   and code within seconds. More than half of the entries on both sides must have
   their counterpart. Without either, two event IDs of a provider are tied when each
   entry of both is the next record to one of the other, at least three times; in doubt they stay apart, and the entry says what ties it.
   "Needs investigation" names at most five of the unmatched errors that are
   worth a look first. Each needs two signs that do not rest on the same thing:
   still active in the last 24 hours of the package; the app or update it names,
   or the part of Windows it belongs to, failed; an open finding rests on the
   same request or provider; repeated. Number and rate are one sign, never two,
   and with 100 different times or more in the last day being active is no sign of
   its own. A finding about the same thing, or one that does not say what it is
   about, is no second connection, a provider that reports about others is none at
   all, and closeness in time is not used. The order never follows the number, and
   one event ID with several codes gets a second place only after the others. The rate is measured by the time the event log
   reaches, not by the first and last entry; without it, it is unknown. Which
   providers belong to what is in `data/investigate.yaml`. The group is no
   finding: it changes no number, no exit code and not the head of the report,
   and says of every entry that its effect is unknown.
7. **Tests are synthetic and cover several scenarios.** Every mechanism is
   tested with invented data and with more than one failure scenario (for the
   handoff: a hotpatch/MSI case, a Win32 1603 install with failed detection,
   an ESP timeout caused by a certificate/policy step). Real log packages are
   acceptance runs outside the repository; their content (serial numbers,
   tenant, users, host names, product codes of a customer) never goes into
   code, tests, commits or issues.
8. **Private by default.** Reports and exports are masked unless the user
   turns masking off; the search masks its context the same way.
   - Secrets (`secrets.rs`) are replaced when a text is read, over the whole
     file or record and before anything is cut, split or normalised:
     `Event::message` holds the clean text, and everything derived from an
     event starts there. `Event::original` keeps the text of the package only
     where it differs, for Mask off (`Event::text`). A new output that shows
     `message` cannot show a secret.
   - Names (`mask.rs`) are replaced when a text is shown. `Masker::mask` runs
     the secret scan once more, so a text that came another way is covered.
   - What reads a file does not know the names yet and must not cut a text that is
     shown: `later::cut_later` marks where it ends, and `later::finish` cuts it there
     behind the masking. Four times the length and 256 characters are kept (messages
     of the event logs: the length and 256, there may be a million of them). Where
     the text was longer, the last 256 characters are never shown: they may end in a
     part of a name.
   - The account behind `/user:` or `/u:` is replaced before the addresses and
     the known names, which would take only a part of it. A plain word there
     counts as an account unless it is a path, a variable, a number or one of a
     few words (`true`, `all`). The one behind `/ru` of `schtasks` is taken the same
     way when the line holds the command or another of its switches (`-ru` belongs to
     other tools, too); there a word of every log stays even where it is given.
   - `schtasks` takes `/rp x`, `-rp x` and `/rp:x`, but no `--rp` and no `/rp=x`, and a
     password that begins with `/` or `-`. The value is masked with `/ru` on the same
     line, or `schtasks /create` or `/change`, however far apart they are. Only a
     switch of the command, `*` and a variable are no password. Lines that a shell
     reads as one command count as one line, up to 8 above and 8 below; the same
     holds for the account behind `/ru`.
   - All commands go on in the same way (`GOES_ON` in `secrets/forms.rs`): behind a
     caret or a backtick at the very end of a line, up to 8 lines between a switch and
     its value. A backtick that closes code in Markdown is told by the odd number of
     them before it. Behind such a mark only an entry of a log (a date, a time) is not
     the value; without one the line below `password:` is read as before. In a list
     of arguments (`'-Password', 'x'`) the next element is the value when it stands in
     quotes, also on the line below. The mark behind a value stays, or the lines
     below it would no longer belong to the command. A caret right behind a value
     without quotes joins it with the next line when that begins with neither a blank
     nor a switch: the rest is replaced as well (`mask_glued`).
   - Not covered: the backslash a Unix shell goes on behind, a value in quotes that is
     split over two lines by its command, and `net` given as a list of arguments
     (`'net', 'user', …`). Two routes in a list (`"/token", "Name"`) look like a
     switch with its value: the second is replaced.
   - `mask_text` keeps the number of lines; line numbers mean the original
     file.
   - UTF-16 in an ANSI text (`secrets/wide.rs`) begins with a Latin character and
     needs 8 of them. Others count while Latin ones follow, at most 64 in a row, or
     8 before there are 8 Latin ones: binary data has NULs, too, and each is tried.
     The rest of a file counts as well when it ends in such characters.
     Two bytes that hold the end of a line of 8-bit text end it: that text is read as
     it stands. Big endian text is found from its second byte on: its Latin letters
     read the same, any other letter only counts as one that belongs to the text. Not
     covered there: a value whose first letter is not Latin, it hides the name, and
     one with a letter whose second byte is a blank or a quote before a Latin one.
   - A value that is text only after decoding is scanned then: ETW values
     stay whole (up to 64 KB each) until the event is rendered and are cut to
     600 characters after the scan; registry strings written as bytes
     (`hex(2)`, `hex(7)`) are scanned in `parse/reg.rs`.
   - With Mask on, a hit of the search that exists only in the raw bytes of
     an evtx or ETL file is listed with the search term alone: the bytes next
     to it have no name to tell a secret by. In other binary files the text
     around a hit is scanned 4096 characters to each side before 90 are shown,
     64 KB where the text goes on. In a text longer than that the shown part
     may be the rest of a secret, and the term stands alone. It does so too
     next to an unmasked run of about 4000 characters without a blank (a token
     without a name), and on a line of nothing but 32 or more characters of
     base64: that may be a line of a private key.
   - A quote that is not closed on its line takes the value to the end of the
     line, or to the closing quote when it stands at most 8 lines and 4 KB
     further down and no new entry begins before it. A quote that closes
     something (`'password:' is missing`) opens no value.
   - A quote behind the name of a secret (`token="`) opens the value of that
     name. A value before it whose own quote is missing ends at that name, so
     that the second value is found too; the same for a name at the end of the
     line whose value stands below. When a blank or a mark follows the quote,
     it may as well close a value that ends like a name: the value goes on to
     the next quote then. Where both readings are possible, more is masked.
   - A value without quotes ends before the name of a secret that is glued to it
     only when the value of that name stands in quotes or goes on behind the
     blank: `token=abc|password="two words"`. Otherwise it goes as a whole, as a
     key in base64, a path or a query string may hold such a word. Behind a
     replaced token every glued name ends it whose own value is masked.
   - A private key without its end takes the lines behind it that hold only
     base64; of a line with text behind it (it was cut, a note follows) the
     base64 goes when it is a run of 32 or more with a digit or a sign in it.
     In a record such a key, or a quote that stays open, ends with its field.
     An element (`<Password>`) whose end stands in a later field takes the
     values of the fields between, not their names.
   - A value counts as masked already only when it holds nothing but
     placeholders: a token at the start of a longer value is replaced first,
     and the value still goes as a whole. A second pass leaves a masked text
     as it is. The one exception are texts with quotes that are never closed: a
     placeholder can turn a quote behind it into the end of an open value, and
     the second pass then takes more, never less. Repeating the scan until
     nothing changes would cost run time without a limit.
   - The text of a file is scanned once: when nothing was found while the
     package was read, search and Explorer take the same bytes in memory as
     they are. A text is copied only when something in it is replaced.
   - With Mask off, the text of the package comes back only where a line or a
     record of it is shown (`Event::text`). What is derived from the texts
     (flows, app state, remediation output, repeated errors, registry facts)
     has no secrets either way.
   - Known names are looked up word by word, not with one pattern of all of
     them: the number of names in a package has no limit.
   - A company known with a legal form (`AG`, `GmbH`, `Ltd.`, ...) gets its
     placeholder without it as well: installers, services and folders leave the
     form out. The rest must have 7 characters and one word that is neither
     ordinary (`COMPANY_WORDS`) nor part of standard file names. These short
     forms are replaced last, so that accounts and hosts with the same word in
     them keep their own kind.

## How certain a statement is (`certainty.rs`)

- **Time of an entry.** `TimeBasis::of` turns the zone the timeline settled on
  (`TzBasis`) and a missing time into one word for the JSON report, at evidence and
  timeline rows. It is taken from the event, never read back from the shown time.
- **End of a file.** `cut_text` and `cut_event_log` look at the form of the last entry
  only: a CMTrace record without its end, a line that breaks off in the date and time
  the entries before it have, an MSI line without its closing bracket, an event log
  shorter than its header says. A missing line break says nothing. The gap is of the
  kind `cut`. For a single entry it names no source, because a gap with a source
  lowers the findings that rest on it, and one entry that was just being written is no
  reason for that. Archives and files that cannot be read have their own gaps
  (`input.rs`); another gap about the same file wins.
- **Order of two entries.** Where a mechanism draws something from the order of two
  entries it hands the pairs to `rest_on` (one of them is enough for the statement: a
  success, a restart, something near) or to `doubt` (the statement is that there is
  none). `Hit::open_order` keeps the pairs that cannot be told, `uncertain_order` makes
  one sentence of them, which ends `assessment` and so stands in every output. A pair is
  open if one side has a known zone and the other not, they are from two files and at
  most `ZONE_SPAN_HOURS` apart; `restarts/needed.rs` uses the same number. Two times
  without a zone are both the local time of the device and count as comparable, as in
  `evidence::clock`: a package without any zone would otherwise doubt every finding. The
  sentence changes nothing else: the finding keeps severity, state and confidence.
- **What settles an order.** The sentence is for a statement that could be wrong, not for
  every pair that is open. One certain pair is enough for "resolved", "restarted" and
  "near a failure". "Still open" is certain as soon as a failure of the same thing on
  another clock is behind every success. A restart during an installation is certain if
  any start in that time is, for example the one the agent logs on its own clock.
- **Two decisions.** (1) Two local times in two files are compared without a word. A tool
  that writes UTC without saying so would be put in a wrong order there; this is the
  price, because nothing in such a line tells it from local time and a warning that
  stands at every finding is read by nobody. The report says once that the zone is not
  known (gap "Time zone of the logs" or "of the text logs", with several devices
  for each of them). (2) Lost blocks of an event log name their source, so
  what rests on that log can lose one level of confidence. Whole blocks hold many
  events, and a success or a restart may be among them; a single entry that was being
  written is not in the same class. The header of a log in use is behind what is in the
  file, so a copy of it is longer than its header says, not shorter.
- **Remediations and Patch My PC.** Their runs come from one log or from logs with a
  common clock, so the sentence is rare there; it is asked for all the same, because the
  result can stand in another log. A Patch My PC failure that is resolved without a line
  that proves it (`back_event`) has no pair and says nothing about its order.

## App attempts (IME Win32/WinGet apps)

`flows.rs` reads the lines, `attempts.rs` is the state machine over them.

- Stages: Detection → Applicability → Download → Installation → Exit code
  (`Result` for WinGet apps, which have none) → Detection afterwards. An attempt
  only moves forwards; a line of an earlier stage begins a new one. A check
  without download or installation is no attempt.
- An attempt is known by app, revision and session. The session is the
  `userId` of `Processing user session N` on the same thread; the revision
  comes from the handler lines or the `IMECache\<app>_<revision>` folder. A
  thread keeps app and session over the rotation of its log, but not over a
  restart of the agent.
- Platform scripts (`[PowerShell]` lines) are followed per thread as well, but a
  run may change it: `Processing policy with id` in one thread, `The policy
  needs be run as ...` up to `policy result = ...` in another. The second line
  opens a run where none waits for its account; the result line names the script
  and corrects a run that was taken for another one. Without it nothing is said.
- What was open ends with `[V3Processor] Processing subgraph with app ids: …`
  (the agent begins to process the app) and with a start of the agent. A second
  launch inside one handler (return code "Retry") is an attempt of its own.
- Without a name a flow has a `hint`: platform scripts by the transcript in
  `AgentExecutor.log`, apps by the start of a session in the log of
  PSAppDeployToolkit (`[<package>] setup started.` in 3.x, `install started.` in
  4.x) together with `IMECache\<app id>_<n>` in the same session. The newest wins;
  a name from the logs or a names file stands in front.
- `unknown` when a stage that has to be there is not in the logs: start of the
  installation, result of a download, exit code, detection after a successful
  exit code, or whether it was an uninstallation. The stage is named. A failed
  exit code needs no detection afterwards.
- Between download and installation the agent runs the detection once more.
  When no installation follows, that detection belongs to the next check.
- Exit code of a PSAppDeployToolkit log: it belongs to the installation of the
  agent that is running, if there is exactly one. Alone it is an attempt whose
  detection afterwards is missing.
- Applicability: the requirement lines before the result
  (`applicationRequirementMetadata…, applicability: X`, `Checked … result of
  requirementMet: False`) name what was not met.
- Older agents have no handler lines: `ExecManager: processing targeted app
  (name='…', id='…') with intent=N`, `===Step=== Start to Present app <id>`,
  `Detection rules`, `Check applicability`, `Check Extended requirement rules`,
  `Download`, `Execute retry N`, `Detection rules after Execution`. The result
  is the `Completed detectionManager …, applicationDetectedByCurrentRule` lines
  below a step; every rule has to be met. Wording from a public log: Niall
  Brady, "Troubleshooting application deployment failures during the Enrollment
  Status Page" (2020,
  <https://www.niallbrady.com/2020/06/10/troubleshooting-application-deployment-failures-during-the-enrollment-status-page-for-windows-autopilot/>).
- Relations: `FlatDependencies` of a policy (`Get policies = […]`), `Type` 0
  dependency, 1 supersedence; `Action` 0 the app has to be there, 10 it is
  installed first, 100 update. Observed next to what the agent did, not
  documented; other numbers are shown as numbers.
- Stored state (`Win32Apps\<user>\<app>_<revision>\EnforcementStateMessage`): it
  carries no time. It is connected with the last attempt of the same revision
  and session whose error code agrees (the code the agent reported, the exit
  code, its HRESULT, or 0x87D1041C for "not detected after the installation").
  The zero GUID is the device; a state of the device is not connected with an
  attempt in the session of a user, although both can be the same installation.

An installation that stands in both logs is one attempt: an exit code of the
package belongs to the installation of the agent that is running. With two of
them it is left to the agent; after a restart of the agent it ends the one that
was cut off (within an hour); one that the agent repeats within a minute without
a start in its log is the same.

Findings of failed attempts (`installs.rs`): attempts of one app for one user with
the same exit code and no success in between are the same failure and have one main
finding, the most exact of those that report every one of them. What only some
of the attempts show, as the failed action of the one MSI log that is left,
stands under it. So the finding ends where the flow says that the app failed
last. When the installer succeeded and the detection afterwards does not find the
app, the report of the agent belongs to the attempt it follows, up to the
beginning of the next one. What failed before the last success of the app is a
finding of its own, and resolved, also when the app failed again later.

Whose success counts (`users.rs`): an app that is installed for the device
(`execution` of the attempt is SYSTEM) is there for everyone. A failure in the
context of a user is over only when the same user got the app, or when it was
installed for the device. The session alone does not decide it: the agent works for
a user also when it installs for the device. Where no line names the account, users
the logs tell apart are kept apart. That can leave a failure open that is over; the
other way round a failure would be called resolved although nothing in the package
shows it. A failure without a user and without an account ends with any success,
as does every failure if the logs show the app for one user only. The outcome of a
flow stays the one of the last attempt; `still_failed` names the users it does not
hold for.

Series (`repeats.rs`): installations of one app, revision and session, 5 within
7 days (`repeat` of the rule). Attempts of the package log alone are grouped by
the name of the package and the user it ran as. If all of a series ended the same
way, that decides the rule; one way that is a series of its own goes before a
mixture.

## Failure chains (`chains.rs`)

A chain is the same steps in the same order in several attempts. It says what was
observed, never why: no wording of it names a cause, and it changes no finding.

- **Subject.** Attempts of one app, or installations of one update. Patterns between
  components without a common subject are not searched for: with enough entries some
  repeat by chance. An enrollment has no chain. Its entries name neither an id they
  share nor where one enrollment ends and the next begins, so the attempts would be a
  guess. Remediations have their own list of runs and their own rule for repetition.
- **Step.** An entry a rule reports, noise left out, with the code in it or the failed
  action of the installer. The same rule with another code is another step. The
  detectors for a missing detection and a restart in between count once, at their last
  entry in the attempt. Other detectors are none: a finding about a series
  depends on how many attempts there are, and would then make the chain it is part of.
- **Repetition in an attempt.** The same step again right behind itself is one step
  (`count` has the entries), as is an entry whose rules are all in the step before it, or
  the other way round: two lines about one exit code. A step that comes back after
  another one (A, B, A) is a new step. An order with it is not the one without it.
- **Same moment.** Logs write seconds. Entries of one second in different files have no
  known order and are one step together. Within a file the order of the lines counts; if
  it is against the order of the times, the attempt is not compared.
- **Two steps, two attempts** make a chain. One step has no order, and a repeated single
  failure is a finding already (`repeats.rs`). Two attempts are enough because nothing is
  concluded from the number, and the number is in the first line.
- **Equal means equal.** All steps, their order, their codes and how the attempt ended.
  An attempt with a step more or less, or in another order, is not part of the chain. It
  is counted (`other_runs`) and not described as a variant: that a step is missing in the
  log does not say that it did not happen.
- **Never together:** another device (`Event::device`), session, account, revision,
  action, or clock (zone known or not). Packages that lie unpacked side by side and do not
  name their devices count as one device in `devices.rs`, so that a single folder loses
  nothing. A chain would put two devices together there, so where such logs lie in several
  folders, all of its entries have to come from the same part of the package (the first
  folder below the one these have in common). Archives inside of a package are of its
  device and make no parts. Two packages that name the same device are one row
  of attempts. With several devices each chain names its own, and counts only the attempts
  there that were not compared; a chain from one of several places in a package says which
  logs it is from.
- **Attempts that end well** are compared as well: a step that fails in each attempt and is
  made good each time is a repetition somebody wants to see, and to leave it out would say
  that the attempts with these steps all failed. The title stays "Failure chains",
  because every step is something a rule reports. So that nobody reads the
  attempts as failed, the first line of such a chain says that they succeeded, and it
  stands behind all chains that fail, however many attempts it has.
- **Not compared** (`not_compared`): an attempt that only the log of the package shows and
  not the one of the agent (nobody says for whom it was and which revision; in packages
  whose agent log is short these are nearly all), one whose state is unknown, whose log begins
  with it or ends with it (unless it has the detection before or after, the first and the
  last stage; each file counts for itself, because another log of the agent or a rotated
  one does not say what is missing in this one), that overlaps with another one of the app, whose user is not named although
  there are several, or of an app with a reported entry without a time. Rotated copies are
  merged before (`timeline::merge`), so they count once.
- **Updates.** Windows says how an installation ended (events 19 and 20), but its start
  is not kept. So one goes from the result before it to its own, over the entries that
  name the same update, and the first one of each update on a device is not compared.
- **In the handoff** five chains stand before the lists of apps and attempts. At the size
  limit they push out rows at the end of those lists, about 3 KB of 190. That is wanted:
  a chain says in four lines what a reader would have to put together from many attempts,
  and the head of the handoff says that the end of the sections was cut.
- **In the timeline.** A chain adds no row to a timeline that is complete. One that is cut
  has the oldest rows, and a chain is often at the end: so the entries the listed attempts
  lead to are there behind the limit as well (at most ten attempts of 20 chains), and the
  heading says so. Its rows stay where they are and get a mark
  with the number of the chain, the attempt and all attempts, and a line at the edge, so
  colour is not needed. What belongs to the chain as a whole stands once above the
  timeline. Links and buttons only, so the keyboard reaches both directions; folded
  parts and rows hidden by the filter open when one leads there.
- **Cost.** One pass over the entries and a sort of the attempts per app.

## Remediations (IME HealthScripts)

Series (`remediations/loops.rs`): a remediation with exit code 0 followed by a
run of the same user and version that is not compliant again. A compliant run, a
run without remediation and a failed one end the series.


What the client keeps, and what `remediations.rs` reads:

- `HealthScripts.log` (CMTrace). A run starts with `[HS] ProcessScript
  PolicyId: <policy>`. Every script start inside it writes `[HS] Processing
  policy with id = <policy>`: up to three per run (detection, remediation,
  detection afterwards). Only logs without `ProcessScript` lines use that line
  as the start of a run. `err output = …` / `std output = …` come before the exit
  code of their script; older variants after it. Results: `[HS] exit code of the
  script is N`, `[HS] the pre-remdiation detection script compliance result for
  <policy> is True|False` (typo as written by the IME), `[HS] remediation script
  exit code is N`, `[HS] the post detection script result for <policy> is
  True|False`; the detection afterwards has its exit code only in `[HS] Returned
  exitcode from child process is N`. After a remediation script with another exit
  code than 0 the IME runs no detection.
- The entries of two devices are read apart (`remediations::build`): both write the
  same policy to a file of the same name, often in the same thread and minute. A
  sidecar file (script, registry) belongs to the device of its package.
- A run ends with its result or when the runner goes on (`inspect … schedule`,
  `Runner`, `starting to send report`). Later lines of the thread belong to no
  run. The `new result = {…}` lines of all policies follow after the last run;
  each belongs to the `PolicyId` it carries and only fills gaps.
- The state is that of the last run with a result; a run without one (log ends,
  restart) does not replace it. The normal call of `agentexecutor.exe` names a
  file `<guid>_PreDetectScript.timeout`: a timeout needs an explicit event.
  Error output alone is no error state. A `ParserError` in the error output of
  the script itself with an exit code other than 0 is a script error: the script
  never ran. `failed to get exitcode` makes the IME go on with exit 0; the real
  exit code comes from `AgentExecutor.log`, connected by the GUID of the output
  files. The same way the whole output of a script is shown (up to 2048
  characters): `std output` in `HealthScripts.log` is only its last line.
- `RunAsAccount`: 1 system, 2 user. `RemediationStatus` (observed): 1 fixed,
  2 detection afterwards still not compliant, 3 remediation script failed, 4 no
  remediation run. With 2, `RemediationExitCode` is not the exit code of the
  script.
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
- The display name is not on the device: the policy response in
  `HealthScripts.log` has a field `DisplayName`, but it is `null`. It comes from
  a names file (`--names`, Graph export of `deviceHealthScripts`).
- Without a name `script_log` tells what a remediation is about: the file name
  of the transcript its script writes (`Start-Transcript` prints the path into
  the output). It depends on how the scripts are written, so it is shown next
  to the id and never as the name.
- `lookup` is there without a name only: the query for this one id and the facts
  to recognise it by. It is built from the masked texts; the id stays readable
  with Mask on, or nobody could look it up.

Sources: Microsoft Learn, "Use Remediations to detect and fix support issues"
(<https://learn.microsoft.com/en-us/intune/device-management/tools/deploy-remediations>);
scloud.work, "How to troubleshoot Intune remediation scripts locally"
(<https://scloud.work/en/how-to-troubleshoot-intune-remediation-scripts-locally/>,
IMECache folder, `Reports\<user>\<policy>\Result` with `*Output` fields);
Graph resource `deviceHealthScript` (beta,
<https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-devicehealthscript?view=graph-rest-beta>).

## Restarts

`restarts.rs` answers what a package says about restarts of the device.

- **Pending** comes from `reboot.pending` in the `system.json` of norn-collect,
  of the newest package of a device if there are several. With several devices the
  head has one state: "yes" if one of them waits, else a weak sign, else "unknown" if
  the package of one does not say it. The names of the signs are in
  `SIGNS`; a sign that is set and not in the list counts as a strong one. The state
  is "no sign" only if both marks of Windows itself (servicing and Windows Update)
  are in the file as false and no sign is null: norn-collect writes null for a sign
  it could not read. Everything else that is missing is "unknown". Before its first
  release it wrote false for such a sign as well, the text says so.
- **3010 without a restart after it** (`restarts/needed.rs`) reads the agent, the
  toolkit and the Windows Installer. Lines are one installation if they are in the
  same attempt of an app or in the same run of the toolkit, or if that run names
  the log of the installer and spans it; the same time joins nothing. Without a
  System log there is no finding, and none for a line without a time zone up to 14
  hours before or any time after the last start of Windows: it can be off by that.
- **Shutdowns** (`restarts/shutdown.rs`) are spans in `Boots`: from the request
  (User32 1074, if the shutdown follows within 5 minutes) or else the first of
  Kernel-Power 109, event log service 6006 and Kernel-General 13, up to
  Kernel-General 12. Both ends must be in the System log. 41 or 6008 at the start
  means a crash and there is no span; fast startup and hibernation write no 12 and
  give none either; a shutdown without a start for 30 minutes and then more entries
  of one begins anew. A request between 5 minutes and 2 hours before the shutdown is
  named with its time and not called the one: updates that are configured on the
  way down take that long, and a request can be called off.
- A hit of a rule with `network`, `installation` or `resolved_by: app` in such a
  span gets a sentence, a line whose time zone is unknown never. The span lowers
  nothing: `resolved_by` alone moves a hit to context, by a later success of the
  same app for the same user. A network rule without `resolved_by` therefore keeps
  its severity, since nothing in the package can prove it over.
- **Restarts and updates** (`restarts/list.rs`): an update is `recorded` with the
  first start after an entry that says it needs one. Entry and installation are the
  same update by KB number, without one by the whole name. That it needed the
  restart does not make it the reason: who asked is a sentence of its own, from
  User32 1074. `near in time only` is used when Windows Update asked and nothing is
  recorded; it never adds a cause. The 50 newest restarts are listed,
  the 10 newest with 3 updates each in the handoff.
- Servicing event 4 and Windows Update 21 and 22 say in their message that a restart
  is required to complete the update (Microsoft Learn, "Event ID 21" and "Event ID
  22 — WUA Update Installation"; Windows 11 has the same messages). 21 and 22 were
  not in a real log so far; the names of their fields are those of the provider.
- PendingFileRenameOperations alone is a weak sign with a rule of its own
  (context): many programs leave entries there.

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
  older version is installed (the update applies). A
  product code between name and version (`<app>* {guid} <version>`) is a field
  of its own. State per app/version from the last result of each purpose and the
  last installation. The version checked last is the current one (of versions
  checked side by side the higher one); all others are history. An app is
  "no longer found" from the first check that misses it, and no longer checked
  when its last check is 7 days older than the newest one in the package.
- `PatchMyPC-ScriptRunner.log` (CMTrace): runs from `Starting ScriptRunner`,
  `MainFile is: …`, `Vendor Name: …, Version: …, Product Name: …`, `Working
  directory: …\IMECache\<app id>_<n>`; 2.1.33 `Running update file: …` / `Update
  file has run, exit code is: N`, 2.1.67 and later `Starting to install using
  [MainFile: …]` / `Installation finished. Exit code: N`; `End of installation.
  Exit code is: N`, `End of Script Runner. Exit code is: N`.
- Several devices are read one after the other (`pmpc::of_device`): the same app is
  checked and installed on many of them, by runners that can write at the same time.
- Installation → app: same version and best fitting name (product and app names
  differ: "Fabrikam" / "Fabrikam Graphics"); without a version the file name;
  without a fitting name the only update that applied in the 24 h before.
- Times are local without zone. The branding log writes a constant `+000`
  behind the local time (compared with the file time in a real package).
- Install logs: MSI verbose (`Product: … --`, `success or error status: N`).
- Day/month order of the MSI header: `parse/msidate.rs`.
- Other `timestamp | text` logs in these folders (e.g. custom remediation
  logs) are read by the generic plain-text reader (ISO/US/German timestamps).
- Masking: `Context:<host>$` and `Device name:` → host, `Context:<domain>\<user>` → user.

## Window (crates/norn-app)

- The policy in `tauri.conf.json` allows styles only from `app.css`. A style
  attribute in HTML that `app.js` writes is dropped without a message in the
  window: use a class, or `element.style` for values that are computed.
  `scripts/check.sh ui` refuses the attribute.
- A command that is not `async` runs on the main thread, and the window does not
  answer until it returns. File dialogs are asked for with `file_dialog`, from
  `async` commands only. The frontend allows one at a time and says so on a second
  click; everything else stays usable meanwhile, also opening another package.
  `export` renders the report before it asks for the file name, so the file holds
  what was open at the click. Canceling changes nothing, a failed write is shown
  with the path, closing the window closes the dialog and writes nothing.
