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
