#!/usr/bin/env python3
"""Render docs/RULES.md from rules/builtin.yaml and data/source-order.yaml of norn-core (python3 -I tools/gen_rules_md.py)."""
import os, sys
import yaml  # PyYAML

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rules = yaml.safe_load(open(os.path.join(root, "crates/norn-core/rules/builtin.yaml"), encoding="utf-8"))
order = {"blocker": 0, "warning": 1, "context": 2, "noise": 3}
rules.sort(key=lambda r: (order[r["severity"]], r["id"]))
out = ["# Rules", "",
       "Generated from `crates/norn-core/rules/builtin.yaml` by `tools/gen_rules_md.py`. "
       "This page lists the rule texts as they ship.", "",
       f"{len(rules)} built-in rules. Every rule carries its own test cases (`tests.match` / `tests.no_match`), "
       "checked by `cargo test` and by `norn-trace rules`.", "",
       "## Format", "", "```yaml",
       "- id: MY-RULE                 # unique; a rule in --rules DIR with the same id replaces the built-in one",
       "  severity: blocker           # blocker | warning | context | noise",
       "  effect: limited             # none | limited | blocks | unknown: what it does to the device while it is",
       "                               #   open (default: unknown)",
       "  action: \"yes\"               # \"yes\" | \"no\" | check first: whether somebody has to do something while it is",
       "                               #   open; without it: check first, for context and noise no",
       "  action_reason: \"...\"       # why, in one sentence",
       "  rank: 0                     # optional: higher = listed first within the severity",
       "  subject: '(?i)Process:\\s*(\\S+)' # optional: capture group 1 names the affected thing in the title",
       "  correlate:                  # optional: attach events in a time window around each hit",
       "    regex: '(?i)...'           #   events matching this, any source",
       "    before: 5                  #   minutes before (default 5)",
       "    after: 15                  #   minutes after (default 15)",
       "    found: \"{n} of {m} ...\"   #   sentence if there are such events, `none:` if not",
       "  follows:                    # optional: mark as probable consequence of earlier rules",
       "    rules: [OTHER-RULE]        #   if one of them hit up to `within` minutes earlier",
       "    within: 180                #   minutes (default 180)",
       "  contradicted_by: { within: 5, not: '...' } # optional, needs resolved_by with regex and key: a hit up to",
       "                               #   so many minutes after such a success is listed as contradicting evidence",
       "  resolved_by:                # optional: a later success moves the hit to context",
       "    app: true                  #   the app flow shows success afterwards",
       "    regex: '...'               #   success event, any source",
       "    key: '...'                 #   capture group 1 must be equal in hit and success",
       "    same_file: '...'           #   a later line of the same file reports success",
       "                               # correlate, follows, resolved_by, needs and restart compare times: where the zone",
       "                               #   of one is not known and the order cannot be told, the finding says so",
       "                               # with several devices in the input, all of them and matters_with stay on the device of the hit",
       "  needs:                      # optional: the severity holds only near a hit of these rules",
       "    rules: [OTHER-RULE]",
       "    within: 60                 #   minutes before or after; otherwise context",
       "    without: \"...\"           #   sentence for that case",
       "  needs_sources: [system-log] # optional: ids of data/areas.yaml the conclusion needs; missing, damaged or",
       "                               #   cut off, the finding is rated one level lower",
       "  matters_with: [OTHER-RULE]  # optional: noise unless one of these failed with the same code",
       "  matters_with_text: \"...\"   #   what these rules stand for",
       "  confidence: probable        # confirmed | probable | possible: how well a hit supports the cause",
       "  repeat: { count: 5, days: 7 } # for the detectors of series: from how many on; days is not used for",
       "                               #   remediations, they count runs in a row",
       "  installation: exit-code     # optional: reports a failed installation: action | exit-code | toolkit |",
       "                               #   agent | detection, how exactly it says why; per attempt the most exact finding is the main one, the others",
       "                               #   stand under it",
       "  restart: true               # optional: say whether Windows was restarted afterwards",
       "  network: true               # optional: name the proxy settings found in the package",
       "  code_context: windows-update # optional: code table of the component, shown after the general text",
       "  reason: \"...\"              # required for context and noise: why it is not a problem",
       "  title: \"...\"",
       "  match:",
       "    regex: '(?i)...'           # on the first 4 KB of the record",
       "    not: '...'                 # optional exclusion",
       "    source: '^(appworkload)$'  # optional: logical source (rotation suffix removed)",
       "    component: '...'           # optional: CMTrace component (ETL: provider name)",
       "    level: warning             # optional minimum level",
       "    context: user              # optional: system | user | elevated | not-elevated: who ran it; lines of an",
       "                               #   app attempt or remediation run that names no account are no hits, but a gap",
       "  # or instead of match: detector: <built-in detector>",
       "  # or instead of match: entries of several components that count only together. Such a rule is a",
       "  # warning or context with confidence possible; what stands close together in time is no cause.",
       "  # With several devices in the input the groups have to be of the same one.",
       "  together:",
       "    at_least: 2                # different groups that have to stand together (default 2)",
       "    within: 60                 # minutes from the first to the last of them (default 60, at most 1440)",
       "    user:                      # optional: all of it is about the same user. An entry that names its user is",
       "                               #   about this one, any other about the only user signed in at that time;",
       "                               #   without either it does not count, and the finding says so",
       "      name: a signed-in user   #   what is there, for the sentence",
       "      source: '^evtx:system'   #   the event log that says who came and went",
       "      provider: Microsoft-Windows-Winlogon",
       "      begin: [7001]            #   event IDs; a start of Windows ends it, too",
       "      end: [7002]",
       "      field: UserSid           #   the field that names the user by SID",
       "    only_while: []             # optional: a list of the same form; an entry does not count while the thing is",
       "                               #   known to be missing (nobody signed in rules an entry out by itself)",
       "    passing:                   # optional: nothing but these codes, each time over within one window, is context;",
       "                               #   so is a finding that has too few groups left without those",
       "      codes: [0x80072EE7]",
       "      text: \"...\"             #   the sentence for it",
       "    linked_by:                 # needed with a supporting group: what ties it to the others, besides `names`",
       "      same_codes: [[0x80072EE7, 0xCAA82EE7]] # lists of codes for the same error",
       "      times: 3                 #   or a sequence: so many times in the same order",
       "      minutes: 5               #   within so many minutes",
       "    groups:                    # one line per group in the finding",
       "      - name: \"...\"",
       "        rules: [OTHER-RULE]    #   the hits of these rules, unless resolved, noise or unsure; and/or:",
       "        match: { regex: '...', source: '...' } # the same fields as `match` above",
       "        codes: [0x80070005]    #   optional, with match: only entries with one of these codes",
       "        before_sign_in: 2      #   optional: an entry up to so many minutes before a sign-in is about this user;",
       "                               #   not known if somebody else is signed in or signs in, too",
       "        supporting: true       #   optional: about the device; counts only with a link to the other groups and",
       "                               #   never makes a finding of its own, with one other group it is context",
       "        names: '(...)'         #   optional, supporting: the name in capture group 1 is such a link",
       "        tests: { match: ['...'], no_match: ['...'], source: 'evtx:system' }",
       "  observation: \"...\"         # optional: what the lines show, without how it is read (that is `cause`)",
       "  operation: 'id=(\\d+)'       # optional, with hypotheses: capture group 1 names the operation of a line that",
       "                               #   belongs to no attempt of an app; it must be equal in hit and entry",
       "  hypotheses:                 # optional, needs `observation`: possible reasons. An entry of the same operation",
       "                               #   (attempt of an app and user, run in an MSI log, or `operation`) confirms one or",
       "                               #   rules it out; an entry that is only close in time never does",
       "    - text: \"...\"             #   one sentence",
       "      refs: [https://...]      #   required: where it is documented",
       "      confirmed_by: { regex: '...', source: '...' } # the fields of `match` except context; at least one",
       "      ruled_out_by: { regex: '...' }  #   of the two. Both for the same operation: a contradiction, no cause",
       "      before: 60               #   minutes before a hit in which the entry can stand (default 60)",
       "      after: 60                #   minutes after it (default 60)",
       "      tests: { confirms: ['...'], rules_out: ['...'], neither: ['...'], source: msi }",
       "  cause: \"...\"", "  fix: \"...\"                 # one text, or a list of steps:",
       "  # fix:                        # what the package answers is shown instead of the step. At least one step",
       "  #                             #   has to be without fixes, only_with and answered_by",
       "  #   - step: \"...\"             #   what to do",
       "  #     effort: low             #   low | medium | high",
       "  #     risk: none              #   none | low | medium | high: what it can break",
       "  #     workaround: true        #   optional: goes around the cause; stands behind what removes it",
       "  #     general: true           #   optional: fits many failures; only an addition once a better step is there",
       "  #     assumption: true        #   optional: looks for the cause, also where the finding itself is confirmed",
       "  #     fixes: \"...\"            #   optional: text of the hypothesis it removes; only where that one is confirmed",
       "  #     only_with: [winhttp-direct, user-proxy-set] # optional: only where the package has all of these facts",
       "  #     answered_by: { fact: winhttp-proxy, within: 1440 } # optional: minutes between the last entry of the",
       "  #                             #   finding and the fact (default 1440), not for restart-since and system-log",
       "  #     answered_by:            #   or an entry of the same operation, as for hypotheses",
       "  #       regex: '...'          #   also: not, source, component",
       "  #       says: \"...\"           #   what such an entry tells",
       "  #       before: 60            #   minutes before and after an entry of the finding (default 60)",
       "  #       after: 60",
       "  #       tests: { answers: ['...'], neither: ['...'], source: msi }",
       "  # facts: winhttp-proxy, winhttp-direct (it has none), user-proxy, user-proxy-set (there is one),",
       "  #   free-disk-space, restart-since (Windows was started after the last entry), system-log (covers it)",
       "  refs: [https://...]",
       "  tests: { match: ['...'], no_match: ['...'], source: appworkload, component: '...', context: user }", "```", "",
       "Built-in detectors: `soft_reboot_without_reboot`, `reboot_during_install`, `detection_after_success`, "
       "`time_jump`, `dsreg_not_joined`, `dsreg_no_prt`, `dsreg_no_mdm`, `remediation_failed`, `remediation_script_error`, `remediation_failed_before`, `script_stderr`, `script_stderr_exit_0`, `app_repeated_install`, `app_repeated_not_detected`, `app_repeated_failure`, `remediation_repeated_set_back`, `remediation_repeated_unknown`, `msi_newer_version`.", "", "## Built-in rules", ""]
for r in rules:
    out.append(f"### {r['id']} — {r['severity']}")
    out.append("")
    out.append(f"**{r['title']}**")
    out.append("")
    if r.get("reason"):
        out.append(f"- Severity reason: {r['reason']}")
    need = {True: "yes", False: "no"}.get(r.get("action"), r.get("action"))
    out.append(f"- Effect: {r.get('effect', 'unknown')}. Action needed: {need or 'not said'}. {r.get('action_reason', '')}".rstrip())
    m = r.get("match") or {}
    if m.get("regex"):
        out.append(f"- Match: `{m['regex']}`")
    if m.get("not"):
        out.append(f"- Not: `{m['not']}`")
    if m.get("source"):
        out.append(f"- Source: `{m['source']}`")
    if m.get("context"):
        out.append(f"- Context: {m['context']}")
    if r.get("installation"):
        out.append(f"- Failed installation: {r['installation']}")
    t = r.get("together")
    if t:
        same = " for the same user" if t.get("user") else ""
        out.append(f"- Together: at least {t.get('at_least', 2)} of these groups within {t.get('within', 60)} minutes{same}")
        for g in t["groups"]:
            m = g.get("match") or {}
            by = [f"rules {', '.join(g['rules'])}"] if g.get("rules") else []
            by += [f"match `{m['regex']}`"] if m.get("regex") else []
            by += [f"source `{m['source']}`"] if m.get("source") else []
            by += ["codes " + ", ".join(f"0x{c:08X}" for c in g["codes"])] if g.get("codes") else []
            also = " (supporting, only with a link)" if g.get("supporting") else ""
            out.append(f"  - {g['name']}{also}: {'; '.join(by)}")
        for s in t.get("only_while") or []:
            out.append(f"  - Entries without {s['name']} do not count")
    if r.get("detector"):
        out.append(f"- Detector: `{r['detector']}`")
    if r.get("observation"):
        out.append(f"- Observation: {r['observation']}")
    out.append(f"- Cause: {r['cause']}")
    if r.get("operation"):
        out.append(f"- Same operation: `{r['operation']}`")
    for h in r.get("hypotheses") or []:
        out.append(f"- Hypothesis: {h['text']}")
        for key, word in (("confirmed_by", "Confirmed by"), ("ruled_out_by", "Ruled out by")):
            if h.get(key):
                p = h[key]
                more = "".join(f", {k} `{p[k]}`" for k in ("not", "source", "component", "level") if p.get(k))
                out.append(f"  - {word}: `{p['regex']}`{more}")
        out.append("  - Documented: " + " ".join(f"<{x}>" for x in h["refs"]))
    if isinstance(r["fix"], str):
        out.append(f"- Fix: {r['fix']}")
    else:
        out.append("- Steps:")
        for s in r["fix"]:
            notes = [f"effort {s['effort']}", f"risk {s['risk']}"]
            notes += [w for k, w in (("workaround", "workaround"), ("general", "general troubleshooting"), ("assumption", "looks for the cause")) if s.get(k)]
            if s.get("fixes"):
                notes.append(f"only where confirmed: {s['fixes']}")
            if s.get("only_with"):
                notes.append("only with " + ", ".join(f"`{x}`" for x in s["only_with"]))
            a = s.get("answered_by") or {}
            if a.get("fact"):
                notes.append(f"answered by `{a['fact']}`" + ("" if a["fact"] in ("restart-since", "system-log") else f" within {a.get('within', 1440)} minutes"))
            if a.get("regex"):
                notes.append(f"answered by an entry `{a['regex']}`" + (f", source `{a['source']}`" if a.get("source") else ""))
            out.append(f"  - {s['step']} ({'; '.join(notes)})")
    for ref in r.get("refs") or []:
        out.append(f"- Ref: <{ref}>")
    out.append("")
questions = yaml.safe_load(open(os.path.join(root, "crates/norn-core/data/source-order.yaml"), encoding="utf-8"))
out += ["## Order of the sources", "",
        "From `crates/norn-core/data/source-order.yaml`. Where several sources answer a question, the report "
        "follows the first one of this order. The order decides only for the same thing, the same user and the "
        "same moment; further apart, the newer result counts. A source without a time never stands against an "
        "entry with one. No rule and no finding changes because of it.", ""]
for q in questions:
    out += [f"### {q['question']}", "", f"Same moment: the same attempt of an app, or {q['within']} minutes.", ""]
    for n, s in enumerate(q["sources"], 1):
        weak = ", followed only where no other source answers" if s.get("weak") else ""
        out.append(f"{n}. **{s['name']}** ({s['kind']}{weak}). {s['why']}")
        if s.get("assumed"):
            out.append(f"   - Assumption: {s['assumed']}")
        for ref in s.get("refs") or []:
            out.append(f"   - Ref: <{ref}>")
    out.append("")
os.makedirs(os.path.join(root, "docs"), exist_ok=True)
open(os.path.join(root, "docs/RULES.md"), "w", encoding="utf-8").write("\n".join(out))
print(len(rules), "rules")
