#!/usr/bin/env python3
"""Render docs/RULES.md from crates/norn-core/rules/builtin.yaml (python3 -I tools/gen_rules_md.py)."""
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
       "  rank: 0                     # optional: higher = listed first within the severity",
       "  subject: '(?i)Process:\\s*(\\S+)' # optional: capture group 1 names the affected thing in the title",
       "  correlate:                  # optional: attach events in a time window around each hit",
       "    regex: '(?i)...'           #   events matching this, any source",
       "    before: 5                  #   minutes before (default 5)",
       "    after: 15                  #   minutes after (default 15)",
       "  follows:                    # optional: mark as probable consequence of earlier rules",
       "    rules: [OTHER-RULE]        #   if one of them hit up to `within` minutes earlier",
       "    within: 180                #   minutes (default 180)",
       "  reason: \"...\"              # required for context and noise: why it is not a problem",
       "  title: \"...\"",
       "  match:",
       "    regex: '(?i)...'           # on the first 4 KB of the record",
       "    not: '...'                 # optional exclusion",
       "    source: '^(appworkload)$'  # optional: logical source (rotation suffix removed)",
       "    component: '...'           # optional: CMTrace component (ETL: provider name)",
       "    level: warning             # optional minimum level",
       "  # or instead of match: detector: <built-in detector>",
       "  cause: \"...\"", "  fix: \"...\"", "  refs: [https://...]",
       "  tests: { match: ['...'], no_match: ['...'], source: appworkload, component: '...' }", "```", "",
       "Built-in detectors: `soft_reboot_without_reboot`, `reboot_during_install`, `detection_after_success`, "
       "`time_jump`, `dsreg_not_joined`, `dsreg_no_prt`, `dsreg_no_mdm`.", "", "## Built-in rules", ""]
for r in rules:
    out.append(f"### {r['id']} — {r['severity']}")
    out.append("")
    out.append(f"**{r['title']}**")
    out.append("")
    if r.get("reason"):
        out.append(f"- Severity reason: {r['reason']}")
    m = r.get("match") or {}
    if m.get("regex"):
        out.append(f"- Match: `{m['regex']}`")
    if m.get("not"):
        out.append(f"- Not: `{m['not']}`")
    if m.get("source"):
        out.append(f"- Source: `{m['source']}`")
    if r.get("detector"):
        out.append(f"- Detector: `{r['detector']}`")
    out.append(f"- Cause: {r['cause']}")
    out.append(f"- Fix: {r['fix']}")
    for ref in r.get("refs") or []:
        out.append(f"- Ref: <{ref}>")
    out.append("")
os.makedirs(os.path.join(root, "docs"), exist_ok=True)
open(os.path.join(root, "docs/RULES.md"), "w", encoding="utf-8").write("\n".join(out))
print(len(rules), "rules")
