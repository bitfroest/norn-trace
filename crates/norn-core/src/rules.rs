//! YAML rule engine. Built-in rules are embedded; extra rules can be loaded from a folder.

use crate::model::{Account, Elevated, Event, ExecContext, Level, Severity};
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

pub const BUILTIN_YAML: &str = include_str!("../rules/builtin.yaml");

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MatchSpec {
    pub regex: Option<String>,
    /// Exclusion regex: a line matching this is not a hit.
    #[serde(rename = "not")]
    pub not_regex: Option<String>,
    /// Regex on the logical source name (e.g. "appworkload").
    pub source: Option<String>,
    /// Regex on the component (CMTrace component, evtx provider).
    pub component: Option<String>,
    /// Minimum level: info|warning|error.
    pub level: Option<String>,
    /// Who ran it. A line whose app attempt or script run names no account is
    /// not a hit; the report tells how many there were.
    pub context: Option<AskContext>,
}

/// What a rule can ask of the account something ran with.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AskContext {
    System,
    User,
    Elevated,
    NotElevated,
}

impl AskContext {
    pub fn as_str(self) -> &'static str {
        match self {
            AskContext::System => "system",
            AskContext::User => "user",
            AskContext::Elevated => "elevated",
            AskContext::NotElevated => "not-elevated",
        }
    }

    /// None if the package does not tell.
    pub fn holds(self, x: &ExecContext) -> Option<bool> {
        let account = |want| (x.account != Account::Unknown).then_some(x.account == want);
        let elevated = |want| (x.elevated != Elevated::Unknown).then_some(x.elevated == want);
        match self {
            AskContext::System => account(Account::System),
            AskContext::User => account(Account::User),
            AskContext::Elevated => elevated(Elevated::Yes),
            AskContext::NotElevated => elevated(Elevated::No),
        }
    }

    /// The context of a test line.
    fn example(self) -> ExecContext {
        let elevated = |elevated| ExecContext {
            elevated,
            ..Default::default()
        };
        match self {
            AskContext::System => ExecContext::named("system", None),
            AskContext::User => ExecContext::named("user", None),
            AskContext::Elevated => elevated(Elevated::Yes),
            AskContext::NotElevated => elevated(Elevated::No),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RuleTests {
    #[serde(rename = "match", default)]
    pub should_match: Vec<String>,
    #[serde(default)]
    pub no_match: Vec<String>,
    /// Source name used for the test events (default: "appworkload").
    pub source: Option<String>,
    /// Component (provider) of the test events.
    pub component: Option<String>,
    /// Who ran it, for the test events (default: what the rule asks for).
    pub context: Option<AskContext>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RuleDef {
    pub id: String,
    pub severity: Severity,
    /// Justification; required for `noise` and `context`.
    #[serde(default)]
    pub reason: String,
    pub title: String,
    #[serde(rename = "match")]
    pub matcher: Option<MatchSpec>,
    /// Name of a built-in detector instead of a line match.
    pub detector: Option<String>,
    #[serde(default)]
    pub cause: String,
    /// One text or a list of steps, see [`crate::advice`].
    #[serde(default)]
    pub fix: crate::advice::Fix,
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub tests: RuleTests,
    /// Order within the same severity: higher first (root causes before
    /// their consequences), then by hit count. Default 0.
    #[serde(default)]
    pub rank: i32,
    /// Regex whose first capture group names the subject of a hit
    /// (e.g. the process); hits with different subjects stay apart.
    pub subject: Option<String>,
    /// Attach the events matching `regex` within a time window around each
    /// hit as evidence (e.g. the failures that follow a root cause).
    pub correlate: Option<Correlate>,
    /// Root causes this rule usually follows: if a hit of one of these rules
    /// lies within `within` minutes before, the finding names it.
    pub follows: Option<Follows>,
    /// Later events that show the problem is over; the hit moves to Context.
    pub resolved_by: Option<ResolvedBy>,
    /// A hit right after such a success is listed as a contradiction.
    pub contradicted_by: Option<crate::contradict::ContradictedBy>,
    /// The hits are echoes: they matter only when a hit of one of these rules
    /// carries the same code, otherwise they are noise.
    #[serde(default)]
    pub matters_with: Vec<String>,
    /// What the rules of `matters_with` stand for, for the sentence.
    #[serde(default)]
    pub matters_with_text: String,
    /// The hit asks for a restart: say whether one followed.
    #[serde(default)]
    pub restart: bool,
    /// Category of the code table the codes of this rule come from
    /// (e.g. `windows-update`): its text is shown behind the general one.
    pub code_context: Option<String>,
    /// A connection failed: name the proxy settings found in the package.
    #[serde(default)]
    pub network: bool,
    /// How well a hit of this rule supports the cause (default: probable).
    pub confidence: Option<crate::assess::Confidence>,
    /// The severity holds only near a hit of these rules, otherwise Context.
    pub needs: Option<Needs>,
    /// Sources the conclusion needs, by their id in `data/areas.yaml` (e.g.
    /// `system-log`): without one the finding is rated a level lower.
    #[serde(default)]
    pub needs_sources: Vec<String>,
    /// From how many repetitions on the detectors for series report one.
    pub repeat: Option<Repeat>,
    /// What it does to the device while it is open (default: unknown).
    pub effect: Option<crate::action::Effect>,
    /// Whether somebody has to do something while it is open. Without it the
    /// report says that it is not known, see [`crate::action`].
    pub action: Option<crate::action::Need>,
    /// Why, in one sentence.
    #[serde(default)]
    pub action_reason: String,
    /// The rule reports that an installation failed, and how exactly it says
    /// why: of the findings of one attempt the most exact is the main one.
    pub installation: Option<Exactness>,
    /// Instead of a line match: entries of several components that count only
    /// together, see [`crate::together`].
    pub together: Option<crate::together::Def>,
    /// What the lines show, without how it is read (that is `cause`).
    pub observation: Option<String>,
    /// Possible reasons, each with what confirms it or rules it out, see
    /// [`crate::evidence`].
    #[serde(default)]
    pub hypotheses: Vec<crate::evidence::HypothesisDef>,
    /// Regex whose first capture group names the operation of a line that belongs to
    /// no attempt of an app; an entry with another name decides no hypothesis.
    pub operation: Option<String>,
}

/// How exactly a rule says why an installation failed, best first.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Exactness {
    /// The step of the installer that failed.
    Action,
    /// The exit code of the installer.
    ExitCode,
    /// The toolkit around the installer: that its script failed.
    Toolkit,
    /// The agent: that it takes the attempt for a failed one.
    Agent,
    /// The installer succeeded, but the app is not found afterwards.
    Detection,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Repeat {
    pub count: usize,
    /// Within how many days; remediations count runs in a row instead.
    #[serde(default = "default_days")]
    pub days: i64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Needs {
    pub rules: Vec<String>,
    /// Minutes before or after.
    pub within: i64,
    /// Sentence when there is no such hit.
    pub without: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ResolvedBy {
    /// A later success of the same app (detection or installation).
    #[serde(default)]
    pub app: bool,
    /// Success events; with `key` only those naming the same thing.
    pub regex: Option<String>,
    /// First capture group that takes part names the thing, on both sides.
    pub key: Option<String>,
    /// A later line of the same file that reports success.
    pub same_file: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Correlate {
    pub regex: String,
    /// Minutes before the hit.
    #[serde(default = "default_before")]
    pub before: i64,
    /// Minutes after the hit.
    #[serde(default = "default_after")]
    pub after: i64,
    /// Sentence when events were found / when none was found. `{n}` of `{m}`
    /// hits have such an event near them.
    #[serde(default)]
    pub found: String,
    #[serde(default)]
    pub none: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Follows {
    pub rules: Vec<String>,
    /// Minutes before the first hit of this rule.
    #[serde(default = "default_within")]
    pub within: i64,
}

fn default_before() -> i64 {
    5
}
fn default_after() -> i64 {
    15
}
fn default_days() -> i64 {
    7
}
fn default_within() -> i64 {
    180
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub def: RuleDef,
    re: Option<Regex>,
    not_re: Option<Regex>,
    source_re: Option<Regex>,
    component_re: Option<Regex>,
    min_level: Level,
    pub subject_re: Option<Regex>,
    pub correlate_re: Option<Regex>,
    pub success_re: Option<Regex>,
    pub success_key_re: Option<Regex>,
    pub contradicted_not: Option<Regex>,
    pub success_file_re: Option<Regex>,
    pub together: Option<crate::together::Together>,
    pub evidence: Option<Box<crate::evidence::Compiled>>,
    /// The steps of `fix`, if it is a list.
    pub steps: Vec<crate::advice::Step>,
}

pub const DETECTORS: &[&str] = &[
    "soft_reboot_without_reboot",
    "reboot_during_install",
    crate::restarts::PENDING,
    crate::restarts::FILE_RENAMES,
    "detection_after_success",
    "time_jump",
    "dsreg_not_joined",
    "dsreg_no_prt",
    "dsreg_no_mdm",
    "pmpc_install_failed",
    "pmpc_install_failed_resolved",
    "remediation_failed",
    "remediation_script_error",
    "remediation_failed_before",
    "script_stderr",
    "script_stderr_exit_0",
    "app_repeated_install",
    "app_repeated_not_detected",
    "app_repeated_failure",
    "remediation_repeated_set_back",
    "remediation_repeated_unknown",
    crate::msi::NEWER_VERSION,
];

/// Detectors that need `repeat`.
fn counts_repeats(detector: &str) -> bool {
    detector.contains("_repeated")
}

impl Rule {
    pub fn compile(def: RuleDef) -> Result<Rule, String> {
        let ctx = |e: regex::Error| format!("rule {}: {e}", def.id);
        if matches!(def.severity, Severity::Noise | Severity::Context)
            && def.reason.trim().is_empty()
        {
            return Err(format!(
                "rule {}: severity {} needs a justification (reason)",
                def.id,
                def.severity.as_str()
            ));
        }
        let together = crate::together::compile(&def)?;
        if def.matcher.is_none() && def.detector.is_none() && together.is_none() {
            return Err(format!(
                "rule {}: neither match, detector nor together",
                def.id
            ));
        }
        if let Some(d) = &def.detector {
            if !DETECTORS.contains(&d.as_str()) {
                return Err(format!("rule {}: unknown detector {d}", def.id));
            }
            let enough = |r: &Repeat| r.count >= 2 && r.days >= 1;
            if counts_repeats(d) && !def.repeat.as_ref().is_some_and(enough) {
                return Err(format!(
                    "rule {}: {d} needs repeat with a count of 2 or more",
                    def.id
                ));
            }
        }
        let m = def.matcher.clone().unwrap_or_default();
        let re = m
            .regex
            .as_deref()
            .map(Regex::new)
            .transpose()
            .map_err(ctx)?;
        if def.matcher.is_some() && re.is_none() {
            return Err(format!("rule {}: match without regex", def.id));
        }
        let not_re = m
            .not_regex
            .as_deref()
            .map(Regex::new)
            .transpose()
            .map_err(ctx)?;
        let source_re = m
            .source
            .as_deref()
            .map(Regex::new)
            .transpose()
            .map_err(ctx)?;
        let component_re = m
            .component
            .as_deref()
            .map(Regex::new)
            .transpose()
            .map_err(ctx)?;
        let min_level = match m.level.as_deref() {
            Some("error") => Level::Error,
            Some("warning") => Level::Warning,
            _ => Level::Info,
        };
        let subject_re = def
            .subject
            .as_deref()
            .map(Regex::new)
            .transpose()
            .map_err(ctx)?;
        let correlate_re = def
            .correlate
            .as_ref()
            .map(|c| Regex::new(&c.regex))
            .transpose()
            .map_err(ctx)?;
        let opt = |p: Option<&String>| p.map(|x| Regex::new(x)).transpose().map_err(ctx);
        let rb = def.resolved_by.clone().unwrap_or_default();
        if rb.key.is_some() && rb.regex.is_none() {
            return Err(format!("rule {}: resolved_by.key without regex", def.id));
        }
        let success_re = opt(rb.regex.as_ref())?;
        let success_key_re = opt(rb.key.as_ref())?;
        let success_file_re = opt(rb.same_file.as_ref())?;
        let evidence = crate::evidence::compile(&def)?;
        let steps = crate::advice::compile(&def)?;
        let keyed = success_re.is_some() && success_key_re.is_some();
        let contradicted_not = (def.contradicted_by.as_ref())
            .map(|d| crate::contradict::check(d, keyed))
            .transpose()
            .map_err(|e| format!("rule {}: {e}", def.id))?
            .flatten();
        Ok(Rule {
            evidence,
            steps,
            success_re,
            success_key_re,
            contradicted_not,
            success_file_re,
            together,
            def,
            re,
            not_re,
            source_re,
            component_re,
            min_level,
            subject_re,
            correlate_re,
        })
    }

    pub fn is_detector(&self) -> bool {
        self.def.detector.is_some()
    }

    pub fn source_ok(&self, source: &str) -> bool {
        self.source_re.as_ref().is_none_or(|s| s.is_match(source))
    }

    /// What the rule asks of the account, if anything.
    pub fn asks(&self) -> Option<AskContext> {
        self.def.matcher.as_ref().and_then(|m| m.context)
    }

    /// The text of the line matches; who ran it is a matter of [`Rule::asks`].
    pub fn matches(&self, ev: &Event) -> bool {
        let Some(re) = &self.re else {
            return false;
        };
        if ev.level < self.min_level {
            return false;
        }
        if let Some(s) = &self.source_re {
            if !s.is_match(&ev.source) {
                return false;
            }
        }
        if let Some(c) = &self.component_re {
            if !c.is_match(&ev.component) {
                return false;
            }
        }
        // Rules look at the first 4 KB of a message (multi-line records can be huge).
        // ETW value maps: the message shows "Name (raw)", rules may also be
        // written against the raw value; both forms are tried.
        let msg = truncate(&ev.message, 4096);
        let raw = ev.raw_message.as_deref().map(|r| truncate(r, 4096));
        if !re.is_match(msg) && !raw.is_some_and(|r| re.is_match(r)) {
            return false;
        }
        if let Some(n) = &self.not_re {
            if n.is_match(msg) || raw.is_some_and(|r| n.is_match(r)) {
                return false;
            }
        }
        true
    }
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn parse_rules(yaml: &str) -> Result<Vec<Rule>, String> {
    let defs: Vec<RuleDef> = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
    for d in &defs {
        for id in &d.needs_sources {
            if !crate::areas::db().is_reported(id) {
                return Err(format!("{}: needs_sources: unknown source `{id}`", d.id));
            }
        }
    }
    defs.into_iter().map(Rule::compile).collect()
}

/// Built-in rules plus all *.yaml / *.yml files of `extra` (same id replaces the built-in one).
pub fn load(extra: Option<&Path>) -> Result<Vec<Rule>, String> {
    let mut rules = parse_rules(BUILTIN_YAML)?;
    if let Some(dir) = extra {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|x| x.to_str()),
                    Some("yaml") | Some("yml")
                )
            })
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            let extra_rules = parse_rules(&text).map_err(|e| format!("{}: {e}", f.display()))?;
            for r in extra_rules {
                if let Some(pos) = rules.iter().position(|x| x.def.id == r.def.id) {
                    rules[pos] = r;
                } else {
                    rules.push(r);
                }
            }
        }
    }
    crate::together::check(&rules)?;
    Ok(rules)
}

/// Run the embedded test lines of each rule. Returns failures.
pub fn self_test(rules: &[Rule]) -> Vec<String> {
    let mut fails = Vec::new();
    fails.extend(rules.iter().flat_map(crate::together::self_test));
    let by_line = |r: &&Rule| !r.is_detector() && r.together.is_none();
    for r in rules.iter().filter(by_line) {
        let src = r
            .def
            .tests
            .source
            .clone()
            .unwrap_or_else(|| default_test_source(r));
        if r.def.tests.should_match.is_empty() {
            fails.push(format!("{}: no test case (tests.match)", r.def.id));
        }
        let comp = r.def.tests.component.clone().unwrap_or_default();
        let context = r.def.tests.context.or(r.asks()).map(AskContext::example);
        let hit = |ev: &Event| {
            r.matches(ev)
                && r.asks()
                    .is_none_or(|a| context.as_ref().and_then(|x| a.holds(x)) == Some(true))
        };
        for line in &r.def.tests.should_match {
            let mut ev = Event::new(&src, "test.log", 1, line.clone());
            ev.level = Level::Error;
            ev.component = comp.clone();
            if !hit(&ev) {
                fails.push(format!("{}: does not match \"{line}\"", r.def.id));
            }
        }
        for line in &r.def.tests.no_match {
            let mut ev = Event::new(&src, "test.log", 1, line.clone());
            ev.level = Level::Error;
            ev.component = comp.clone();
            if hit(&ev) {
                fails.push(format!("{}: wrongly matches \"{line}\"", r.def.id));
            }
        }
    }
    fails.extend(rules.iter().flat_map(crate::evidence::self_test));
    fails.extend(rules.iter().flat_map(crate::advice::self_test));
    fails
}

fn default_test_source(r: &Rule) -> String {
    match r.def.matcher.as_ref().and_then(|m| m.source.as_deref()) {
        Some(s) if s.contains("agentexecutor") && !s.contains("healthscripts") => {
            "agentexecutor".into()
        }
        Some(s) if s.contains("healthscripts") => "healthscripts".into(),
        _ => "appworkload".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_context_of_a_rule_is_checked_and_tested() {
        let rule = |context: &str, tests: &str| {
            format!("- id: X\n  severity: warning\n  title: T\n  match: {{ regex: 'abc', context: {context} }}\n  tests: {{ match: ['abc'], no_match: ['x']{tests} }}\n")
        };
        for c in ["system", "user", "elevated", "not-elevated"] {
            let r = parse_rules(&rule(c, "")).unwrap();
            assert_eq!(r[0].asks().map(AskContext::as_str), Some(c));
            assert!(self_test(&r).is_empty(), "{c}");
        }
        // a test line of another account does not match
        let r = parse_rules(&rule("user", ", context: system")).unwrap();
        assert_eq!(self_test(&r).len(), 1);
        // SYSTEM is elevated, for a user nothing is known
        let r = parse_rules(&rule("elevated", ", context: system")).unwrap();
        assert!(self_test(&r).is_empty());
        let user = ExecContext::named("user", None);
        assert_eq!(AskContext::Elevated.holds(&user), None);
        assert_eq!(AskContext::NotElevated.holds(&user), None);
        assert_eq!(AskContext::User.holds(&ExecContext::default()), None);
        // a wrong word is an error, not a rule that asks for nothing
        let e = parse_rules(&rule("admin", "")).unwrap_err();
        assert!(e.contains("admin") && e.contains("not-elevated"), "{e}");
    }

    #[test]
    fn builtin_rules_compile_and_pass_their_tests() {
        let rules = parse_rules(BUILTIN_YAML).unwrap();
        assert!(rules.len() >= 25, "only {} rules", rules.len());
        let fails = self_test(&rules);
        assert!(fails.is_empty(), "{fails:#?}");
        let mut ids: Vec<&str> = rules.iter().map(|r| r.def.id.as_str()).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len(), "duplicate rule ids");
        for r in &rules {
            assert!(
                !r.def.title.is_empty() && !r.def.cause.is_empty() && !r.def.fix.text().is_empty(),
                "{}",
                r.def.id
            );
            if r.def.severity != Severity::Noise {
                assert!(!r.def.refs.is_empty(), "{} has no refs", r.def.id);
            }
        }
    }

    #[test]
    fn noise_needs_reason() {
        let y = "- id: X\n  severity: noise\n  title: t\n  match: { regex: 'a' }\n";
        assert!(parse_rules(y).is_err());
    }

    #[test]
    fn extra_folder_overrides() {
        let dir = std::env::temp_dir().join(format!("norn-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("x.yaml"),
            "- id: WIN32-EXIT-1618\n  severity: blocker\n  title: t\n  cause: c\n  fix: f\n  match: { regex: 'lpExitCode 1618' }\n  tests: { match: ['lpExitCode 1618'] }\n- id: CUSTOM-1\n  severity: warning\n  title: t\n  cause: c\n  fix: f\n  match: { regex: 'foo' }\n  tests: { match: ['foo'] }\n",
        )
        .unwrap();
        let rules = load(Some(&dir)).unwrap();
        let r = rules
            .iter()
            .find(|r| r.def.id == "WIN32-EXIT-1618")
            .unwrap();
        assert_eq!(r.def.severity, Severity::Blocker);
        assert!(rules.iter().any(|r| r.def.id == "CUSTOM-1"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
