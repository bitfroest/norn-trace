//! Secret scan and masking: tokens, passwords, keys, cookies and recovery
//! passwords are replaced by `<redacted:KIND>`.
//!
//! Taken over from norn-collect (`src/secrets.rs`, `src/secrets/forms.rs`,
//! state 2054859), which masks a package before it writes it; there and here the
//! same value has to disappear. What only serves to write files back (encodings
//! byte for byte) stayed there. `mask_secrets` and `mask_field` have the
//! signature they have in norn-collect, so it can use them from here.
//!
//! [`mask_text`] is the entry for the text of a whole file: it keeps the number
//! of lines, so that a line number still means the same line of the original.
//! A value in the line below its name can only be found there, not in the
//! single lines or cut texts shown later.

use regex::{Captures, Regex};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::OnceLock;

mod forms;
pub(crate) use forms::{command_lines, ends_line, is_task_line, task_accounts};

/// Hits per kind, for the count in the report. Never holds a value.
pub type Hits = BTreeMap<String, usize>;

/// Called for every secret with its kind and the text that goes; returns what
/// stands there instead.
type Put<'a> = &'a mut dyn FnMut(&str, &str) -> String;

/// Names whose value is a secret. Matched at the end of a longer name too
/// (`db_password`, `SqlPassword`, `x-api-key`), see `is_secret_name`.
const KEYS: &str = r"client[_\- ]?secret|password|passwd|passphrase|passwort|kennwort|pwd|secret[_\- ]?(?:access[_\- ]?)?key|secret|api[_\- ]?key|access[_\- ]?key|account[_\- ]?key|private[_\- ]?key|subscription[_\- ]?key|(?:access|refresh|id|auth)[_\- ]?token|token|sig|code_verifier";

/// Short names; also parts of ordinary words and of messages ("bypass",
/// "Second pass: 12 files"), see `is_secret_name` and `is_short_secret`.
const SHORT: &str = "pass|pw";

/// What a merge module of the Windows Installer puts behind the names of its
/// properties: a dot and its id, a GUID with underscores
/// (`NAME.1A2B3C4D_0001_4AAA_8BBB_0123456789AB`). Any other text behind a dot
/// says something about the name (`password.length`, `password.txt`).
const ID: &str = r"\.[a-z0-9]{8}(?:_[a-z0-9]{4}){3}_[a-z0-9]{12}";

/// A placeholder of an earlier step. The value it stands for may have taken the
/// separator before a switch with it (`"a;--password "b"`): a switch begins
/// behind it as behind a blank.
const MASKED: &str = "<redacted:[a-z-]{1,40}>";

struct Pats {
    key_begin: Regex,
    key_tail: Regex,
    jwt: Regex,
    bearer: Regex,
    kv: Regex,
    id: Regex,
    kv_id: Regex,
    kv_here: Regex,
    name_here: Regex,
    switch: Regex,
    pair: Regex,
    pair_id: Regex,
    pair_start: Regex,
    pair_value: Regex,
    field_name: Regex,
    name_start: Regex,
    name_end: Regex,
    property_end: Regex,
    told_end: Regex,
    next_field: Regex,
    field_before: Regex,
    glued_field: Regex,
    quoted_field: Regex,
    quoted_secret: Regex,
    log_line: Regex,
    entry: Regex,
    aws: Regex,
    bitlocker: Regex,
    url_cred: Regex,
    file_path: Regex,
    work_dir: Regex,
}

/// A name with its separator and the opening quote of the value. The second
/// separator is a URL-encoded one: `password%3Dx`, `%22password%22%3A%22x`.
/// `id`: what has to stand behind the name.
fn kv_form(id: &str) -> String {
    format!(
        r#"(?i)({KEYS}|{SHORT})\d{{0,2}}{id}((?:\\*["'])?\s*(?:=>|[:=])\s*{}|(?:%(?:25)*22)?%(?:25)*3[AD](?:%(?:25)*2[02])*)(\\*["'])?"#,
        forms::no_gap()
    )
}

/// `<add key="DbPassword" value="x"/>`
fn pair(id: &str) -> Regex {
    Regex::new(&format!(
        r#"(?i)\b(?:key|name)\s*=\s*["'][^"'<>]*?({KEYS}){id}["'](\s+value\s*=\s*)(["'])"#
    ))
    .unwrap()
}

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| Pats {
        key_begin: Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
        // key without BEGIN (head of the log cut off by the size limit)
        key_tail: Regex::new(concat!(
            r"(?:[A-Za-z0-9+/]{32,}={0,2}[ \t\r\n]+)+(?:[A-Za-z0-9+/]+={0,2}[ \t\r\n]+)?",
            r"-----END [A-Z ]*PRIVATE KEY-----",
        ))
        .unwrap(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
            .unwrap(),
        bearer: Regex::new(r"(?i)\b(?:bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{16,})").unwrap(),
        kv: Regex::new(&kv_form("")).unwrap(),
        id: Regex::new(&format!("(?i){ID}")).unwrap(),
        kv_id: Regex::new(&kv_form(ID)).unwrap(),
        // also with the id of a merge module behind the name
        kv_here: Regex::new(&format!(r"^(?:{})", kv_form(&format!("(?:{ID})?")))).unwrap(),
        name_here: Regex::new(&format!(r"(?i)^(?:{KEYS}|{SHORT})")).unwrap(),
        // "--password x", "/password x", "-AdminPassword x", ConvertTo-SecureString "x"
        switch: Regex::new(&format!(
            r#"(?i)(?:(?:^|[\s"'`(,;]|{MASKED})(?:--?|/)[\w-]*?({KEYS}|{SHORT})|\bConvertTo-(Secure)String(?:(?:\s+|{gap})-String)?)({gap}|{})(\\*["'])?"#,
            forms::NEXT_ARGUMENT,
            gap = forms::gap(),
        ))
        .unwrap(),
        pair: pair(""),
        pair_id: pair(ID),
        pair_start: Regex::new(r"(?i)\b(?:key|name)\s*=\s*$").unwrap(),
        pair_value: Regex::new(&format!(
            r#"(?i)\b(?:key|name)\s*=\s*\\*["'][^"'<>]{{0,80}}?(?:{KEYS})\d{{0,2}}(?:{ID})?\\*["']\s+value\s*=\s*$"#
        ))
        .unwrap(),
        field_name: Regex::new(&format!(r"(?i)({KEYS})\d{{0,2}}(?:{ID})?$")).unwrap(),
        name_start: Regex::new(&format!(
            r#"(?i)^(?:(?:(?:--?|/)[\w-]*?|\\*["'][a-z_]{{0,30}}?)?(?:{KEYS}|{SHORT})|(?:key|name)\s*=\s*["'][^"'<>]{{0,80}}?(?:{KEYS})["']\s+value\s*=|ConvertTo-SecureString\b)"#
        ))
        .unwrap(),
        // `password is "`, `--password "`: a name without a separator
        told_end: Regex::new(&format!(
            r#"(?i)(?:(?:^|[\s"'`(,;]|{MASKED})((?:--?|/)[\w-]*?({KEYS}))|({KEYS}))\d{{0,2}}[ \t]+(?:(?:is|was|ist|lautet):?[ \t]+)?$"#
        ))
        .unwrap(),
        property_end: Regex::new(&format!(r"(?i)({KEYS}|{SHORT})\d{{0,2}}(?:{ID})?$")).unwrap(),
        name_end: Regex::new(&format!(r"(?i)({KEYS}|{SHORT})\d{{0,2}}$")).unwrap(),
        next_field: Regex::new(r"^[\w.-]{1,40}(?: [\w.-]{1,40}){0,2}\s?[=:]").unwrap(),
        // `PublicKeyToken="`: the quote behind it opens the value of a field
        field_before: Regex::new(r#"(?:^|[\s,;&|({\["'])[\w.-]+(?:\\*["'])?\s*[=:]\s*$"#).unwrap(),
        // the same with the name glued to what stands before it
        glued_field: Regex::new(r#"([\w.-]+)(?:\\*["'])?\s*[=:]\s*$"#).unwrap(),
        quoted_field: Regex::new(r#"^([\w .$-]{1,40})\\*["']\s*[=:]"#).unwrap(),
        // `'password:' is missing`: the name of a secret behind its opening quote
        quoted_secret: Regex::new(&format!(
            r#"(?i)^[a-z_]{{0,30}}?(?:{KEYS}|{SHORT})\d{{0,2}}(?:{ID})?(?:\s*(?:\\*["']|[=:])|\s+(?:REG_|(?:is|was|ist|lautet)\b)|(?:%(?:25)*22)?%(?:25)*3[ad])"#
        ))
        .unwrap(),
        log_line: Regex::new(r"^(?:\d{1,4}[-./]\d{1,2}[-./]|\d{1,2}:\d{2}|\[|<!?\[|[\w.-]{1,40}(?: [\w.-]{1,40}){0,2}\s?[=:]\s*[^\s=])").unwrap(),
        // a line that begins an entry or a section of its own: a date, a time,
        // `[Section]`, `[12-18-2026 10:00:00.000]`, a CMTrace record
        entry: Regex::new(r"^[ \t]*(?:\[?\d{1,4}[-./]\d{1,2}[-./]\d|\[?\d{1,2}:\d{2}|\[[\w :.-]{2,40}\]|<!\[LOG\[)").unwrap(),
        aws: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        bitlocker: Regex::new(r"\b\d{6}(?:-\d{6}){7}\b").unwrap(),
        url_cred: Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@<]*:)([^/\s@]+)(@)").unwrap(),
        file_path: Regex::new(r"(?i)^[a-z]:(?:\\+[\w .()~$-]+)+\.(?:txt|log|xml|json|cer)$").unwrap(),
        // the rest of the line, with blanks: `C:\Program Files\x`, `\\srv\share`
        work_dir: Regex::new(r"^(?:[A-Za-z]:\\|\\\\[\w.-]+\\[\w.$-])[\w .()~$\\-]*(?:[\r\n\x0C]|$)").unwrap(),
    })
}

/// Values that look like a key=value secret but are not one.
fn harmless(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    let end = ['.', '!', ')', ']', '}'];
    let word = l.trim_end_matches(end);
    replaced_before(v)
        || placeholder(v).is_some_and(|n| !v[n..].contains(char::is_alphanumeric))
        || error_code(word)
        || is_message_ref(word)
        || is_sid(word)
        || is_type_name(v.trim_end_matches(end))
        || (word.as_bytes().get(1) == Some(&b':') && pats().file_path.is_match(word))
        || l.chars().all(|c| c == '*' || c == 'x')
        || matches!(
            word,
            "true"
                | "false"
                | "null"
                | "none"
                | "required"
                | "(null"
                | "notset"
                | "redacted"
                // states in log messages ("AAD token: expired")
                | "acquired"
                | "available"
                | "completed"
                | "empty"
                | "error"
                | "expired"
                | "failed"
                | "found"
                | "incorrect"
                | "invalid"
                | "missing"
                | "optional"
                | "present"
                | "returned"
                | "success"
                | "successfully"
                | "succeeded"
                | "unknown"
                | "valid"
                // the scheme without its value ("AuthToken: Bearer")
                | "basic"
                | "bearer"
                | "negotiate"
                | "ntlm"
        )
}

/// Nothing but placeholders of an earlier pass, with no letter or digit next to
/// them: `<redacted:jwt>`, `<redacted:jwt>, <redacted:jwt>`, and one that was
/// cut off (`<redacted:pass`). Anything else behind a placeholder may be the
/// rest of the value: a token at the start of a passphrase is replaced first.
fn replaced_before(v: &str) -> bool {
    let mut rest = v;
    let mut found = false;
    loop {
        if let Some(n) = masked_len(rest) {
            rest = &rest[n..];
            found = true;
            continue;
        }
        match rest.chars().next() {
            None => return found,
            Some('<') => break,
            Some(c) if c.is_alphanumeric() => return false,
            Some(c) => rest = &rest[c.len_utf8()..],
        }
    }
    let kind = |b: u8| b.is_ascii_lowercase() || b == b':' || b == b'-';
    rest.strip_prefix("<redacted")
        .is_some_and(|r| r.bytes().all(kind))
}

/// Words of placeholders such as `<not set>` or `<your password>`. Anything
/// else in angle brackets may be the value itself.
const PLACEHOLDER_WORDS: &[&str] = &[
    "a",
    "access",
    "an",
    "any",
    "api",
    "blank",
    "changed",
    "client",
    "confidential",
    "data",
    "default",
    "dein",
    "empty",
    "encrypted",
    "enter",
    "entfernt",
    "example",
    "filtered",
    "gesetzt",
    "here",
    "hidden",
    "id",
    "ihr",
    "insert",
    "kein",
    "keine",
    "kennwort",
    "key",
    "leer",
    "masked",
    "missing",
    "my",
    "n",
    "nicht",
    "nil",
    "no",
    "none",
    "not",
    "null",
    "omitted",
    "passwd",
    "password",
    "passwort",
    "private",
    "protected",
    "pwd",
    "redacted",
    "removed",
    "same",
    "secret",
    "sensitive",
    "set",
    "string",
    "the",
    "token",
    "undefined",
    "unknown",
    "unset",
    "user",
    "username",
    "value",
    "versteckt",
    "your",
];

/// Length of a closed placeholder at the start of `v`. An open `<` is the
/// first character of a value like any other.
fn placeholder(v: &str) -> Option<usize> {
    let inner = v.strip_prefix('<')?;
    // the closing bracket is near or missing
    let (len, _) = inner.char_indices().take(41).find(|(_, c)| *c == '>')?;
    let known = |w: &str| w.is_empty() || PLACEHOLDER_WORDS.contains(&w);
    if is_identity(&inner[..len]) {
        return Some(len + 2);
    }
    let words = inner[..len].to_lowercase();
    (len > 0 && words.split(|c: char| !c.is_alphanumeric()).all(known)).then_some(len + 2)
}

/// Kinds that are no name of [`KEYS`] as it is written there (`kind_of` leaves
/// out the underscore of `code_verifier`).
const KINDS: &[&str] = &[
    "access-token",
    "auth-header",
    "cloud-key",
    "codeverifier",
    "cookie",
    "jwt",
    "keymaterial",
    "private-key",
    "recovery-password",
    "url-password",
    "url-token",
];

/// Is `value` nothing but placeholders this masking or norn-collect wrote? It
/// is replaced like any other, but there was no secret to count. Stricter than
/// [`replaced_before`]: an unknown kind (`<redacted:hunter>`) or any character
/// behind a placeholder may be part of a password.
fn is_known_placeholder(value: &str) -> bool {
    static NAMED: OnceLock<Regex> = OnceLock::new();
    let named = NAMED.get_or_init(|| Regex::new(&format!("^(?:{KEYS})$")).unwrap());
    let mut rest = value.trim();
    let mut found = false;
    while let Some(inner) = rest.strip_prefix("<redacted:") {
        let Some((kind, behind)) = inner.split_once('>') else {
            return false;
        };
        if !KINDS.contains(&kind) && !named.is_match(kind) {
            return false;
        }
        found = true;
        rest = behind.trim_start_matches([' ', '\t', '\r', '\n', ',', ';']);
    }
    found && rest.is_empty()
}

/// Count a value of `kind` that is replaced, unless it was one already.
fn count(hits: &mut Hits, kind: &str, value: &str) {
    if !is_known_placeholder(value) {
        *hits.entry(kind.to_string()).or_default() += 1;
    }
}

/// Kinds of the placeholders `mask::Masker` writes: `<user-3>`, `<host-x01af>`.
const IDENTITY_KINDS: &[&str] = &[
    "account", "domain", "host", "id", "name", "org", "serial", "share", "sid", "tenant", "upn",
    "user",
];

/// Is it the word a placeholder of either masking begins with?
pub(crate) fn is_placeholder_kind(word: &str) -> bool {
    word == "redacted" || IDENTITY_KINDS.contains(&word)
}

/// `user-3`, `host-x01af`: a name that was masked before.
fn is_identity(inner: &str) -> bool {
    let Some((kind, n)) = inner.split_once('-') else {
        return false;
    };
    let number = (1..=6).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
    let hash = n
        .strip_prefix('x')
        .is_some_and(|h| h.len() == 4 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    IDENTITY_KINDS.contains(&kind) && (number || hash)
}

/// Length of a placeholder of either masking at the start of `s`
/// (`<redacted:password>`, `<user-3>`): nothing in it is masked again.
pub(crate) fn masked_len(s: &str) -> Option<usize> {
    let inner = s.strip_prefix('<')?;
    let len = inner.bytes().take(41).position(|b| b == b'>')?;
    let inner = &inner[..len];
    let kind = |k: &str| !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    (inner.strip_prefix("redacted:").is_some_and(kind) || is_identity(inner)).then_some(len + 2)
}

/// An HRESULT as logged after "token:" or "secret:" (`0x80072ee7`,
/// `-2147024891`): the diagnosis needs it, and it is no secret.
fn error_code(word: &str) -> bool {
    let all = |d: &str, f: fn(&u8) -> bool| d.bytes().all(|b| f(&b));
    word.strip_prefix("0x")
        .is_some_and(|h| h.len() == 8 && all(h, u8::is_ascii_hexdigit))
        || word
            .strip_prefix('-')
            .is_some_and(|d| (9..=10).contains(&d.len()) && all(d, u8::is_ascii_digit))
}

/// `%%1842`: Windows puts a text of its own there (`ElevatedToken=%%1842`: yes).
fn is_message_ref(word: &str) -> bool {
    word.strip_prefix("%%")
        .is_some_and(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `S-1-5-21-…` in lower case: an account, no secret.
fn is_sid(word: &str) -> bool {
    word.strip_prefix("s-1-").is_some_and(|r| {
        r.contains('-')
            && r.split('-')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// A type of the platform, printed in place of its content
/// (`System.Threading.CancellationToken`). Digits or a name of two parts may
/// as well be a password: only known ones count.
fn is_type_name(v: &str) -> bool {
    let Some((_, name)) = v
        .split_once('.')
        .filter(|(first, _)| matches!(*first, "System" | "Microsoft"))
    else {
        return false;
    };
    let part = |p: &str| {
        let letters = p
            .strip_prefix("X509")
            .map_or(p, |r| r.trim_end_matches('2'));
        p == "Win32"
            || (letters.starts_with(|c: char| c.is_ascii_uppercase())
                && letters.bytes().all(|b| b.is_ascii_alphabetic()))
    };
    if name.contains('.') {
        return name.split('.').all(part);
    }
    matches!(
        name,
        "Boolean" | "DateTime" | "Guid" | "Int32" | "Int64" | "Object" | "String" | "Uri"
    )
}

/// `PWD=C:\Windows` at the start of a line: the working directory in a dump of
/// the environment. `at`: start of the name, `value`: start of the value.
fn is_work_dir(s: &str, at: usize, value: usize) -> bool {
    s[at..value] == *"PWD="
        && (at == 0 || s.as_bytes()[at - 1] == b'\n')
        && pats().work_dir.is_match(&s[value..])
}

/// End marker of a CMTrace record. A value that swallows it destroys the
/// record (and norn-trace merges it with the next one).
const CMTRACE_END: &str = "]LOG]!>";

/// Length of the value at `start` of `s`. `quote`: the opening quote as
/// written (`"`, `'` or escaped, `\"`). Rather too long than too short: a
/// delimiter only ends an unquoted value when something else follows it, and a
/// quote that is not closed on its line takes all of the line. Only the name of
/// the next secret stays when its value would be left without it.
fn value_len(s: &str, start: usize, quote: Option<&str>) -> usize {
    let rest = &s[start..];
    if let Some(q) = quote {
        // masked in an earlier pass and cut off by the next name: that is all
        // of it, a second pass takes no more
        let named =
            |n: &usize| pats().name_end.is_match(&rest[..n - 1]) && !rest[..*n].contains('-');
        if let Some(n) = masked_len(rest).filter(named) {
            if ends_at_name(s, start + n) {
                return n;
            }
        }
        let found = quoted(rest, q, true);
        if let Some(n) = found.len {
            return n;
        }
        let closing = is_closing(s, start, q);
        if let Some(n) = found.passed.filter(|_| closing) {
            return n; // `'password:' is missing, don't retry`: not all of it
        }
        if found.first.is_some() || !closing {
            let end = closed_below(rest, q).or(found.last);
            return end.unwrap_or_else(|| open_len(s, start));
        }
    }
    // a placeholder of an earlier step is part of the value, with what is
    // glued to it
    let skip = masked_len(rest).filter(|_| quote.is_none()).unwrap_or(0);
    let len = bare_len(rest, skip);
    if quote.is_some() {
        return len;
    }
    before_glued(s, start, skip, start + len) - start
}

/// Length of the first word at the start of `rest`, with a placeholder it
/// begins with and all that is glued to it.
fn word_len(rest: &str) -> usize {
    bare_len(rest, masked_len(rest).unwrap_or(0))
}

/// End of the value without quotes at `start..end`: before the name of the next
/// secret that is glued to it (`token=abc|password="two words"`), when the value
/// of that name is masked by itself. Else the name would go and its value would
/// stay, or a part of the first value would stay with the name.
///
/// Behind a placeholder of `skip` bytes every such name counts. Any other value
/// may be a key in base64, a path or a query string with such a word in it: it
/// ends there only when the value of the name goes on behind `end` or stands in
/// quotes up to there. Otherwise all of it goes as one.
fn before_glued(s: &str, start: usize, skip: usize, end: usize) -> usize {
    let from = start + skip;
    let glued = &s[from..end];
    let p = pats();
    let ids = p.id.is_match(glued).then(|| p.kv_id.captures_iter(glued));
    let mut names: Vec<usize> = (p.kv.captures_iter(glued))
        .chain(ids.into_iter().flatten())
        .chain(pats().property_end.captures(glued))
        .filter_map(|c| c.get(1))
        .map(|n| from + n.start())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut cut = end;
    // from the last one to the first: a value ends before the name behind it
    for at in names.into_iter().rev().filter(|at| *at > start) {
        let Some(next) = next_value(s, at, cut, skip > 0) else {
            continue;
        };
        let own = skip > 0
            || (next.quoted && next.glued)
            || ((next.quoted || next.end > end) && behind_mark(&s[start..at]));
        // text between its value and the cut would belong to neither
        if own && next.end >= cut {
            cut = at;
        }
    }
    cut
}

/// Is the name behind `before` set off from it by a mark? `my_password` and
/// `MyPassword` are one word.
fn behind_mark(before: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    !before.trim_end_matches(word).is_empty()
}

/// Does the value without quotes at `start..end` end before a glued name? Then
/// it is a value however short it is.
fn cut_at_name(s: &str, start: usize, end: usize) -> bool {
    end > start && pats().name_here.is_match(&s[end..])
}

/// The value of a name inside another value.
struct Next {
    end: usize,
    quoted: bool,
    /// Without a blank between the name and the value.
    glued: bool,
}

/// The value of the name at `at` when it is masked by its own name (or was
/// before), judged as [`mask_values`] and [`forms::mask_prose`] do. `cut`: where
/// a value without quotes ends that begins before it; None for such a one unless
/// `inline`.
fn next_value(s: &str, at: usize, cut: usize, inline: bool) -> Option<Next> {
    let Some(c) = pats().kv_here.captures(&s[at..]) else {
        let switch = || switch_value(s, at).filter(|_| inline);
        return forms::told_here(s, at)
            .or_else(switch)
            .map(|(end, quoted)| Next {
                end,
                quoted,
                glued: false,
            });
    };
    let (name, sep, quote) = (c.get(1)?.as_str(), c.get(2)?.as_str(), c.get(3));
    if !is_secret_name(s, at, name) {
        return None;
    }
    let start = at + c.get(0)?.end();
    let quote = quote.map(|q| q.as_str());
    let next = |len: usize| {
        Some(Next {
            end: start + len,
            quoted: quote.is_some(),
            glued: !sep.contains(char::is_whitespace),
        })
    };
    let rest = &s[start..];
    if let Some(n) = masked_len(rest) {
        return next(n);
    }
    if quote.is_none() {
        if placeholder(rest).is_some() {
            return None;
        }
        if let Some(n) = here_string(rest) {
            return next(2 + n);
        }
    }
    let len = if quote.is_some() {
        value_len(s, start, quote)
    } else if start < cut {
        if !inline {
            return None;
        }
        cut - start
    } else {
        // not up to the name glued to it in turn: a row of them is read once
        word_len(rest)
    };
    // the start of a long one tells enough: a row of names is read once
    let near = rest[..len].char_indices().nth(JUDGED);
    let v = &rest[..near.map_or(len, |(i, _)| i)];
    let short_name = matches!(name.len(), 2 | 4);
    if too_short(s, start, len, quote.is_some())
        || is_next_line(s, start, sep)
        || (near.is_none() && harmless(v))
        || (quote.is_none() && near.is_none() && names_the_next(v, &rest[len..]))
        || (short_name && !is_short_secret(&s[..at], sep, quote.is_some(), v))
    {
        return None;
    }
    next(len)
}

/// The value behind a switch (`,--password x`) whose name ends with the one at
/// `at`: its end, and whether it stands in quotes.
fn switch_value(s: &str, at: usize) -> Option<(usize, bool)> {
    let name = pats().name_here.find(&s[at..])?;
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '/';
    let before = s[..at].trim_end_matches(word);
    let dash = s[before.len()..].starts_with(['-', '/']);
    if !dash || !before.ends_with([',', ';', '(', '"', '\'', '`']) {
        return None;
    }
    let rest = &s[at + name.end()..];
    let value = rest.trim_start_matches([' ', '\t']);
    let quoted = value.starts_with(['"', '\'']);
    let start = s.len() - value.len() + usize::from(quoted);
    if let Some(n) = masked_len(&s[start..]) {
        return Some((start + n, quoted));
    }
    let len = if quoted {
        value_len(s, start, Some(&value[..1]))
    } else {
        word_len(value)
    };
    let v = &s[start..start + len];
    let none = value.len() == rest.len()
        || too_short(s, start, len, quoted)
        || harmless(v)
        || (!quoted && v.starts_with(['-', '/']));
    (!none).then_some((start + len, quoted))
}

/// Is a value without quotes rather the name of the value behind it (`password:
/// token=`, `password: secret "x"`)? `rest`: what follows it.
fn names_the_next(v: &str, rest: &str) -> bool {
    let marks = [':', '=', '"', '\'', '\\'];
    let name = v.trim_end_matches(marks);
    let named = name.len() < v.len() || rest.trim_start_matches([' ', '\t']).starts_with(marks);
    let more = (named && forms::value_follows(rest.trim_start())) || forms::is_told(rest);
    more && !forms::secret_like(name) && pats().name_end.is_match(name)
}

/// Does the name at `at` stand before a value that was masked already?
fn is_masked_name(s: &str, at: usize) -> bool {
    let c = pats().kv_here.captures(&s[at..]);
    c.and_then(|c| c.get(0))
        .is_some_and(|m| masked_len(&s[at + m.end()..]).is_some())
}

/// Is the value at `start` too short to be one?
fn too_short(s: &str, start: usize, len: usize, quoted: bool) -> bool {
    let v = &s[start..start + len];
    // cut off by the next name it is no value as it was written
    let cut = if quoted {
        !v.is_empty() && ends_at_name(s, start + len)
    } else {
        cut_at_name(s, start, start + len)
    };
    v.chars().nth(3).is_none() && !cut
}

/// "token:" at the end of a line: the next log line is not the value. Where a
/// command goes on, only an entry of its own is none.
fn is_next_line(s: &str, start: usize, sep: &str) -> bool {
    let p = pats();
    let other = if forms::has_mark(sep) {
        &p.entry
    } else {
        &p.log_line
    };
    sep.contains('\n') && other.is_match(&s[start..])
}

/// Length of a value without quotes; the first `skip` bytes belong to it.
fn bare_len(rest: &str, skip: usize) -> usize {
    let field = &pats().next_field;
    let mut in_run = false;
    for (i, c) in rest[skip..].char_indices().map(|(i, c)| (i + skip, c)) {
        // only the first backslash of a run looks ahead (else quadratic)
        let run_start = !std::mem::replace(&mut in_run, c == '\\');
        if at_record_end(rest, i, c) {
            return i;
        }
        let after = &rest[i + c.len_utf8()..];
        let next = after.chars().next();
        let ends = match c {
            c if c.is_whitespace() => true,
            '"' | '\'' => next.is_none_or(|n| !n.is_alphanumeric()),
            '\\' if run_start => {
                let r = after.trim_start_matches('\\');
                r.starts_with(['"', '\'']) && !r[1..].starts_with(char::is_alphanumeric)
            }
            '&' | ';' | ',' => {
                next.is_none_or(|n| n.is_whitespace() || matches!(n, '"' | '\'' | '\\'))
                    || after.starts_with("amp;")
                    || field.is_match(after)
            }
            '<' => after.starts_with(['/', '!']) || rest[i..].starts_with("<redacted:"),
            '>' => next.is_none_or(|n| n.is_whitespace() || n == '<'),
            _ => false,
        };
        if ends {
            return i;
        }
    }
    rest.len()
}

/// Stands behind every part of a record in [`mask_parts`], before the line
/// break: a blank like any other, but a secret does not go on across it. In the
/// text of a file a form feed is a character of a value like any other; only
/// the last one of a line ends that line a character early.
const PART_END: char = '\x0C';

/// What may end a line: a line break or the end of a part.
const LINE_END: [char; 3] = ['\r', '\n', PART_END];

/// End of the line, of a part of a record or of the CMTrace message.
fn at_record_end(s: &str, i: usize, c: char) -> bool {
    let behind = &s[i + c.len_utf8()..];
    matches!(c, '\r' | '\n')
        || (c == PART_END && (behind.is_empty() || behind.starts_with('\n')))
        || (c == ']' && s[i..].starts_with(CMTRACE_END))
}

/// Where a value in quotes ends on its line. A quote behind the name of a
/// secret and its separator (`token="`) is no ordinary closing quote: it opens
/// the value of that name, and the value before it was never closed. When
/// nothing or a blank or a mark follows, it may as well close a value that ends
/// like that (`"my secret="`); the value goes on to the next quote then, so that
/// neither reading shows a part of a secret.
#[derive(Default)]
struct Quoted {
    /// Up to the closing quote or the name of the next secret; None = not
    /// closed on this line.
    len: Option<usize>,
    /// The first quote behind such a name.
    first: Option<usize>,
    /// The last one, when it is more likely a closing one: the value ends there
    /// when no other quote follows.
    last: Option<usize>,
    /// The first quote that closes nothing by what follows it, see
    /// [`inside_word`] and [`opens_here_string`]: the text up to it is part of
    /// the value whatever comes behind.
    passed: Option<usize>,
}

/// So many quotes that may open or close are passed; the next one closes. A long
/// row of them is not read to its end once per value.
const DOUBTFUL: usize = 8;

/// `words`: a quote before a letter or a digit is part of the value (`it's`), as
/// for values without quotes. When the value was never closed, that quote may
/// stand inside another secret further on; ending there would leave the rest of
/// it without its name.
fn quoted(rest: &str, quote: &str, words: bool) -> Quoted {
    let mut found = Quoted::default();
    let Some(q) = quote.chars().last() else {
        return found;
    };
    let depth = quote.len() - 1; // backslashes before the opening quote
    let (mut slashes, mut doubtful) = (0, 0);
    let mut it = rest.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if at_record_end(rest, i, c) {
            break;
        }
        if c == q && slashes <= depth {
            let at = i - slashes;
            if let Some(name) = forms::property_before(&rest[..at]).filter(|_| words) {
                found.first = found.first.or(Some(at));
                found.len = Some(before_name(rest, name));
                break;
            }
            if let Some(pair) = pair_value_before(&rest[..at]).filter(|_| words) {
                found.first = found.first.or(Some(at));
                found.len = Some(before_name(rest, pair));
                break;
            }
            // doubled quote = a quote inside the value (PowerShell, CSV)
            if i > slashes && depth == 0 && it.peek().is_some_and(|(_, n)| *n == q) {
                it.next();
                slashes = 0;
                continue;
            }
            if words && opens_here_string(&rest[..at], &rest[i + c.len_utf8()..]).is_some() {
                found.passed = found.passed.or(Some(at));
                break; // see `open_len`: its name stays
            }
            let opens = opens_value(&rest[i + c.len_utf8()..]);
            let name = secret_name_before(&rest[..at]);
            let closing = ends_text(rest, i + c.len_utf8());
            let told = || told_name_before(&rest[..at]).filter(|_| !closing);
            let Some(name) = name.or_else(told) else {
                if words && inside_word(&rest[..at], &rest[i + c.len_utf8()..]) {
                    found.passed = found.passed.or(Some(at));
                    slashes = 0;
                    continue;
                }
                let pair = words.then(|| pair_before(rest, at)).flatten();
                found.len = Some(pair.map_or(at, |n| before_name(rest, n)));
                break;
            };
            found.first = found.first.or(Some(at));
            if opens {
                found.len = Some(before_name(rest, name));
                break;
            }
            doubtful += 1;
            if doubtful > DOUBTFUL {
                found.len = Some(at);
                break;
            }
            found.last = closing.then_some(at);
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
    }
    found
}

/// Start of the name when a quote between `before` and `after` opens a
/// here-string with a secret (`$password = @"`), or one that was masked before.
fn opens_here_string(before: &str, after: &str) -> Option<usize> {
    let name = before.strip_suffix('@')?;
    let begins = after.starts_with(['\r', '\n']) || masked_len(after).is_some();
    begins.then(|| secret_name_before(name)).flatten()
}

/// Start of the pair `key="DbPassword" value=` at the end of `text`: the quote
/// behind it opens the value of that pair and closes nothing.
fn pair_value_before(text: &str) -> Option<usize> {
    let from = near_end(text);
    Some(from + pats().pair_value.find(&text[from..])?.start())
}

/// Start of `key="DbPassword" value=` when the quote at `at` is the first one of
/// it: a value that is not closed ends before it, else the value behind that
/// name stays.
fn pair_before(rest: &str, at: usize) -> Option<usize> {
    let from = near_end(&rest[..at]);
    let start = from + pats().pair_start.find(&rest[from..at])?.start();
    ends_at_name(rest, start).then_some(start)
}

/// Does the value begin with a replaced one and end with the separator of a field
/// (`<redacted:password>status=`)? The quote behind it opens the value of that
/// field then, see [`before_field`].
fn field_behind_masked(before: &str) -> bool {
    masked_len(before).is_some() && before.trim_end().ends_with(['=', ':'])
}

/// Does a quote between `before` and `after` belong to the text around it? A
/// letter or a digit follows, and the quote neither stands right behind a
/// replaced value nor opens a field: its value (`PublicKeyToken="x`) or its
/// name (`{"id": `; glued to a word only the name of a secret), nor the name
/// of a secret with its separator inside the quotes (`'password:' is missing`).
fn inside_word(before: &str, after: &str) -> bool {
    let p = pats();
    let names_field = || {
        let name = p.quoted_field.captures(after).and_then(|c| c.get(1));
        let glued = before.ends_with(char::is_alphanumeric);
        name.is_some_and(|n| !glued || p.name_end.is_match(n.as_str()))
    };
    after.starts_with(char::is_alphanumeric)
        && !p.field_before.is_match(&before[near_end(before)..])
        && !names_field()
        && !p.quoted_secret.is_match(after)
        && !replaced_before(before)
        && !field_behind_masked(before)
}

/// Up to where a value in quotes goes that was never closed and ends at a quote
/// of the field behind it (`"x status="5"`, `"x {"id": 5}`): the name of that
/// field, or the quote when the name is glued to the value (`"x#status="5"`).
/// `end`: where the quote stands. None when the quote is no such one, and
/// when the value begins at a quote that closes something: what follows is the
/// text behind that one then, with names whose values must be found.
fn before_field(s: &str, start: usize, end: usize, quote: &str) -> Option<usize> {
    let (v, after) = (&s[start..end], s[end..].strip_prefix(quote)?);
    let opens = opens_value(after);
    if v.contains('\n') || is_closing(s, start, quote) {
        return None;
    }
    let p = pats();
    let from = near_end(v);
    if !opens && !(names_field(v) && opens_blank_value(after, quote)) {
        return None;
    }
    let Some(field) = p.field_before.find(&v[from..]) else {
        // glued to the value (`"x#y="5"`): no telling where the name begins,
        // unless the password was replaced before and what is left reads like a
        // name. With a digit in it, or behind any other placeholder, it may be
        // the rest of the password.
        let glued = v.trim_end().strip_suffix(['=', ':']).is_some_and(|text| {
            !text
                .strip_prefix("<redacted:password>")
                .is_some_and(|name| {
                    let name = name.trim_end();
                    (name.chars()).all(|c| is_name_char(c) && !c.is_numeric())
                })
        });
        return (glued || p.quoted_field.is_match(after) || names_field(v)).then_some(end);
    };
    let name = field
        .as_str()
        .trim_start_matches(|c: char| !is_name_char(c));
    let to = before_name(v, from + field.end() - name.len());
    // nothing before it: the text may as well be a value that ends with `=`
    Some(if to == 0 { end } else { start + to })
}

/// Does the name of a field with its separator end `text`, whatever it is glued
/// to? Not when that is a replaced value: the name was told apart from it.
fn names_field(text: &str) -> bool {
    let from = near_end(text);
    let name = pats().glued_field.captures(&text[from..]);
    name.and_then(|c| c.get(1))
        .is_some_and(|n| !replaced_before(&text[..from + n.start()]))
}

/// The first quote in the value from `start` to `end` that opens the value of a
/// field glued to it (`"x#status="5" more`): [`quoted`] passed it as part of a
/// word.
fn glued_field(s: &str, start: usize, end: usize, quote: &str) -> Option<usize> {
    let line = &s[start..start + line_len(&s[start..end])];
    let mut quotes = line.match_indices(quote).filter(|(i, _)| {
        line[i + quote.len()..].starts_with(char::is_alphanumeric) && names_field(&line[..*i])
    });
    let (at, _) = quotes.next()?;
    (!is_closing(s, start, quote)).then_some(start + at)
}

/// Does the quote before `after` open a value that begins with a blank (`status="
/// 5"`), although it looks like a closing one? The next quote on the line tells:
/// when that one closes (behind a word, before a blank or a mark), this one has
/// opened it. Else the text may stand behind a closing quote.
fn opens_blank_value(after: &str, quote: &str) -> bool {
    let Some(next) = quote.chars().last().and_then(|q| after.find(q)) else {
        return false;
    };
    let value = &after[..next];
    line_len(value) == next
        && value.starts_with(char::is_whitespace)
        && !value.ends_with(char::is_whitespace)
        && ends_text(after, next + 1)
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '-')
}

/// Start of the name of a secret that ends `text` together with its separator
/// (`token=`, `'token' : `).
fn secret_name_before(text: &str) -> Option<usize> {
    let text = text.trim_end();
    let text = text
        .strip_suffix("=>")
        .or_else(|| text.strip_suffix(['=', ':']))?
        .trim_end();
    let text = match text.strip_suffix(['"', '\'']) {
        Some(t) => t.trim_end_matches('\\'),
        None => text,
    };
    let from = near_end(text);
    let name = pats().property_end.captures(&text[from..])?.get(1)?;
    let at = from + name.start();
    is_secret_name(text, at, name.as_str()).then_some(at)
}

/// The same for a name whose value follows without a separator (`password is
/// "`, `--password "`).
fn told_name_before(text: &str) -> Option<usize> {
    if !text.ends_with([' ', '\t']) {
        return None;
    }
    // columns: any number of blanks between the name and the quote
    let from = near_end(text.trim_end_matches([' ', '\t']));
    let name = pats().told_end.captures(&text[from..])?;
    let word = name.get(2).or(name.get(3))?;
    let whole = name.get(1).unwrap_or(word); // `--DbPassword`
    is_secret_name(text, from + word.start(), word.as_str()).then_some(from + whole.start())
}

/// Where the last bytes of `text` begin that a name with all around it fits in.
fn near_end(text: &str) -> usize {
    let mut from = text.len().saturating_sub(64);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    from
}

/// Does the text behind a quote look like a value, not like what follows a
/// closing quote?
fn opens_value(after: &str) -> bool {
    let next = after.chars().next();
    masked_len(after).is_some()
        || next.is_some_and(|n| !n.is_whitespace() && !",;)]}:.!?>&|/<\\".contains(n))
}

/// End of a value before the name at `name`, without the blanks between them.
fn before_name(rest: &str, name: usize) -> usize {
    rest[..name].trim_end_matches([' ', '\t']).len()
}

/// Start of a name in quotes (`{"DbPassword": "`), with its quote. Without one
/// the name at `name` begins there: what is glued to it is part of the value.
fn quoted_name(rest: &str, name: usize) -> usize {
    let word = |c: char| c.is_ascii_alphabetic() || c == '_';
    let before = rest[..name].trim_end_matches(word);
    let Some(open) = before.strip_suffix(['"', '\'']) else {
        return name;
    };
    let open = open.trim_end_matches('\\');
    if name - before.len() <= 30 && open.ends_with([' ', '\t', '{', '[', ',', ';', '|']) {
        open.len()
    } else {
        name
    }
}

/// Length of a value whose quote is not closed: the line. When the value of the
/// last name on it stands on the next lines, or goes on there, the name stays:
/// without it that value could not be found.
fn open_len(s: &str, start: usize) -> usize {
    let rest = &s[start..];
    let line = line_len(rest);
    let below = rest[line..].trim_start_matches(|c: char| c.is_whitespace() || "=:>".contains(c));
    let to = rest.len() - below.len();
    let (p, text) = (pats(), &rest[..to]);
    // names with the id of a merge module, when there is one
    let ids = p.id.is_match(text).then(|| p.kv_id.captures_iter(text));
    let names = p.kv.captures_iter(text).chain(ids.into_iter().flatten());
    let names = names.filter_map(|c| {
        let (all, name) = (c.get(0)?, c.get(1)?);
        let secret = name.start() < line && is_secret_name(rest, name.start(), name.as_str());
        secret.then(|| (name.start(), all.end(), c.get(3).map(|q| q.as_str())))
    });
    let last = names
        .max_by_key(|n| n.0)
        .max(forms::last_told(&rest[..line]));
    let Some((name, from, quote)) = last else {
        return line;
    };
    // masked before: the text up to the name and what follows it. A second pass
    // must not take the name then.
    let before = &rest[..name];
    if (before.trim().is_empty() || replaced_before(before))
        && from <= line
        && replaced_before(&rest[from..line])
    {
        return before_name(rest, name);
    }
    let goes_on = match quote {
        Some(q) => {
            let v = &rest[from..];
            quoted(v, q, true).len.is_none()
                && !is_closing(s, start + from, q)
                && closed_below(v, q).is_some()
        }
        None => {
            let value = below.trim_start_matches(['"', '\'', '\\']);
            here_string(&rest[from..]).is_some()
                || (from >= line
                    && to > line
                    && !value.is_empty()
                    && !pats().log_line.is_match(value))
        }
    };
    if goes_on {
        before_name(rest, quoted_name(rest, name))
    } else {
        line
    }
}

/// Does the value in quotes that ends at `end` end before a name, not at its
/// closing quote or with its line?
fn ends_at_name(s: &str, end: usize) -> bool {
    let after = s[end..].trim_start_matches([' ', '\t']);
    pats().name_start.is_match(after)
}

/// Up to the end of the line or of the CMTrace message.
fn line_len(rest: &str) -> usize {
    let mut chars = rest.char_indices();
    let end = chars.find(|(i, c)| at_record_end(rest, *i, *c));
    end.map_or(rest.len(), |(i, _)| i)
}

/// How far back a quote is searched that the one behind a name may close.
const NEAR_QUOTE: usize = 200;

/// Does the quote that ends at `start` close something (`'password:' is
/// missing`) rather than open a value? Then a blank follows, or punctuation and
/// a blank, and the number of quotes before it on the line is odd.
fn is_closing(s: &str, start: usize, quote: &str) -> bool {
    if !ends_text(s, start) {
        return false;
    }
    let before = &s.as_bytes()[..start - quote.len()];
    let before = &before[before.len().saturating_sub(NEAR_QUOTE)..];
    let line = before.rsplit(|b| *b == b'\n').next().unwrap_or(before);
    let q = quote.as_bytes().last();
    line.iter().filter(|b| Some(*b) == q).count() % 2 == 1
}

/// Does the text behind a quote (at `start`) go on like behind a closing one:
/// with a blank, the end of the line, or punctuation before them?
fn ends_text(s: &str, start: usize) -> bool {
    let rest = &s[start..];
    let mark = |c: char| ".,;:!?)]}>/".contains(c);
    let near = rest.char_indices().find(|(_, c)| !mark(*c));
    near.is_none_or(|(i, c)| c.is_whitespace() || at_record_end(rest, i, c))
}

/// How far below its line the closing quote of a value is searched. A
/// passphrase or a key written over several lines fits in; a quote that was
/// never closed (the line was cut off) must not take the log behind it, and
/// the text is read a bounded number of times.
const BELOW_LINES: usize = 8;
const BELOW_BYTES: usize = 4096;

/// A block of base64 is longer than that: full lines that hold nothing but a
/// token do not count as one of these lines, up to this size.
const BELOW_BLOCK: usize = 32 * 1024;

/// Up to the closing quote on one of the next lines. None when there is none
/// near, when a new entry begins before it, and when the first quote found
/// opens something else or is an apostrophe: the value ends with its line then.
/// A quote behind the name of a secret is read as in [`Quoted`].
fn closed_below(rest: &str, quote: &str) -> Option<usize> {
    let q = quote.chars().last()?;
    let depth = quote.len() - 1;
    let first = line_len(rest);
    let (mut lines, mut slashes, mut last) = (0, 0, ' ');
    // the last quote behind the name of a secret
    let mut past = None;
    let mut block = 0;
    let mut it = rest[first..].char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let at = first + i;
        if c == '\n' {
            let full = forms::block_line_len(&rest[at + 1..]);
            if full > 0 && block + full <= BELOW_BLOCK {
                block += full;
            } else {
                lines += 1;
            }
            if lines > BELOW_LINES || pats().entry.is_match(&rest[at + 1..]) {
                return past;
            }
        } else if i > BELOW_BYTES + block || (c != '\r' && at_record_end(rest, at, c)) {
            return past;
        }
        if c == q && slashes <= depth {
            // a placeholder behind it: this quote opened a value that an
            // earlier step replaced, the search ends here
            let after = &rest[at + c.len_utf8()..];
            if let Some(name) = opens_here_string(&rest[..at], after) {
                // all up to that name, its value is told by it
                return Some(rest[..name].trim_end().len().max(first));
            }
            // it opens the value of a property or a pair on that line
            let before = &rest[..at - slashes];
            if forms::property_before(before).is_some() || pair_value_before(before).is_some() {
                return past;
            }
            if masked_len(after).is_some() {
                return past;
            }
            let next = it.peek().map(|(_, n)| *n);
            let opens = "=:([{,".contains(last);
            // doubled quote = a quote inside the value (PowerShell, CSV)
            if next == Some(q) && depth == 0 && !opens {
                it.next();
                last = c;
                continue;
            }
            // a blank or a separator behind it: `Zk7q=="` is padding there, no
            // name with a value of its own
            let stops = |n: char| n.is_whitespace() || ",;)]}".contains(n);
            let mark = |n: char| ":.!?>&|/<\\".contains(n);
            // `the password is '<x>'`: a blank before it and none behind it
            let near = before.trim_end_matches([' ', '\t']);
            let opens = opens || (near.len() < before.len() && !near.ends_with('\n'));
            let closes = next.is_none_or(|n| stops(n) || (mark(n) && !opens));
            if !closes {
                return past;
            }
            let Some(name) = secret_name_before(&rest[..at - slashes]) else {
                return Some(at - slashes);
            };
            // a name right at the start of the next line whose value begins
            // with a mark: a line of its own
            if rest.get(first..name).is_some_and(|b| b.trim().is_empty())
                && !ends_text(rest, at + c.len_utf8())
            {
                return past;
            }
            past = Some(at - slashes);
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        // `name: "value`: the blank between separator and quote does not count
        if !matches!(c, ' ' | '\t') {
            last = c;
        }
    }
    past
}

/// Length of the lines of a here-string (`@"`, lines, `"@`) behind its opening
/// quote. Its end stands at the start of a line, quotes in it mean nothing.
fn here_string(rest: &str) -> Option<usize> {
    let end = match rest.as_bytes() {
        [b'@', b'"', b'\r' | b'\n', ..] => "\n\"@",
        [b'@', b'\'', b'\r' | b'\n', ..] => "\n'@",
        _ => return None,
    };
    let mut near = rest.len().min(BELOW_BYTES);
    while !rest.is_char_boundary(near) {
        near -= 1;
    }
    let len = rest[2..near].find(end)? + 1;
    Some(len)
}

/// `name` found at `at` in `s`: false for look-alikes (`config=`, `bypass=`,
/// `PublicKeyToken=` of assembly names).
fn is_secret_name(s: &str, at: usize, name: &str) -> bool {
    let before = &s.as_bytes()[..at];
    // `%26sig%3D`: the code of a character is no part of the word
    let encoded =
        matches!(before, [.., b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit());
    let part_of_word = !encoded && before.last().is_some_and(u8::is_ascii_alphanumeric);
    let ends = |w: &str| {
        let from = before.len().checked_sub(w.len());
        from.is_some_and(|i| before[i..].eq_ignore_ascii_case(w.as_bytes()))
    };
    match name.to_ascii_lowercase().as_str() {
        "sig" => !part_of_word,
        "token" => !ends("publickey"),
        // `DbPass` is one, `bypass`, `ByPass` and `COMPASS` are not
        "pass" | "pw" => {
            let hump = name.starts_with(|c: char| c.is_ascii_uppercase())
                && before.last().is_some_and(u8::is_ascii_lowercase);
            (!part_of_word || hump) && !ends("by") && !ends("by-")
        }
        _ => true,
    }
}

/// Is `v` after a short name (`pass`, `pw`) a password? `pass=x`, `/pass:x`
/// and `"pass": "x"` are written by programs; "pass: x" may be prose.
fn is_short_secret(before: &str, sep: &str, quoted: bool, v: &str) -> bool {
    // without the lines the command goes on behind
    let mark = sep.find(['^', '`']).unwrap_or(sep.len());
    let sep = if mark < sep.len() {
        sep[..mark].trim_end()
    } else {
        sep
    };
    quoted
        || sep.ends_with(['=', '%', '>'])
        || sep.starts_with('%')
        || (sep == ":" && before.ends_with(['/', '-']))
        || forms::secret_like(v)
}

/// Kind shown in the placeholder and the hit list.
fn kind_of(name: &str) -> String {
    let k: String = name
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .collect();
    match k.as_str() {
        "passwd" | "pwd" | "pass" | "pw" | "passphrase" | "passwort" | "kennwort" => {
            "password".into()
        }
        _ => k,
    }
}

/// A value inside the value of a rejected short name is judged by this much of
/// it: a long row of such names would be read once per name.
const JUDGED: usize = 128;

/// Mask the value after every match of `re`. Groups: name, separator and
/// optional opening quote (the switch pattern has a second name group).
fn mask_values(s: &str, re: &Regex, put: Put) -> Option<String> {
    let mut out = forms::Out::new(s, put);
    let mut pos = 0;
    // end of the value of a rejected short name; names inside it still count
    let mut outer = 0;
    let quote_group = re.captures_len() - 1;
    while let Some(c) = re.captures_at(s, pos) {
        let mut start = c.get(0).map_or(pos, |m| m.end());
        let mut quote = c.get(quote_group).map(|m| m.as_str());
        pos = start;
        let (kind, secret) = match c.get(1) {
            Some(n) => (
                kind_of(n.as_str()),
                is_secret_name(s, n.start(), n.as_str()),
            ),
            None => ("password".to_string(), true),
        };
        let work_dir = c.get(1).is_some_and(|n| is_work_dir(s, n.start(), start));
        // before the value is measured: a long line full of look-alikes
        // ("PublicKeyToken=") would be read once per name
        if !secret || work_dir {
            continue;
        }
        let sep = c.get(quote_group - 1).map_or("", |m| m.as_str());
        let name_at = c.get(1).or(c.get(0)).map_or(start, |n| n.start());
        let to = start - quote.map_or(0, str::len);
        if forms::closes_code(s, name_at, to)
            || (quote_group == 4 && forms::no_argument(sep, quote, &s[start..]))
        {
            continue;
        }
        if quote.is_none() && placeholder(&s[start..]).is_some() {
            continue;
        }
        let here = here_string(&s[start..]).filter(|_| quote.is_none());
        if here.is_some() {
            quote = Some(&s[start + 1..start + 2]);
            start += 2;
        }
        let nested = quote.is_none() && start < outer;
        let mut len = if let Some(n) = here {
            n
        } else if sep.starts_with('%') {
            forms::encoded_len(&s[start..])
        } else if nested {
            outer - start // measured already
        } else {
            value_len(s, start, quote)
        };
        // the quote that ends it opens the value of another name of this kind
        if let Some(q) = quote.filter(|_| here.is_none() && std::ptr::eq(re, &pats().kv_id)) {
            let mut to = s.len().min(start + len + q.len());
            // an open value ends without it, before any letter
            while !s.is_char_boundary(to) {
                to -= 1;
            }
            let last = re.find_iter(&s[start..to]).last();
            if let Some(m) = last.filter(|m| m.end() > len) {
                len = before_name(&s[start..], m.start());
            }
        }
        if s[start..].starts_with('<') && s[start + len..].starts_with('>') {
            len += 1; // `<abc>` as a value
        }
        if (quote_group == 4 || forms::has_mark(sep)) && here.is_none() {
            len = forms::before_mark(s, start, start + len, quote) - start;
        }
        let v = &s[start..start + len];
        // "--password --quiet": the next switch is not the value
        let command = quote_group == 4 || forms::has_mark(sep);
        let next_switch = command && quote.is_none() && v.starts_with(['-', '/']);
        let next_line = is_next_line(s, start, sep);
        // "pw = /token: password: x": the value is the next name
        let inner = c.get(1).is_some_and(|n| n.start() < outer);
        // as it stands there, not up to a name glued to it
        let word = if quote.is_none() && cut_at_name(s, start, start + len) {
            word_len(&s[start..])
        } else {
            len
        };
        if forms::is_name(&s[start..start + word], &s[start + word..], inner) {
            continue;
        }
        let (judged, whole) = match v.char_indices().find(|(i, _)| nested && *i >= JUDGED) {
            Some((i, _)) => (&v[..i], false),
            None => (v, true),
        };
        // cut off by the next name it is no value as it was written
        let cut =
            quote.is_some() && here.is_none() && !v.is_empty() && ends_at_name(s, start + len);
        let short = too_short(s, start, len, quote.is_some() && here.is_none());
        if short || (whole && harmless(v)) || next_switch || next_line {
            continue;
        }
        let name = c.get(1).filter(|_| quote_group == 3);
        if let Some(n) = name.filter(|n| matches!(n.len(), 2 | 4)) {
            if !is_short_secret(&s[..n.start()], sep, quote.is_some(), judged) {
                outer = start + len;
                continue;
            }
        }
        pos = start + len;
        // a value in quotes that took its line is open: a value on that line
        // may go on below as one without quotes does
        if quote.is_none() || s[pos..].starts_with(['\r', '\n']) {
            pos = forms::wrapped_end(s, start, pos);
        }
        out.redact(start, pos, &kind);
        // the separator before the next switch went with the value: the search
        // begins at it
        if cut && quote_group == 4 && s[start..pos].ends_with([';', ',', '(', '`', '"', '\'']) {
            pos -= 1;
        }
    }
    out.done()
}

/// Mask secrets in `s`; returns the new text and hits per kind.
pub fn mask_secrets(s: &str) -> (String, Hits) {
    let mut hits = Hits::new();
    let text = scan(s, &mut |kind, value| {
        count(&mut hits, kind, value);
        placeholder_of(kind)
    });
    (text.into_owned(), hits)
}

/// Mask the text of a whole file: like [`mask_secrets`], and
/// * the number of lines stays: line breaks inside a value (a private key, a
///   wrapped token) follow its placeholder;
/// * UTF-16 inside an ANSI log (`>>` in Windows PowerShell), which shows up as
///   `p\0a\0s\0s\0`, is read as well.
///
/// The text is copied only when there is something to replace: a large file
/// without a secret stays in memory once.
pub fn mask_text(s: &str) -> (Cow<'_, str>, Hits) {
    static WIDE: OnceLock<Regex> = OnceLock::new();
    let mut hits = Hits::new();
    let mut put = |kind: &str, value: &str| {
        count(&mut hits, kind, value);
        let breaks = value.bytes().filter(|b| *b == b'\n').count();
        placeholder_of(kind) + &"\n".repeat(breaks)
    };
    if !s.contains('\0') {
        let text = scan(s, &mut put);
        return (text, hits);
    }
    let re = WIDE.get_or_init(|| Regex::new(r"(?:[\x09-\x7E\u{A0}-\u{FF}]\x00){8,}").unwrap());
    let narrow = re.replace_all(s, |c: &Captures| {
        let plain = c[0].replace('\0', "");
        let masked = scan(&plain, &mut put);
        if masked == plain {
            return c[0].to_string();
        }
        masked.chars().flat_map(|c| [c, '\0']).collect()
    });
    let text = match narrow {
        Cow::Borrowed(s) => scan(s, &mut put),
        Cow::Owned(s) => Cow::Owned(scan(&s, &mut put).into_owned()),
    };
    (text, hits)
}

/// [`mask_text`] for a text that is not needed any more afterwards.
pub fn clean_text(text: String) -> (String, Hits) {
    let (clean, hits) = mask_text(&text);
    let clean = replaced(clean);
    (clean.unwrap_or(text), hits)
}

/// The new text, when there is one.
fn replaced(text: Cow<str>) -> Option<String> {
    match text {
        Cow::Borrowed(_) => None,
        Cow::Owned(text) => Some(text),
    }
}

/// One value of a record (event data, insertion strings, ETW fields): name
/// (empty for none) and value.
pub type Part = (String, String);

/// `Name=value` as records are shown.
pub fn part_text((name, value): &Part) -> String {
    if name.is_empty() {
        value.clone()
    } else {
        format!("{name}={value}")
    }
}

/// Mask the parts of one record before they are cut and joined for display:
/// their texts ([`part_text`]), `None` when there is nothing to mask. The value
/// of a field named like a secret goes as a whole. Every part is a line of its
/// own here, so a value in the part behind its name is found; a secret that
/// goes on over several lines ends with its part.
pub fn mask_parts(parts: &[Part]) -> Option<(Vec<String>, Hits)> {
    let mut fields = Hits::new();
    // name as shown, text to scan
    let split = |part: &Part| -> (String, String) {
        let (name, value) = part;
        match field_kind(name, value) {
            Some(kind) if value.chars().nth(3).is_some() => {
                let ph = placeholder_of(&kind);
                *fields.entry(kind).or_default() += 1;
                (format!("{name}="), ph)
            }
            // the element of a list without names: its text stands for itself
            _ if name == "Data" => (format!("{name}="), value.clone()),
            _ => (String::new(), part_text(part)),
        }
    };
    let mut texts: Vec<(String, String)> = parts.iter().map(split).collect();
    let more = mask_key_parts(&mut texts);
    add_hits(&mut fields, more);
    // behind every part, the last one too: what is taken off below is never
    // a form feed of the part itself
    let lines: Vec<String> = texts
        .iter()
        .map(|(_, t)| format!("{t}{PART_END}"))
        .collect();
    let text = lines.join("\n");
    let (masked, mut hits) = mask_text(&text);
    add_hits(&mut hits, fields);
    if hits.is_empty() && masked == text {
        return None;
    }
    // the number of lines stays, so each part gets its own lines back
    let mut lines = masked.split('\n');
    let mut last = String::new();
    let own = |((name, text), part): (&(String, String), &Part)| {
        let n = text.matches('\n').count() + 1;
        let own: Vec<&str> = lines.by_ref().take(n).collect();
        let own = own.join("\n");
        let own = own.strip_suffix(PART_END).unwrap_or(&own);
        let mut shown = format!("{name}{own}");
        if name.is_empty() && name_went(&part.0, own) {
            // the name comes back; what stood behind it stays masked
            let gone = if own.starts_with("<redacted:") {
                ""
            } else {
                &last
            };
            shown = format!("{}={gone}{own}", part.0);
        }
        if let Some(i) = shown.rfind("<redacted:") {
            let len = masked_len(&shown[i..]).unwrap_or(0);
            last = shown[i..i + len].to_string();
        }
        shown
    };
    Some((texts.iter().zip(parts).map(own).collect(), hits))
}

/// Did the name of a part go with a secret that began in a part before it (an
/// element whose end stands further down, a scheme at the end of a field)?
/// `text`: what is left of the part. A name that holds a secret stays away.
fn name_went(name: &str, text: &str) -> bool {
    let first = name.chars().next();
    first.is_some_and(|c| !text.starts_with(c)) && mask_text(name).1.is_empty()
}

/// A key whose lines are parts of their own, without a name (insertion
/// strings): the parts behind an unfinished key that hold only base64 go too.
fn mask_key_parts(texts: &mut [(String, String)]) -> Hits {
    let mut hits = Hits::new();
    let mut open = false;
    for (_, text) in texts {
        let more = open && !text.is_empty() && key_lines_len(&format!("\n{text}")) > text.len();
        if more {
            *text = placeholder_of("private-key") + &"\n".repeat(text.matches('\n').count());
            *hits.entry("private-key".into()).or_default() += 1;
            continue;
        }
        let begin = pats().key_begin.find_iter(text).last();
        open = begin.is_some_and(|m| {
            let rest = &text[m.end()..];
            !rest.contains("-----END") && key_len(rest) == rest.len()
        });
    }
    hits
}

/// The text of a part as [`mask_parts`] returns it, split into `Name=` and the
/// value. A name that holds a secret itself may leave no `Name=`: all of the text
/// is the value then.
pub fn split_part<'a>(text: &'a str, name: &str) -> (&'a str, &'a str) {
    match text.strip_prefix(name).filter(|_| !name.is_empty()) {
        Some(rest) if rest.starts_with('=') => text.split_at(name.len() + 1),
        _ => ("", text),
    }
}

/// Add the counts of `more` to `all`.
pub fn add_hits(all: &mut Hits, more: Hits) {
    for (kind, n) in more {
        *all.entry(kind).or_default() += n;
    }
}

fn placeholder_of(kind: &str) -> String {
    format!("<redacted:{kind}>")
}

/// Longest private key: 16384 bits are about 13 KB in base64.
const KEY_BYTES: usize = 32 * 1024;

/// Private keys: from BEGIN to END, or as far as the lines are part of the key
/// (file cut or still being written); and the end of one without its BEGIN.
fn mask_keys(s: &str, put: Put) -> Option<String> {
    let p = pats();
    let mut out = forms::Out::new(s, &mut *put);
    let mut pos = 0;
    while let Some(m) = p.key_begin.find_at(s, pos) {
        pos = m.end() + key_len(&s[m.end()..]);
        out.redact(m.start(), pos, "private-key");
    }
    let out = out.done();
    let tail = |c: &Captures| put("private-key", &c[0]);
    let rest = p.key_tail.replace_all(out.as_deref().unwrap_or(s), tail);
    replaced(rest).or(out)
}

/// Length of a key behind its BEGIN line.
fn key_len(rest: &str) -> usize {
    static END: OnceLock<Regex> = OnceLock::new();
    let end = END.get_or_init(|| Regex::new(r"^-----END [A-Z ]*PRIVATE KEY-----").unwrap());
    let near = &rest.as_bytes()[..rest.len().min(KEY_BYTES)];
    let stop = near
        .windows(2)
        .position(|w| w == b"--" || w == [PART_END as u8, b'\n']);
    if let Some(m) = stop.and_then(|i| end.find(rest.get(i..)?).map(|m| i + m.end())) {
        return m;
    }
    key_lines_len(rest)
}

/// A digit, a sign, or upper case behind lower case: no ordinary word.
fn is_coded(line: &str) -> bool {
    let b = line.as_bytes();
    b.iter().any(|b| b.is_ascii_digit() || b"+/=".contains(b))
        || b.windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

/// A run of base64 this long with text behind it on its line is part of a key
/// without its END (as in `key_tail`).
const KEY_RUN: usize = 32;

/// Length of the lines behind BEGIN that belong to a key without its END.
fn key_lines_len(rest: &str) -> usize {
    let blank = [' ', '\t'];
    let skip = |i: usize, set: &[char]| rest.len() - rest[i..].trim_start_matches(set).len();
    let base64 = |i: usize| {
        let text = &rest[i..];
        let digit = |c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/';
        let body = text.trim_start_matches(digit);
        let pad = body.len() - body.trim_start_matches('=').len();
        i + text.len() - body.len() + pad.min(2)
    };
    // line breaks, also as written in JSON (`\n`)
    let breaks = |mut i: usize| loop {
        let next = skip(i, &[' ', '\t', '\r', '\n']);
        let code = rest[next..].starts_with("\\n") || rest[next..].starts_with("\\r");
        if !code {
            return next;
        }
        i = next + 2;
    };
    let (mut end, mut lines) = (0, 0);
    // the rest of the line itself: a key whose line breaks were lost
    loop {
        let from = skip(end, &blank);
        let to = base64(from);
        if to - from < 16 {
            break;
        }
        (end, lines) = (to, 1);
    }
    let mut at = breaks(end);
    // the header of an encrypted key
    for name in ["Proc-Type: ", "DEK-Info: "] {
        if rest[at..].starts_with(name) {
            let line = &rest[at..];
            end = at + line.find(LINE_END).unwrap_or(line.len());
            end = at + line[..end - at].find("\\n").unwrap_or(end - at);
            at = breaks(end);
        }
    }
    while at > end {
        let to = base64(at);
        let line = &rest[at..to];
        let behind = &rest[skip(to, &blank)..];
        let whole = behind.is_empty()
            || behind.starts_with(LINE_END)
            || behind.starts_with(['"', '\'', '\\', '<'])
            || behind.starts_with(CMTRACE_END);
        // the last line is shorter: the text ends here, or it is data by its look
        let last = !behind.starts_with(['\r', '\n', '\\']);
        let short = lines > 0 && !line.is_empty() && (last || is_coded(line));
        if !whole {
            // text behind it (the line was cut, a note): a long run with a
            // digit or a sign in it is no word, it goes without the text
            let coded = |b: u8| b.is_ascii_digit() || b == b'+' || b == b'/';
            if line.len() >= KEY_RUN && line.bytes().any(coded) {
                end = to;
            }
            break;
        }
        if !(line.len() >= 16 || short) {
            break;
        }
        (end, lines) = (to, lines + 1);
        if line.len() < 16 {
            break;
        }
        at = breaks(end);
    }
    end
}

/// So often at most are the values without a separator judged again.
const JUDGED_AGAIN: usize = 4;

/// Every step in turn; each gives a new text only when it replaced something.
fn scan<'a>(s: &'a str, put: Put) -> Cow<'a, str> {
    let p = pats();
    let mut out = Cow::Borrowed(s);
    macro_rules! step {
        ($new:expr) => {
            if let Some(text) = $new {
                out = Cow::Owned(text);
            }
        };
    }
    step!(mask_keys(&out, put));
    step!(forms::mask_group(&out, &p.jwt, 0, "jwt", put));
    step!(forms::mask_prefixed(&out, put));
    step!(forms::mask_bearer(&out, &p.bearer, put));
    step!(replaced(p.url_cred.replace_all(&out, |c: &Captures| {
        format!("{}{}{}", &c[1], put("url-password", &c[2]), &c[3])
    })));
    step!(forms::mask_url_tokens(&out, put));
    step!(forms::mask_host_creds(&out, false, put));
    step!(forms::mask_cookies(&out, put));
    step!(forms::mask_authorization(&out, put));
    step!(forms::mask_tags(&out, put));
    step!(mask_values(&out, &p.pair, put));
    step!(forms::mask_registry(&out, put));
    step!(forms::mask_positional(&out, put));
    step!(mask_values(&out, &p.switch, put));
    step!(mask_values(&out, &p.kv, put));
    step!(forms::mask_prose(&out, put));
    if let Some(text) = judge_again(&out, false, put) {
        out = Cow::Owned(text);
    }
    let mut late = false; // did a step below replace something?
    macro_rules! late {
        ($new:expr) => {
            if let Some(text) = $new.filter(|text| *text != *out) {
                out = Cow::Owned(text);
                late = true;
            }
        };
    }
    late!(forms::mask_property_changes(&out, put));
    for (re, kind) in [(&p.aws, "cloud-key"), (&p.bitlocker, "recovery-password")] {
        step!(replaced(
            re.replace_all(&out, |c: &Captures| put(kind, &c[0]))
        ));
    }
    // Names with the id of a merge module come last. What is replaced here is
    // text the steps above left readable, and none of them loses a name to it.
    if p.id.is_match(&out) {
        late!(mask_values(&out, &p.pair_id, put));
        late!(mask_values(&out, &p.kv_id, put));
        late!(forms::mask_with_id(&out, put));
    }
    late!(forms::mask_task_password(&out, put));
    late!(forms::mask_open_positional(&out, put));
    if late {
        if let Some(text) = judge_again(&out, true, put) {
            out = Cow::Owned(text);
        }
    }
    out
}

type Step = fn(&str, Put) -> Option<String>;

/// A value behind an open quote that has no name with a separator (by position,
/// told in words) is judged by what follows on its line: again when a value
/// further on was replaced. `all`: with the forms whose steps come last.
fn judge_again(s: &str, all: bool, put: Put) -> Option<String> {
    let id = all && pats().id.is_match(s);
    let mut out: Option<String> = None;
    for _ in 0..JUDGED_AGAIN {
        let mut changed = false;
        let steps: [(bool, Step); 4] = [
            (true, forms::mask_positional),
            (true, forms::mask_prose),
            (id, forms::mask_with_id),
            (all, forms::mask_open_positional),
        ];
        for (_, step) in steps.into_iter().filter(|(on, _)| *on) {
            let text = out.as_deref().unwrap_or(s);
            if let Some(new) = step(text, &mut *put).filter(|new| new != text) {
                out = Some(new);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    out
}

/// A named field (JSON object member): the placeholder when `name` ends like a
/// secret and `value` is one, or the value of a proxy setting without its
/// password. Else None.
pub fn mask_field(name: &str, value: &str) -> Option<String> {
    if name.to_ascii_lowercase().contains("proxy") {
        let masked = forms::mask_host_creds(value, true, &mut |kind, _| placeholder_of(kind));
        if masked.is_some() {
            return masked;
        }
    }
    field_kind(name, value).map(|kind| placeholder_of(&kind))
}

/// Kind of the secret in a field, `None` when it holds none.
fn field_kind(name: &str, value: &str) -> Option<String> {
    let c = pats().field_name.captures(name)?;
    let secret = is_secret_name(name, c.get(1)?.start(), &c[1]);
    (secret && !value.is_empty() && !harmless(value)).then(|| kind_of(&c[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_typical_secrets() {
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX2hlcmU";
        let text = format!(
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\ntoken {jwt}\npassword=Hunter2!x\n\"client_secret\": \"s3cr3tvalue\"\nhttps://u:pw1234@host.example/x\nkey 123456-123456-123456-123456-123456-123456-123456-123456\nAKIAABCDEFGHIJKLMNOP\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\nsig=AbCdEf123%3D&se=2026\n"
        );
        let (m, hits) = mask_secrets(&text);
        for bad in [
            "abcdefghijklmnopqrstuvwxyz012345",
            "Hunter2",
            "s3cr3tvalue",
            "pw1234",
            "123456-123456",
            "AKIAABCD",
            "MIIabc",
            "AbCdEf123",
            "eyJzdWIi",
        ] {
            assert!(!m.contains(bad), "{bad} left in:\n{m}");
        }
        assert!(m.contains("Bearer <redacted:auth-header>"), "{m}");
        assert!(m.contains("password=<redacted:password>"));
        assert!(m.contains("se=2026"));
        for k in [
            "auth-header",
            "jwt",
            "password",
            "clientsecret",
            "url-password",
            "recovery-password",
            "cloud-key",
            "private-key",
            "sig",
        ] {
            assert!(hits.contains_key(k), "missing {k}: {hits:?}");
        }
    }

    #[test]
    fn parts_keep_their_place() {
        let v = "Zk7#vQ2pLm";
        let name = "Password";
        let part = |n: &str, v: &str| (n.to_string(), v.to_string());
        let parts = [
            part(name, &format!("{v} {v}\n{v}")),
            part("User", "a\nb"),
            part("", &format!("{name}:")),
            part("", v),
            part("ElevatedToken", "%%1842"),
        ];
        let (m, hits) = mask_parts(&parts).unwrap();
        let r = "<redacted:password>";
        let want = [
            format!("{name}={r}"),
            "User=a\nb".into(),
            format!("{name}:"),
            r.into(),
            "ElevatedToken=%%1842".into(),
        ];
        assert_eq!(m, want);
        assert_eq!(hits["password"], 2);
        assert!(mask_parts(&parts[4..]).is_none());
    }

    /// A key without its end, or a quote that stays open, takes nothing of the
    /// next part.
    #[test]
    fn a_secret_stays_in_its_part() {
        let part = |n: &str, v: &str| (n.to_string(), v.to_string());
        let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        let key = format!("-----BEGIN PRIVATE KEY-----\n{line}\n{line}");
        let (r, k) = ("<redacted:password>", "<redacted:private-key>");
        let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
        for (first, want) in [
            (key.clone(), format!("{k}\n\n")),
            (
                "password=\"Zk7#vQ 2pLm".to_string(),
                format!("password=\"{r}"),
            ),
            (
                "net user bob Zk7#vQ2pLm".to_string(),
                format!("net user bob {r}"),
            ),
            ("PWD=C:\\Windows".to_string(), "PWD=C:\\Windows".into()),
        ] {
            let parts = [
                part("", &first),
                part("Hash", hash),
                part("Text", "wide\" Zk\nEND"),
                part("password", "Zk7#vQ2pLm"),
            ];
            let (m, _) = mask_parts(&parts).unwrap();
            assert_eq!(
                m,
                [
                    want,
                    format!("Hash={hash}"),
                    "Text=wide\" Zk\nEND".into(),
                    format!("password={r}"),
                ]
            );
        }
        // lines of a key as parts without a name
        let begin = "-----BEGIN PRIVATE KEY-----";
        let parts = [
            part("", begin),
            part("", line),
            part("", line),
            part("", "ok, done"),
        ];
        let (m, _) = mask_parts(&parts).unwrap();
        assert_eq!(m, [k, k, k, "ok, done"]);
    }

    #[test]
    fn token_in_url_query() {
        // Query key built at run time so the source has no literal key=value.
        let key = "token";
        let url = format!(
            "https://enroll.example.org/Discovery.svc?{key}=00000000-1111-2222-3333-444444444444&x=1"
        );
        let (m, hits) = mask_secrets(&url);
        assert_eq!(
            m,
            format!("https://enroll.example.org/Discovery.svc?{key}=<redacted:token>&x=1")
        );
        assert_eq!(hits.get("token"), Some(&1));
    }

    #[test]
    fn leaves_ordinary_log_lines_alone() {
        for line in [
            "<![LOG[[Win32App] Got 3 apps]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">",
            "Password: ********",
            "PasswordRequired=false",
            "TokenType: none",
            "Token: none",
            "2026-12-18 10:00:00, Info CBS Session: 31234567_123456789",
        ] {
            let (m, hits) = mask_secrets(line);
            assert_eq!(m, line);
            assert!(hits.is_empty());
        }
    }
}
