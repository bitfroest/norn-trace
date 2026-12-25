//! Secrets that are not written as `name=value`: values that go on in the
//! next line, headers, passwords by position on a command line, registry
//! output, prose. Every function reads the text once: what was looked at and
//! left alone is not read again for the next match.

use super::{
    at_record_end, before_field, cut_at_name, ends_at_name, error_code, glued_field, harmless,
    is_masked_name, is_secret_name, kind_of, line_len, quoted, value_len, word_len, Put, ID, KEYS,
    LINE_END, MASKED, SHORT,
};
use regex::Regex;
use std::sync::OnceLock;

struct Forms {
    tag: Regex,
    named_tag: Regex,
    named_tag_id: Regex,
    cookie: Regex,
    authorization: Regex,
    parameter: Regex,
    last_name: Regex,
    told: Regex,
    url_token: Regex,
    host_cred: Regex,
    registry: Regex,
    registry_id: Regex,
    net: Regex,
    user_switch: Regex,
    p_switch: Regex,
    task_password: Regex,
    task_account: Regex,
    task_command: Regex,
    task_line: Regex,
    task_option: Regex,
    task_option_behind: Regex,
    prose: Regex,
    prose_id: Regex,
    prose_here: Regex,
    property: Regex,
    prefixed: Regex,
}

/// `<setting name="Password" …><value>x</value>`, `<Data Name='Password'>x</Data>`;
/// `id`: what has to stand behind the name.
fn named_tag(id: &str) -> String {
    format!(
        r#"(?i)<[\w:.-]+\s[^<>]*?\b(?:name|key)\s*=\s*["'][^"'<>]*?({KEYS}){id}["'](?:[^<>]*[^<>/])?>\s*(?:<value>\s*)?(<!\[CDATA\[)?"#
    )
}

fn registry(id: &str) -> String {
    format!(r"(?i)({KEYS})\d{{0,2}}{id}[ \t]+REG_(?:(?:EXPAND_|MULTI_)?SZ|BINARY)[ \t]+")
}

fn prose_form(id: &str) -> String {
    format!(r#"(?i)({KEYS}){id}(?:[ \t]+(?:is|was|ist|lautet):?[ \t]+|([ \t]+))(\\*["'])?"#)
}

/// The options of `schtasks /create` and `/change`.
const TASK_OPTIONS: &str = "s|u|p|ru|rp|sc|mo|d|m|i|tn|tr|st|ri|et|du|k|xml|v1|f|rl|delay|it|np|z|sd|ed|ec|hresult|enable|disable|create|change";

/// The end of a line a shell goes on behind, with the indentation of the next.
const GOES_ON: &str = r"[\^`]\r?\n[ \t]*";

/// What stands between a switch and its value: blanks, and the ends of the lines
/// the command goes on behind (at most [`super::BELOW_LINES`]).
pub(super) fn gap() -> String {
    format!(r"(?:[ \t]+|{GOES_ON})(?:{GOES_ON}){{0,8}}")
}

/// The same where nothing has to stand between them (`--password=`).
pub(super) fn no_gap() -> String {
    format!(r"(?:{GOES_ON}){{0,8}}")
}

/// Behind a switch in quotes of its own: its value is the next element of a list of
/// arguments (`'-Password', 'x'`), which goes on behind the comma.
pub(super) const NEXT_ARGUMENT: &str = r#"\\*["'][ \t]*,[ \t]*(?:[\^`]?\r?\n[ \t]*)?"#;

/// A switch of schtasks with the opening quote of its value. The command takes
/// `/` and `-`, a blank and a colon, no `--` and no `=`. In turn: the switch in
/// quotes of its own (`"/rp" "x"`, `'/rp','x'`), with its value in the same
/// quotes (`"/rp:x"`, group 2), and as it is mostly written. The value may stand on
/// a line below when the command goes on there.
fn task_switch(name: &str) -> String {
    format!(
        r#"(?i)(?:\\*["'][/-]{name}\\*["'](?:[ \t]*,[ \t]*(?:\r?\n[ \t]*)?|[ \t]+|{GOES_ON})(?:{GOES_ON}){{0,8}}(\\*["'])?|(\\*["'])[/-]{name}:|(?:^|[\s"'`(,;]|{MASKED})[/-]{name}(?:[ \t]+|:|{GOES_ON})(?:{GOES_ON}){{0,8}}(\\*["'])?)"#
    )
}

fn forms() -> &'static Forms {
    static F: OnceLock<Forms> = OnceLock::new();
    let re = |s: &str| Regex::new(s).unwrap();
    F.get_or_init(|| Forms {
        // <Password>x</Password>, <Password><Value>x</Value>
        tag: re(&format!(
            r"(?i)<(?:\w+:)?\w*?({KEYS}|keymaterial)(?:\s[^<>]*)?>\s*(?:<value>\s*)?(<!\[CDATA\[)?"
        )),
        named_tag: re(&named_tag("")),
        named_tag_id: re(&named_tag(ID)),
        cookie: re(
            r#"(?i)\b(?:(set-cookie2?)|cookies?)(?:\\*["'])?[ \t]*[:=][ \t]*(?:\\*["'])?"#,
        ),
        authorization: re(
            r#"(?i)\b(?:proxy-)?(?:(authorization)|authenticate)(?:\\*["'])?[ \t]*[:=][ \t]*(?:\\*["'])?"#,
        ),
        // the next `name=value` of a header, with what separates it from the last
        parameter: re(
            r#"^(?:[ \t]*,\s*|[ \t]+)?([A-Za-z]+)\*?[ \t]*=[ \t]*(\\*["'])?"#,
        ),
        // a word that ends with a name later steps look for, or with the one
        // command they look for
        last_name: re(&format!(
            r"(?i)(?:{KEYS}|{SHORT}|authorization|authenticate|cookie2?|convertto-securestring)\d{{0,2}}=*$"
        )),
        // what follows a name whose value is told in words, see `prose`
        told: re(r"(?i)^[ \t]+(?:is|was|ist|lautet):?[ \t]+\S"),
        url_token: re(r"(?i)\b[a-z][a-z0-9+.-]*://([a-z0-9_-]{20,})@"),
        // user:password@host, user:password@host:8080
        host_cred: re(
            r#"(?:^|[\s"'=;,(])([\w.%+\\-]+):([^\s"',;<>]+)@[\w.-]*\w(:\d{2,5}\b)?"#,
        ),
        registry: re(&registry("")),
        registry_id: re(&registry(ID)),
        // net use [X:] \\server\share [/option …] <password>, net user <name> <password>
        // between two of them the command may go on in the next line
        net: re(&concat!(
            r#"(?i)\bnet1?(?:\.exe)?["']?~(?:"#,
            r#"use~(?:(?:[a-z]:|\*)~)?(?:"\\\\[^"\r\n]*"|\\\\[^\s"]+)(?:~"#,
            // an option, also with its value or all of it in quotes: `/user:"a b"`
            // or with its value on the next line
            r#"(?:/\w+:%(?:"[^"\r\n]*"|[^\s"]+)|/\w+:\\*"[^"\r\n]*"|/\w+:'[^'\r\n]*'|\\*"/[^"\r\n]*"|/[^\s"]+))*"#,
            r#"|user~(?:"[^"\r\n]+"|[^\s"/]+))~(\\*["'])?"#,
        )
        .replace('~', &gap())
        .replace('%', &format!("(?:{GOES_ON}){{1,8}}"))),
        user_switch: re(
            &format!(r#"(?i)(?:^|[\s"'`(,;]|{MASKED})(?:--?|/)(?:u|usr|user|user-?name|login)(?:[ \t]|[:=]|[\^`]\r?\n|\\*["'][ \t]*,)"#),
        ),
        p_switch: re(&format!(
            r#"(?i)(?:^|[\s"'`(,;]|{MASKED})(?:--?|/)p({}|[:=]{}|{NEXT_ARGUMENT})(\\*["'])?"#,
            gap(),
            no_gap()
        )),
        task_password: re(&task_switch("rp")),
        task_account: re(&task_switch("ru")),
        // the command itself, for a password without an account beside it
        task_command: re(r#"(?i)\bschtasks(?:\.exe)?\\*["']?[ \t]+[/-](?:create|change)\b"#),
        task_line: re(
            r#"(?i)\bschtasks|(?:^|[\s"'`(,;])[/-](?:create|change|xml|tn|tr|sc|rp)\b"#,
        ),
        task_option: re(&format!(r"(?i)^(?:/\?|[/-](?:{TASK_OPTIONS})(?::|$))")),
        task_option_behind: re(&format!(
            r#"(?i)[ \t][/-](?:{TASK_OPTIONS})(?:[\s:"'\\]|$)"#
        )),
        prose: re(&prose_form("")),
        prose_id: re(&prose_form(ID)),
        prose_here: re(&format!("^(?:{})", prose_form(""))),
        // a verbose installer log: `PROPERTY CHANGE: Adding NAME property. Its value is '`
        property: re(r#"(?i)([^\s"']+) property\. Its (?:current )?value is '"#),
        // access tokens whose issuer marks them with a prefix
        prefixed: re(concat!(
            r"\b(?:gh[oprsu]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}",
            r"|glpat-[A-Za-z0-9_-]{20,}|xox[abeoprs]-[A-Za-z0-9-]{20,}",
            r"|npm_[A-Za-z0-9]{36,}|sk-[A-Za-z0-9]{32,}|AIza[A-Za-z0-9_-]{35})",
        )),
    })
}

/// The text with parts replaced by placeholders, built from left to right; a
/// copy is made with the first of them.
pub(super) struct Out<'a, 'b> {
    s: &'a str,
    text: Option<String>,
    copied: usize,
    put: Put<'b>,
}

impl<'a, 'b> Out<'a, 'b> {
    pub(super) fn new(s: &'a str, put: Put<'b>) -> Self {
        Out {
            s,
            text: None,
            copied: 0,
            put,
        }
    }
    pub(super) fn redact(&mut self, start: usize, end: usize, kind: &str) {
        let new = || String::with_capacity(self.s.len());
        let text = self.text.get_or_insert_with(new);
        text.push_str(&self.s[self.copied..start]);
        text.push_str(&(self.put)(kind, &self.s[start..end]));
        self.copied = end;
    }
    /// The new text; None when nothing was replaced.
    pub(super) fn done(self) -> Option<String> {
        let mut text = self.text?;
        text.push_str(&self.s[self.copied..]);
        Some(text)
    }
}

/// Is the value long enough and none of the usual words?
fn is_value(v: &str) -> bool {
    v.chars().nth(3).is_some() && !harmless(v)
}

/// Letters together with digits or special characters, at least eight. For
/// places where an ordinary word is more likely than a secret.
pub(super) fn secret_like(v: &str) -> bool {
    let v = v.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}']);
    let special = |c: char| c.is_ascii_digit() || "!#$%&*+=?@^~|".contains(c);
    v.chars().nth(7).is_some()
        && v.contains(char::is_alphabetic)
        && v.contains(special)
        && !harmless(v)
        && !is_path(v)
        && !v.contains("://")
        && !v.to_ascii_lowercase().starts_with("s-1-")
        && !starts_with_date(v)
}

/// `C:\x`, `\\server\share`, `/x`, `./x`, `%TEMP%\x`
fn is_path(v: &str) -> bool {
    let b = v.as_bytes();
    v.starts_with(r"\\")
        || v.starts_with('/')
        || v.starts_with("./")
        || v.starts_with(r".\")
        || (v.starts_with('%') && v.contains(r"%\"))
        || matches!(b, [d, b':', b'\\' | b'/', ..] if d.is_ascii_alphabetic())
}

fn starts_with_date(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() >= 8 && b[..4].iter().all(u8::is_ascii_digit) && b[4] == b'-' && b[7] == b'-'
}

/// Characters of base64 and of access tokens.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+/_.~-=".contains(c)
}

fn token_len(s: &str) -> usize {
    s.find(|c| !is_token_char(c)).unwrap_or(s.len())
}

/// A line this long may have been wrapped (base64 blocks: 64, console: 80).
const FULL_LINE: usize = 60;
const FULL_VALUE: usize = 20;

/// Bytes of a binary value in a registry export after `start`: `hex:01,02,\`,
/// the backslash at the end of a line continues it in the next one.
fn hex_lines_end(s: &str, start: usize, end: usize) -> usize {
    let head = s.as_bytes()[start..end].get(..3);
    if !head.is_some_and(|h| h.eq_ignore_ascii_case(b"hex")) {
        return end;
    }
    let mut end = end;
    // `hex:\`: a long name leaves no room for the first byte on its line
    let mut at = end - usize::from(s[..end].ends_with('\\'));
    let line_end = |r: &str| r.starts_with(['\r', '\n']);
    loop {
        let rest = &s[at..];
        let rest = rest.strip_prefix(',').unwrap_or(rest);
        let Some(next) = rest.strip_prefix('\\').filter(|r| line_end(r)) else {
            return end;
        };
        let next = next.trim_start_matches(['\r', '\n']);
        let len = hex_bytes_len(next);
        if len == 0 {
            return end;
        }
        end = s.len() - next.len() + len;
        at = end;
    }
}

/// Length of the bytes (`  01,02,`) at the start of a line of a registry
/// export, 0 for any other text (`  apikey=`, `  add x`).
fn hex_bytes_len(line: &str) -> usize {
    let blank = [' ', '\t'];
    let mut len = 0;
    loop {
        let at = line.len() - line[len..].trim_start_matches(blank).len();
        let rest = &line[at..];
        let digits = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        let behind = &rest[digits..];
        let last = behind.trim_start_matches(blank);
        // a single digit: the file was cut there
        let whole = digits == 2 || (digits == 1 && last.is_empty());
        if !whole || !(last.is_empty() || last.starts_with([',', '\\', '\r', '\n'])) {
            return len;
        }
        len = at + digits;
        if !behind.starts_with(',') {
            return len;
        }
        // the comma before the backslash is left to `hex_lines_end`
        if !behind[1..].starts_with(|c: char| c.is_ascii_hexdigit() || blank.contains(&c)) {
            return len;
        }
        len += 1;
    }
}

/// End of a value at `start..end` that goes on in the next lines (output of
/// `Format-List`, base64 blocks, binary values of a registry export). Only when it fills its line and the next
/// one is indented and holds nothing but token characters.
pub(super) fn wrapped_end(s: &str, start: usize, end: usize) -> usize {
    let end = hex_lines_end(s, start, end);
    if !s[end..].starts_with(['\r', '\n']) || s[start..end].chars().count() < FULL_VALUE {
        return end;
    }
    let line = s[..start].rfind('\n').map_or(0, |i| i + 1);
    let column = s[line..start].chars().count();
    let mut width = column + s[start..end].chars().count();
    let mut end = end;
    while width >= FULL_LINE {
        let rest = &s[end..];
        let Some(next) = rest.strip_prefix("\r\n").or(rest.strip_prefix('\n')) else {
            break;
        };
        let text = next.trim_start_matches([' ', '\t']);
        let indent = next.len() - text.len();
        let part = &text[..token_len(text)];
        let at_end = text[part.len()..].trim_start_matches([' ', '\t']);
        if indent == 0
            || !(at_end.is_empty()
                || at_end.starts_with(LINE_END)
                || at_end.starts_with(super::CMTRACE_END))
            || !continues(part, indent == column)
        {
            break;
        }
        width = indent + part.len();
        end = s.len() - text.len() + part.len();
    }
    end
}

/// Length of a line that is one full line of a wrapped token: no blanks inside,
/// no path, no field, not a single word. 0 for any other line.
pub(super) fn block_line_len(line: &str) -> usize {
    let text = line.trim_start_matches([' ', '\t']);
    let part = &text[..token_len(text)];
    let full = part.len() >= super::KEY_RUN
        && text[part.len()..].starts_with(['\r', '\n'])
        && super::is_coded(part)
        && continues(part, false);
    if full {
        line.len() - text.len() + part.len()
    } else {
        0
    }
}

/// Can `part` be the rest of a token? Not a word, a date, a path, a field.
fn continues(part: &str, aligned: bool) -> bool {
    let body = part.trim_end_matches('=');
    // `  DbPassword=`: the value of that name stands below
    let letters = |b: u8| b.is_ascii_alphabetic() || b == b'_' || b == b'-';
    let name = body.len() < part.len()
        && body.bytes().all(letters)
        && super::pats().name_end.is_match(body);
    !body.is_empty()
        && !name
        && !body.contains('=')
        && !starts_with_date(part)
        && !(part.contains('/') && part.contains('.'))
        && (aligned || !part.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Replace group `group` of every match, with what follows in wrapped lines.
pub(super) fn mask_group(
    s: &str,
    re: &Regex,
    group: usize,
    kind: &str,
    put: Put,
) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut pos = 0;
    while let Some(c) = re.captures_at(s, pos) {
        let Some(m) = c.get(group) else { break };
        pos = wrapped_end(s, m.start(), m.end()).max(pos + 1);
        while !s.is_char_boundary(pos) {
            pos += 1;
        }
        out.redact(m.start(), pos, kind);
    }
    out.done()
}

/// `Bearer <token>`, `Basic <token>`; `re`: the blanks between them, the token.
/// Behind a scheme at the end of a line the next one is a header of its own or
/// ordinary text, unless it holds the token (a wrapped header).
pub(super) fn mask_bearer(s: &str, re: &Regex, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut pos = 0;
    while let Some(c) = re.captures_at(s, pos) {
        let (Some(gap), Some(token)) = (c.get(1), c.get(2)) else {
            break;
        };
        // the next part of a record begins with its name, which comes back
        // (see `mask_parts`): that name says nothing about the token
        let part = gap.as_str().contains(super::PART_END);
        if !part && gap.as_str().contains(['\r', '\n']) {
            let indented = gap.as_str().ends_with([' ', '\t']);
            if !below_scheme(token.as_str(), &s[token.end()..], indented) {
                pos = token.start(); // may be the next scheme
                continue;
            }
        }
        pos = wrapped_end(s, token.start(), token.end());
        out.redact(token.start(), pos, "auth-header");
    }
    out.done()
}

/// Longest name of a field below a scheme; a longer word is a token, whatever
/// follows it.
const FIELD_NAME: usize = 40;

/// Is `word` on the line below a scheme its token, not the name of a field
/// (`Strict-Transport-Security: `, `realm="`), a date or, on a line that is not
/// indented, a word? `rest`: what follows it.
fn below_scheme(word: &str, rest: &str, indented: bool) -> bool {
    let body = word.trim_end_matches('=');
    // padding ends a token: a delimiter or a closing quote follows
    let goes_on = || {
        let text = rest.trim_start_matches('\\');
        if text.starts_with(['"', '\'']) {
            return !super::ends_text(text, 1);
        }
        let ends = |c: char| c.is_whitespace() || ",;)]}<>\\&|".contains(c);
        super::masked_len(rest).is_some() || !(rest.is_empty() || rest.starts_with(ends))
    };
    let name = body.find('=').unwrap_or(body.len());
    let valued = name < body.len() || (body.len() < word.len() && goes_on());
    let named = rest.trim_start_matches([' ', '\t']).starts_with([':', '=']);
    let letters = |b: u8| b.is_ascii_alphabetic() || b == b'-';
    !((name <= FIELD_NAME && (valued || named))
        || starts_with_date(word)
        || (!indented && word.bytes().all(letters)))
}

pub(super) fn mask_prefixed(s: &str, put: Put) -> Option<String> {
    mask_group(s, &forms().prefixed, 0, "access-token", put)
}

/// Text of XML elements named like a secret, by tag or by attribute.
pub(super) fn mask_tags(s: &str, put: Put) -> Option<String> {
    let first = mask_tag(s, &forms().tag, 1, &mut *put);
    let s = first.as_deref().unwrap_or(s);
    mask_tag(s, &forms().named_tag, 4, put).or(first)
}

fn mask_tag(s: &str, re: &Regex, min: usize, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    for c in re.captures_iter(s) {
        let (Some(all), Some(name)) = (c.get(0), c.get(1)) else {
            continue;
        };
        // "<redacted:password>" looks like a tag with a namespace
        if all.as_str().starts_with("<redacted:") {
            continue;
        }
        let start = all.end();
        let rest = &s.as_bytes()[start..];
        // an end that is missing must not be searched in the whole file
        let len = if c.get(2).is_some() {
            let near = &rest[..rest.len().min(4096)];
            near.windows(3).position(|w| w == b"]]>")
        } else {
            // the next tag; a placeholder of an earlier step is none
            let mut n = 0;
            let n = loop {
                let Some(i) = rest[n..].iter().position(|b| *b == b'<') else {
                    break None;
                };
                n += i;
                match super::masked_len(&s[start + n..]) {
                    Some(len) => n += len,
                    None => break Some(n),
                }
            };
            n.filter(|n| rest[*n..].starts_with(b"</"))
        };
        let Some(v) = len.map(|n| s[start..start + n].trim_end()) else {
            continue;
        };
        if v.chars().count() < min || harmless(v) || !is_secret_name(s, name.start(), name.as_str())
        {
            continue;
        }
        out.redact(start, start + v.len(), &kind_of(name.as_str()));
    }
    out.done()
}

/// `Cookie: a=x; b=y`: every value; `Set-Cookie: a=x; Path=/`: the first.
pub(super) fn mask_cookies(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut pos = 0;
    while let Some(c) = forms().cookie.captures_at(s, pos) {
        pos = c.get(0).map_or(pos, |m| m.end());
        while let Some((start, len)) = cookie_value(&s[pos..]) {
            let v = pos + start..pos + start + len;
            if is_value(&s[v.clone()]) {
                out.redact(v.start, v.end, "cookie");
            }
            pos = v.end;
            let after = s[pos..].trim_start_matches(['"', '\\']);
            let Some(next) = after.strip_prefix(';') else {
                break;
            };
            if c.get(1).is_some() {
                break;
            }
            pos = s.len() - next.trim_start_matches([' ', '\t']).len();
        }
    }
    out.done()
}

/// Start and length of the value in `name=value`, None = something else.
fn cookie_value(s: &str) -> Option<(usize, usize)> {
    let name = s.find(|c: char| c.is_whitespace() || "=;:,\"'\\<>()[]{}".contains(c))?;
    let v = s[name..].strip_prefix('=').filter(|_| name > 0)?;
    let v = v.trim_start_matches(['\\', '"']);
    let end = v
        .char_indices()
        .find(|(i, c)| c.is_whitespace() || ";\"'\\<>".contains(*c) || at_record_end(v, *i, *c));
    Some((s.len() - v.len(), end.map_or(v.len(), |(i, _)| i)))
}

/// Parameters of `Digest` that nobody needs for a diagnosis. `response` is a
/// hash of the password and the others: enough to guess it offline.
const DIGEST_SECRET: &[&str] = &["response", "nonce", "cnonce", "opaque"];
const DIGEST_OTHER: &[&str] = &[
    "algorithm",
    "charset",
    "domain",
    "nc",
    "qop",
    "realm",
    "stale",
    "uri",
    "userhash",
    "username",
];

/// The parameters of a Digest header that starts at `start`: ranges to mask,
/// end of what was read, and whether it is such a header at all.
fn digest(s: &str, start: usize) -> (Vec<(usize, usize)>, usize, bool) {
    let (mut found, mut pos, mut known) = (Vec::new(), start, false);
    while let Some(c) = forms().parameter.captures(&s[pos..]) {
        let quote = c.get(2).map(|m| m.as_str());
        let from = pos + c.get(0).map_or(0, |m| m.end());
        let rest = &s[from..];
        let closed = quote.and_then(|q| {
            // no apostrophes in these; the next parameter may follow at once
            let found = quoted(rest, q, false);
            found.len.or(found.last)
        });
        let len = closed.unwrap_or_else(|| {
            let mut chars = rest.char_indices();
            let end = chars.find(|(i, c)| {
                c.is_whitespace()
                    || ",\"'\\".contains(*c)
                    || rest[*i..].starts_with("</")
                    || at_record_end(rest, *i, *c)
            });
            end.map_or(rest.len(), |(i, _)| i)
        });
        let is = |names: &[&str]| names.iter().any(|n| c[1].eq_ignore_ascii_case(n));
        let secret = is(DIGEST_SECRET);
        known |= secret || is(DIGEST_OTHER);
        if secret && is_value(&rest[..len]) {
            found.push((from, from + len));
        }
        // a value that ends before the next name has no quote to step over
        let closing = quote.filter(|q| closed.is_some() && rest[len..].starts_with(q));
        pos = from + len + closing.map_or(0, str::len);
    }
    (found, pos, known)
}

/// `Authorization: <scheme> <value>` for any scheme, and a bare value.
pub(super) fn mask_authorization(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let (mut pos, mut read) = (0, 0);
    while let Some(c) = forms().authorization.captures_at(s, pos) {
        let first = c.get(0).map_or(pos, |m| m.end());
        let word = &s[first..first + token_len(&s[first..])];
        let end = first + word.len();
        pos = end;
        let request = c.get(1).is_some();
        let is_word = word.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-');
        if is_word {
            pos = first; // may be the name of the next header
        }
        // what was read as parameters is not read again for a header inside it
        if word.eq_ignore_ascii_case("digest") && first >= read {
            let (found, to, known) = digest(s, end);
            read = to;
            for (from, to) in found {
                out.redact(from, to, "auth-header");
                pos = to;
            }
            if known {
                continue;
            }
        }
        let after = s[end..].trim_start_matches([' ', '\t']);
        let second = s.len() - after.len();
        let value = &after[..token_len(after)];
        let known = match word.to_ascii_lowercase().as_str() {
            "negotiate" | "ntlm" => true,
            "basic" | "bearer" | "token" | "apikey" => request,
            _ => false,
        };
        let (start, end) = if !is_word {
            if !request || word.len() < 8 || !is_blob(word) {
                continue;
            }
            (first, end)
        } else {
            let min = if known { 4 } else { 16 };
            if second == end || !(known || request) || value.len() < min || !is_blob(value) {
                continue;
            }
            let len = if known {
                value.len()
            } else {
                credentials_len(value, &s[second + value.len()..])
            };
            if len == 0 {
                continue;
            }
            (second, second + len)
        };
        pos = wrapped_end(s, start, end);
        out.redact(start, pos, "auth-header");
    }
    out.done()
}

/// How much of `value`, the word behind a scheme that is not known, is the
/// credentials. When the line goes on it may be the name of a field or the
/// command a later step looks for: with that name gone, the value behind it
/// would stay. Any other word is masked: a token without a digit looks like a
/// command.
fn credentials_len(value: &str, rest: &str) -> usize {
    let quotes = ['"', '\'', '\\'];
    let next = rest.trim_start_matches([' ', '\t']);
    let goes_on = next.len() < rest.len()
        && !(next.is_empty() || next.starts_with(LINE_END) || next.starts_with(super::CMTRACE_END));
    let after = rest.trim_start_matches(quotes);
    let named = after
        .trim_start_matches([' ', '\t'])
        .starts_with([':', '=', '%'])
        || (value.ends_with('=') && rest.starts_with(quotes));
    if !goes_on && !named {
        return value.len();
    }
    // a token glued to the name; a longer name has no digits
    let coded = |v: &str| v.bytes().any(|b| b.is_ascii_digit());
    match forms().last_name.find(value) {
        Some(m) if m.start() >= 8 && coded(&value[..m.start()]) => m.start(),
        Some(_) => 0,
        None => value.len(),
    }
}

/// Does a name have a value of its own? `rest`: what follows the name. Only
/// the start of it is read: a long row of names is not read once per name.
pub(super) fn value_follows(rest: &str) -> bool {
    let v = rest.trim_start_matches([' ', '\t', '"', '\'', '\\', ':', '=', '>']);
    let quoted = rest[..rest.len() - v.len()].ends_with(['"', '\'']);
    let near = &v[..v.char_indices().nth(64).map_or(v.len(), |(i, _)| i)];
    let mut chars = near.char_indices();
    let end = chars.find(|(i, c)| {
        let closes = if quoted {
            matches!(c, '"' | '\'')
        } else {
            c.is_whitespace()
        };
        closes || at_record_end(near, *i, *c)
    });
    let value = &near[..end.map_or(near.len(), |(i, _)| i)];
    // masked by an earlier step, or in an earlier pass
    value.starts_with("<redacted:") || is_value(value)
}

/// Does a value follow in words (` is x`)?
pub(super) fn is_told(rest: &str) -> bool {
    forms().told.is_match(rest)
}

/// Is a value nothing but the name of the next one? `rest`: what follows it.
/// A name with no value behind it may be the secret itself (`password=secret:`).
/// A name without a separator counts when its value is told in words
/// (`password is x`). `inner`: the value was never masked before, so a longer
/// name (`DbPassword:`) will do.
pub(super) fn is_name(v: &str, rest: &str, inner: bool) -> bool {
    let marks = [':', '=', '"', '\'', '\\'];
    let name = v.trim_end_matches(marks);
    let named = (name.len() < v.len()
        || rest
            .trim_start_matches(['"', '\'', '\\', ' ', '\t'])
            .starts_with([':', '=']))
        && value_follows(rest);
    // a word this long is no name; it may be a long row, see `JUDGED`
    let found = (name.len() <= 64).then(|| forms().last_name.find(name));
    found.flatten().is_some_and(|m| match m.start() {
        0 => named || (name.len() == v.len() && forms().told.is_match(rest)),
        _ => named && inner,
    })
}

/// Encoded data rather than a word: digits, or upper case inside. `realm=`
/// and the like introduce a quoted parameter.
fn is_blob(v: &str) -> bool {
    let inner_upper = v.bytes().skip(1).any(|b| b.is_ascii_uppercase());
    let lower = v.bytes().any(|b| b.is_ascii_lowercase());
    (v.bytes().any(|b| b.is_ascii_digit()) || (inner_upper && lower))
        && v.bytes().any(|b| b.is_ascii_alphabetic())
        && !error_code(&v.to_ascii_lowercase())
        && !starts_with_date(v)
}

/// `https://<token>@host`: a long user part with digits.
pub(super) fn mask_url_tokens(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    for c in forms().url_token.captures_iter(s) {
        let Some(m) = c.get(1) else { continue };
        if m.as_str().bytes().any(|b| b.is_ascii_digit()) {
            out.redact(m.start(), m.end(), "url-token");
        }
    }
    out.done()
}

/// What stands before `:` in `x:name@host` when it is no user name.
const LABELS: &[&str] = &[
    "account", "address", "email", "from", "login", "mail", "mailto", "sip", "sips", "smtp", "tel",
    "to", "upn", "user", "username", "xmpp",
];

/// `user:password@host:port`; without a port only for a proxy: `proxy` is the
/// name of the field, or stands shortly before.
pub(super) fn mask_host_creds(s: &str, proxy: bool, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    for c in forms().host_cred.captures_iter(s) {
        let (Some(user), Some(m)) = (c.get(1), c.get(2)) else {
            continue;
        };
        let (name, v) = (user.as_str(), m.as_str());
        let near = || {
            let from = user.start().saturating_sub(32);
            let before = &s.as_bytes()[from..user.start()];
            before.windows(5).any(|w| w.eq_ignore_ascii_case(b"proxy"))
        };
        if LABELS.iter().any(|l| name.eq_ignore_ascii_case(l))
            || name.bytes().all(|b| b.is_ascii_digit())
            // scheme://user@host, C:\folder@x
            || v.starts_with("//")
            || (name.len() == 1 && v.starts_with('\\'))
            || !is_value(v)
            || !(c.get(3).is_some() || proxy || near())
        {
            continue;
        }
        out.redact(m.start(), m.end(), "url-password");
    }
    out.done()
}

/// `DefaultPassword    REG_SZ    <value>`: the value ends with the line.
pub(super) fn mask_registry(s: &str, put: Put) -> Option<String> {
    mask_registry_values(s, &forms().registry, put)
}

fn mask_registry_values(s: &str, re: &Regex, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut pos = 0;
    while let Some(c) = re.captures_at(s, pos) {
        let (Some(all), Some(name)) = (c.get(0), c.get(1)) else {
            break;
        };
        pos = all.end();
        if !is_secret_name(s, name.start(), name.as_str()) {
            continue;
        }
        let rest = &s[pos..];
        let mut chars = rest.char_indices();
        let end = chars.find(|(i, c)| at_record_end(rest, *i, *c));
        let v = rest[..end.map_or(rest.len(), |(i, _)| i)].trim_end();
        if is_value(v) {
            out.redact(pos, pos + v.len(), &kind_of(name.as_str()));
        }
        pos += v.len();
    }
    out.done()
}

/// Passwords without a name on a command line: `net use`, `net user`, and
/// `-p` when the same command line names a user.
pub(super) fn mask_positional(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, &mut *put);
    let mut pos = 0;
    // end of a value that was left alone, and how often the search began in it
    let (mut outer, mut inside) = (0, 0);
    while let Some(c) = forms().net.captures_at(s, pos) {
        let (at, start) = c.get(0).map_or((pos, pos), |m| (m.start(), m.end()));
        let quote = c.get(1).map(|m| m.as_str());
        let to = start - quote.map_or(0, str::len);
        // `/user:^`: the account stands on the next line, and no password behind it
        let account = s[at..to].trim_end_matches(['^', '`', ' ', '\t', '\r', '\n']);
        let account = account.ends_with(':') && s[at + account.len()..to].contains('\n');
        if account || closes_code(s, at, to) {
            pos = start;
            continue;
        }
        let mut len = value_len(s, start, quote);
        // the name of a value masked before ends no command line: a second pass
        // must not find more than the first
        if quote.is_none()
            && super::masked_len(&s[start..]).is_none()
            && cut_at_name(s, start, start + len)
            && is_masked_name(s, start + len)
        {
            len = word_len(&s[start..]);
        }
        pos = before_mark(s, start, start + len, quote);
        let v = &s[start..pos];
        // "net use \\s\h returned 2": in a command an option or nothing follows
        let ends = |at: usize| {
            let after = &s[at..];
            let after = quote.and_then(|q| after.strip_prefix(q)).unwrap_or(after);
            // a quote right behind the value closes the command line; behind a
            // blank it opens another argument
            let closed = after.starts_with(['"', '\'', '\\']);
            let after = &after[goes_on_len(after)..];
            // an open value ends before the next command, see `last_told`
            let command = quote.is_some()
                && after
                    .get(..3)
                    .is_some_and(|n| n.eq_ignore_ascii_case("net"))
                && forms().net.find(after).is_some_and(|m| m.start() == 0);
            after.is_empty()
                || closed
                || (quote.is_none() && is_glued(&s[at..]))
                || command
                || after.starts_with(LINE_END)
                || after.starts_with(['/', '&', '|', '>', ';', ')'])
                || after.starts_with(super::CMTRACE_END)
        };
        // the name of another secret ends it as well, see `Quoted`
        let named = |q: &str| {
            let found = quoted(&s[start..], q, true);
            let first = found.first;
            ends_at_name(s, pos) || first.is_some_and(|n| found.len.is_some() || ends(start + n))
        };
        let cut = quote.is_none() && cut_at_name(s, start, pos);
        let mut ends = ends(pos) || cut || quote.is_some_and(named);
        let mut v = v;
        // closed on a later line with text behind it that ends no command: the
        // quote is not the one of this value, which takes its line as an open
        // one does
        if !ends && quote.is_some() && v.contains('\n') {
            pos = start + line_before_names(v);
            v = &s[start..pos];
            ends = true;
        }
        if ends && !v.starts_with(['/', '*']) && (is_value(v) || (cut && !harmless(v))) {
            // an open value that took its line with a value on it that goes on
            // below takes those lines, as one with a name does
            if s[pos..].starts_with(['\r', '\n']) {
                pos = wrapped_end(s, start, pos);
            }
            out.redact(start, pos, "password");
        } else {
            // left alone, the text may hold another command. The search begins
            // a bounded number of times inside one such value.
            if start >= outer {
                (outer, inside) = (pos, 0);
            }
            inside += 1;
            if inside <= super::DOUBTFUL {
                pos = start;
            }
        }
    }
    let first = out.done();
    let s = first.as_deref().unwrap_or(s);
    mask_p_switch(s, put).or(first)
}

/// The last value in quotes on `line` whose name has no separator (`--password
/// "`, `password is "`) or that is given by position (`net user bob "`): start
/// of the name, start of the value, its quote.
pub(super) fn last_told(line: &str) -> Option<(usize, usize, Option<&str>)> {
    let switches = super::pats().switch.captures_iter(line).filter_map(|c| {
        let (all, quote) = (c.get(0)?, c.get(4)?);
        let name = c.get(1).or(c.get(2))?;
        let secret = c.get(2).is_some() || is_secret_name(line, name.start(), name.as_str());
        // the switch with its dashes, without what stands before it
        let from = all.start() + super::masked_len(all.as_str()).unwrap_or(0);
        let lead = |c: char| c.is_whitespace() || "\"'`(,;".contains(c);
        let at = line.len() - line[from..].trim_start_matches(lead).len();
        secret.then(|| (at, all.end(), Some(quote.as_str())))
    });
    let mut found = forms().prose.captures_iter(line).peekable();
    let told = std::iter::from_fn(|| {
        let c = found.next()?;
        // no further than to the next name: a row of them is read once
        let next = found.peek().and_then(|n| n.get(0));
        Some((c, next.map_or(line.len(), |n| n.start())))
    });
    let told = told.filter_map(|(c, next)| {
        let (all, name, quote) = (c.get(0)?, c.get(1)?, c.get(3)?);
        // else `mask_prose` leaves it alone
        let from = all.end();
        let word = c.get(2).map(|_| from + value_len(line, from, None));
        let value = &line[from..word.unwrap_or(next)];
        let tells = super::masked_len(value).is_some() || secret_like(value);
        let secret = tells && is_secret_name(line, name.start(), name.as_str());
        secret.then(|| (name.start(), all.end(), Some(quote.as_str())))
    });
    // a password by position (`net user bob "`): the command stands for its name
    let placed = forms().net.captures_iter(line).filter_map(|c| {
        let (all, quote) = (c.get(0)?, c.get(1)?);
        Some((all.start(), all.end(), Some(quote.as_str())))
    });
    // of a switch both patterns find the value: its whole name counts
    let (switch, told) = (switches.last(), told.last());
    let named = match (switch, told) {
        (Some(s), Some(t)) if s.1 >= t.1 => Some(s),
        (s, t) => t.or(s),
    };
    named.max(placed.last())
}

/// Length of the first line of `v`, up to the first name of another secret on
/// it: that name stays, a later step finds its value by it.
fn line_before_names(v: &str) -> usize {
    let line = &v[..line_len(v)];
    let (p, f) = (super::pats(), forms());
    let names = [
        &p.kv,
        &p.switch,
        &f.prose,
        &f.p_switch,
        &f.user_switch,
        &f.task_password,
        &f.task_account,
    ];
    let first = names
        .iter()
        .filter_map(|re| re.find(line))
        .map(|m| m.start());
    let end = first.min().unwrap_or(line.len());
    line[..end].trim_end_matches([' ', '\t']).len()
}

/// `-p <password>` within this distance of `-u <user>`, on the same line.
const NEAR_USER: usize = 200;

/// A password by position that was never closed and ends at the quote of a field
/// behind it, see `before_field`. A step of its own behind all others: the value
/// may hold the name of another secret, whose value has to be replaced before
/// that name goes.
pub(super) fn mask_open_positional(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut pos = 0;
    // end of a value that was left alone, and how often the search began in it
    let (mut outer, mut inside) = (0, 0);
    while let Some(c) = forms().net.captures_at(s, pos) {
        let start = c.get(0).map_or(pos, |m| m.end());
        let quote = c.get(1).map(|m| m.as_str());
        pos = start + value_len(s, start, quote);
        if let Some(end) = open_positional_end(s, start, pos, quote) {
            let v = &s[start..end];
            if !v.starts_with(['/', '*']) && is_value(v) {
                let end = behind_inner_commands(s, start, end);
                out.redact(start, end, "password");
                pos = end;
                continue;
            }
        }
        // left alone, the text may hold another command. The search begins a
        // bounded number of times inside one such value.
        if start >= outer {
            (outer, inside) = (pos, 0);
        }
        inside += 1;
        if inside <= super::DOUBTFUL {
            pos = start;
        }
    }
    out.done()
}

/// Where an open value by position from `start` to `end` stops at the quote of a
/// field, None when it does not.
fn open_positional_end(s: &str, start: usize, end: usize, quote: Option<&str>) -> Option<usize> {
    let q = quote?;
    before_field(s, start, end, q)
        .or_else(|| glued_field(s, start, end, q))
        .or_else(|| {
            // a quote passed as part of a word may be the one before a field
            let passed = quoted(&s[start..], q, true).passed?;
            before_field(s, start, start + passed, q)?;
            Some(end)
        })
}

/// `end`, or the end of the password of another command that begins before it
/// (`net user bob ' net user eve "x#id='y status="5"`): once its command is
/// replaced nothing tells that password. As many commands as are tried one by one
/// inside a value that is left alone.
fn behind_inner_commands(s: &str, mut from: usize, mut end: usize) -> usize {
    for _ in 0..=super::DOUBTFUL {
        let Some(c) = forms().net.captures_at(s, from) else {
            break;
        };
        let (at, start) = c.get(0).map_or((end, end), |m| (m.start(), m.end()));
        if at >= end {
            break;
        }
        let quote = c.get(1).map(|m| m.as_str());
        let to = start + value_len(s, start, quote);
        end = end.max(open_positional_end(s, start, to, quote).unwrap_or(end));
        from = start;
    }
    end
}

/// Words behind `/ru` or `/rp` in a sentence about the switches.
const SENTENCE: &[&str] = &[
    "alone",
    "and",
    "are",
    "can",
    "for",
    "in",
    "is",
    "ist",
    "kann",
    "may",
    "mit",
    "must",
    "muss",
    "not",
    "nicht",
    "oder",
    "option",
    "or",
    "parameter",
    "sind",
    "switch",
    "to",
    "und",
    "was",
    "wenn",
    "when",
    "with",
    "without",
];

/// A value of a switch of schtasks: where its switch and where it begins, and its
/// quote.
pub(crate) struct TaskValue<'a> {
    pub(crate) switch: usize,
    pub(crate) start: usize,
    pub(crate) quote: Option<&'a str>,
}

/// The next match of `re` (see [`task_switch`]) from `pos` on that is no word of
/// a sentence.
fn next_task_value<'a>(s: &'a str, re: &Regex, mut pos: usize) -> Option<TaskValue<'a>> {
    loop {
        let c = re.captures_at(s, pos)?;
        let all = c.get(0)?;
        let start = all.end();
        let own = c.get(1).or(c.get(3)).map(|m| m.as_str());
        // `"/rp:x y"`, but not `"/rp:x /ru bob"`: no further than a value goes
        let around = c.get(2).map(|m| m.as_str()).filter(|q| {
            let near = &s[start..];
            let near = &near[..near.char_indices().nth(256).map_or(near.len(), |(i, _)| i)];
            let line = &near[..line_len(near)];
            line.find(q)
                .is_some_and(|n| !forms().task_option_behind.is_match(&line[..n]))
        });
        let quote = own.or(around);
        let rest = &s[start..];
        let near = &rest[..rest.char_indices().nth(16).map_or(rest.len(), |(i, _)| i)];
        let end = near.find(|c: char| !c.is_alphanumeric());
        let word = near[..end.unwrap_or(near.len())].to_lowercase();
        let sentence = quote.is_none()
            && SENTENCE.contains(&word.as_str())
            && end.is_none_or(|n| near[n..].starts_with([' ', ',', '.', ';', '\r', '\n']));
        if !sentence {
            // the match can begin with the end of the line before
            let switch = start - all.as_str().trim_start().len();
            return Some(TaskValue {
                switch,
                start,
                quote,
            });
        }
        pos = start;
    }
}

/// The accounts scheduled tasks run as (`schtasks /ru bob`), from left to right.
pub(crate) fn task_accounts(s: &str) -> impl Iterator<Item = TaskValue<'_>> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        let v = next_task_value(s, &forms().task_account, pos)?;
        pos = v.start;
        Some(v)
    })
}

/// Does a command hold schtasks or another of its switches? `-ru` alone is one of
/// many other tools.
pub(crate) fn is_task_line(line: &str) -> bool {
    forms().task_line.is_match(line)
}

/// Does a line end here?
pub(crate) fn ends_line(rest: &str) -> bool {
    rest.starts_with('\n') || rest.starts_with("\r\n")
}

/// Does a command go on behind this line (without its line feed)? A caret or a
/// backtick at the very end says so, and so does a comma in a list of arguments:
/// behind a quote, a bracket or a variable.
fn goes_on(line: &str) -> bool {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.ends_with(['^', '`']) {
        return true;
    }
    let blank = [' ', '\t'];
    let Some(list) = line.trim_end_matches(blank).strip_suffix(',') else {
        return false;
    };
    let list = near(list).trim_end_matches(blank);
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.');
    list.ends_with(['"', '\'', ')', '}']) || list.trim_end_matches(word).ends_with('$')
}

/// The end of a text, enough to tell [`goes_on`] by.
fn near(text: &str) -> &str {
    &text[super::near_end(text)..]
}

/// Length of the blanks at the start of `s` and of the ends of lines a command
/// goes on behind.
fn goes_on_len(s: &str) -> usize {
    let blank = [' ', '\t'];
    let mut rest = s.trim_start_matches(blank);
    for _ in 0..super::BELOW_LINES {
        let Some(next) = rest.strip_prefix(['^', '`']).filter(|r| ends_line(r)) else {
            break;
        };
        rest = next.trim_start_matches('\r')[1..].trim_start_matches(blank);
    }
    s.len() - rest.len()
}

/// `end` of a value of a switch, without the mark of the shell at the end of the
/// line. Only behind a value without quotes it looks like a part of it.
pub(super) fn before_mark(s: &str, start: usize, end: usize, quote: Option<&str>) -> usize {
    let marked = quote.is_none() && end > start && s[start..end].ends_with(['^', '`']);
    end - usize::from(marked && ends_line(&s[end..]))
}

/// Does a word go on in the next line: a caret at the end of this one, no blank and
/// no switch at the start of that?
fn is_glued(rest: &str) -> bool {
    let next = rest.strip_prefix('^').filter(|r| ends_line(r));
    next.is_some_and(|r| {
        let r = &r.trim_start_matches('\r')[1..];
        !(r.is_empty() || r.starts_with(|c: char| c.is_whitespace() || "-/&|<>()^".contains(c)))
    })
}

/// Is the name at `at` the one of a switch (`--password=`), whose value ends with the
/// mark of the shell? In a settings file the caret belongs to the value.
pub(super) fn is_switch(s: &str, at: usize) -> bool {
    let before = &s[super::near_end(&s[..at])..at];
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let lead = before.trim_end_matches(name);
    let word = &before[lead.len()..];
    (word.starts_with('-') || lead.ends_with('/'))
        && lead
            .trim_end_matches('/')
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || "\"'`(,;".contains(c))
}

/// The rest of a value whose line ends in a caret right behind it, where the next one
/// goes on without a blank (`--password ab^`, `cd`): one word for the shell. The last
/// step, the first part was replaced before. A switch or a name there is none.
pub(super) fn mask_glued(s: &str, put: Put) -> Option<String> {
    static GLUED: OnceLock<Regex> = OnceLock::new();
    let re = GLUED.get_or_init(|| Regex::new(r"<redacted:([a-z-]{1,40})>\^\r?\n").unwrap());
    let mut out = Out::new(s, put);
    for c in re.captures_iter(s) {
        let (Some(all), Some(kind)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let mut start = all.end();
        for _ in 0..super::BELOW_LINES {
            let rest = &s[start..];
            let ends = |c: char| c.is_whitespace() || "\"'<>()&|^".contains(c);
            let len = rest.find(ends).unwrap_or(rest.len());
            let after = &rest[len..];
            let word = |b: u8| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-');
            let name = rest[..len].split_once([':', '=']);
            let other = name.is_some_and(|(n, _)| n.bytes().all(word))
                || super::pats().entry.is_match(rest);
            if len == 0 || other || rest.starts_with(['-', '/']) {
                break;
            }
            out.redact(start, start + len, kind.as_str());
            let Some(next) = after.strip_prefix('^').filter(|r| ends_line(r)) else {
                break;
            };
            start = s.len() - next.trim_start_matches('\r').len() + 1;
        }
    }
    out.done()
}

/// Does the text between a switch and its value hold the end of a line the command
/// goes on behind?
pub(super) fn has_mark(gap: &str) -> bool {
    gap.contains(['^', '`'])
}

/// Is the backtick at the end of a line, glued to the name of a switch, the end of
/// code in Markdown (`` `--password` ``)? An odd number of them stands before it
/// then. `at..to`: the switch up to its value, without the quote of the value.
pub(super) fn closes_code(s: &str, at: usize, to: usize) -> bool {
    let Some(mark) = s[at..to].find("`\n").or_else(|| s[at..to].find("`\r\n")) else {
        return false;
    };
    let before = &s[..at + mark];
    if before.ends_with([' ', '\t']) {
        return false;
    }
    let before = &before.as_bytes()[before.len().saturating_sub(super::NEAR_QUOTE)..];
    let line = before.rsplit(|b| *b == b'\n').next().unwrap_or(before);
    line.iter().filter(|b| **b == b'`').count() % 2 == 1
}

/// Is what stands behind a switch in quotes (`'-Password', `) no value of it: not in
/// quotes itself, or the next switch? `gap`: what stands between them.
pub(super) fn no_argument(gap: &str, quote: Option<&str>, value: &str) -> bool {
    if !gap.starts_with(['"', '\'', '\\']) {
        return false;
    }
    let name = value.trim_start_matches(['-', '/']);
    let letters = |c: char| c.is_ascii_alphabetic() || c == '-';
    let behind = name.trim_start_matches(letters);
    let switch = name.len() < value.len() && behind.len() < name.len();
    quote.is_none_or(|q| switch && behind.starts_with(q))
}

/// The line around `at` and those a shell reads as one command with it, see
/// [`goes_on`]. At most so many up
/// and down, a log full of such marks is no command.
pub(crate) fn command_lines(s: &str, at: usize) -> std::ops::Range<usize> {
    let end_of = |from: usize| s[from..].find('\n').map_or(s.len(), |n| from + n);
    let mut start = s[..at].rfind('\n').map_or(0, |n| n + 1);
    let (mut last, mut end) = (start, end_of(at));
    for _ in 0..super::BELOW_LINES {
        let Some(above) = start.checked_sub(1) else {
            break;
        };
        let from = s[..above].rfind('\n').map_or(0, |n| n + 1);
        if !goes_on(&s[from..above]) {
            break;
        }
        start = from;
    }
    for _ in 0..super::BELOW_LINES {
        if end == s.len() || !goes_on(&s[last..end]) {
            break;
        }
        last = end + 1;
        end = end_of(last);
    }
    start..end
}

/// The password a scheduled task runs with (`schtasks /ru bob /rp x`): with `/ru`
/// or the command itself on the same line, or on one of the same command. Behind the steps for names: the value may
/// hold the name of another secret, or end at the quote of its value.
pub(super) fn mask_task_password(s: &str, put: Put) -> Option<String> {
    let f = forms();
    let mut out = Out::new(s, put);
    // where the lines with such a command have a sign of it, from left to right
    let mut signs: Option<Vec<usize>> = None;
    let (mut line, mut line_end) = (0..0, 0);
    let mut pos = 0;
    while let Some(v) = next_task_value(s, &f.task_password, pos) {
        let (start, quote) = (v.start, v.quote);
        pos = start;
        let signs = signs.get_or_insert_with(|| {
            let mut all: Vec<usize> = task_accounts(s).map(|a| a.start).collect();
            all.extend(f.task_command.find_iter(s).map(|m| m.end()));
            all.sort_unstable();
            all
        });
        // the line is looked up once for all switches on it
        if v.switch >= line_end {
            line_end = s[v.switch..].find('\n').map_or(s.len(), |n| v.switch + n);
            line = command_lines(s, v.switch);
        }
        let i = signs.partition_point(|p| *p < line.start);
        if !signs.get(i).is_some_and(|p| *p <= line.end) {
            continue;
        }
        let mut end = start + value_len(s, start, quote);
        // a part of it that looked like a secret of its own went before
        while quote.is_none() && super::masked_len(&s[end..]).is_some() {
            end += word_len(&s[end..]);
        }
        end = before_mark(s, start, end, quote);
        let v = &s[start..end];
        // `/rp /sc daily`: without a password the command asks for it
        if quote.is_none() && f.task_option.is_match(v) {
            continue;
        }
        pos = end;
        let cut = quote.is_none() && cut_at_name(s, start, end);
        if is_variable(v, quote) || is_blank_form(v) || !(is_value(v) || (cut && !harmless(v))) {
            continue;
        }
        out.redact(start, end, "password");
    }
    out.done()
}

/// `%NAME%`, `$name`, `$env:NAME`, `$(…)`, `${name}`. In single quotes, and with
/// a digit or a special character in it, a `$` is one of the password.
fn is_variable(v: &str, quote: Option<&str>) -> bool {
    if v.starts_with('%') {
        return v.len() > 2 && v.ends_with('%');
    }
    let single = quote.is_some_and(|q| q.ends_with('\''));
    v.strip_prefix('$').filter(|_| !single).is_some_and(|n| {
        n.starts_with(['(', '{'])
            || (n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && n.chars()
                    .all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | ':' | '.')))
    })
}

/// `[password]` in the help of a command.
fn is_blank_form(v: &str) -> bool {
    let inner = v.strip_prefix('[').and_then(|v| v.strip_suffix(']'));
    inner.is_some_and(|v| v.bytes().all(|b| b.is_ascii_lowercase()))
}

fn mask_p_switch(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut users: Option<Vec<usize>> = None;
    let mut pos = 0;
    while let Some(c) = forms().p_switch.captures_at(s, pos) {
        let (at, start) = c.get(0).map_or((pos, pos), |m| (m.start(), m.end()));
        let sep = c.get(1).map_or("", |m| m.as_str());
        let quote = c.get(2).map(|m| m.as_str());
        let users = users.get_or_insert_with(|| {
            let found = forms().user_switch.find_iter(s);
            found.map(|m| m.end() - 1).collect()
        });
        pos = start;
        let i = users.partition_point(|u| *u < at);
        // on the same line, or on one the command goes on with
        let same_line = |a: usize, b: usize| {
            let between = &s.as_bytes()[a..b];
            // with the line feed the next switch was found behind
            let mut ends = (a..=b).filter(|n| s.as_bytes().get(*n) == Some(&b'\n'));
            between.len() <= NEAR_USER
                && (!between.contains(&b'\n') || ends.all(|n| goes_on(near(&s[..n]))))
        };
        let before = i.checked_sub(1).is_some_and(|i| same_line(users[i], at));
        let after = users.get(i);
        if !before && !after.is_some_and(|u| same_line(start.min(*u), *u)) {
            // the next switch may begin with the blank that ends this value
            continue;
        }
        if closes_code(s, at, start - quote.map_or(0, str::len))
            || no_argument(sep, quote, &s[start..])
        {
            continue;
        }
        // not before: a line of such switches would be read once for each
        pos = before_mark(s, start, start + value_len(s, start, quote), quote);
        let v = &s[start..pos];
        let port = v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit());
        let cut = quote.is_none() && cut_at_name(s, start, pos);
        if port
            || is_path(v)
            || v.starts_with(['-', '%', '$'])
            || !(is_value(v) || (cut && !harmless(v)))
        {
            continue;
        }
        out.redact(start, pos, "password");
    }
    out.done()
}

/// `password is <value>`, `password<TAB><value>`, `Using token '<value>'`.
pub(super) fn mask_prose(s: &str, put: Put) -> Option<String> {
    mask_told(s, &forms().prose, put)
}

/// The forms without `name=value` for a name with the id of a merge module.
pub(super) fn mask_with_id(s: &str, put: Put) -> Option<String> {
    let f = forms();
    let tags = mask_tag(s, &f.named_tag_id, 4, &mut *put);
    let s = tags.as_deref().unwrap_or(s);
    let registry = mask_registry_values(s, &f.registry_id, &mut *put);
    let s = registry.as_deref().unwrap_or(s);
    mask_told(s, &f.prose_id, put).or(registry).or(tags)
}

fn mask_told(s: &str, re: &Regex, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut pos = 0;
    while let Some(c) = re.captures_at(s, pos) {
        let (Some(all), Some(name)) = (c.get(0), c.get(1)) else {
            break;
        };
        // left alone, the text may hold the name of another value
        pos = all.end();
        let Some(told) = Told::new(s, name.start(), 0, &c) else {
            continue;
        };
        let end = pos + value_len(s, pos, told.quote);
        if told.tells(s, end) {
            out.redact(pos, end, &kind_of(name.as_str()));
            pos = end;
        }
    }
    out.done()
}

/// The value told in words behind the name at `at`, when it is masked (or was
/// before): its end, and whether it stands in quotes. A value behind a blank
/// whose quote stays open counts always: it is judged once a value further on
/// the line has been replaced, and until then its name has to stay.
pub(super) fn told_here(s: &str, at: usize) -> Option<(usize, bool)> {
    let c = forms().prose_here.captures(&s[at..])?;
    let told = Told::new(s, at, at, &c)?;
    let (start, quoted) = (told.start, told.quote.is_some());
    if let Some(n) = super::masked_len(&s[start..]) {
        return Some((start + n, quoted));
    }
    let len = if quoted {
        value_len(s, start, told.quote)
    } else {
        word_len(&s[start..])
    };
    let open = quoted && told.blank && told.quote.is_some_and(|q| is_open(&s[start..], q));
    (open || told.tells(s, start + len)).then_some((start + len, quoted))
}

/// Is the quote `q` before `rest` not closed on its line?
fn is_open(rest: &str, q: &str) -> bool {
    quoted(rest, q, true).len.is_none()
}

/// A name and what stands between it and its value, told in words.
struct Told<'a> {
    start: usize,
    quote: Option<&'a str>,
    /// Nothing but blanks between them.
    blank: bool,
}

impl<'a> Told<'a> {
    /// `c`: a match of `prose` in the part of `s` that begins at `offset`. None
    /// when no value follows.
    fn new(s: &str, name: usize, offset: usize, c: &regex::Captures<'a>) -> Option<Self> {
        let quote = c.get(3).map(|m| m.as_str());
        let blank = c.get(2).map(|m| m.as_str());
        if quote.is_none() && blank.is_some_and(|b| !b.contains('\t')) {
            return None;
        }
        let before = &s.as_bytes()[..name];
        // the wording of a script parser: "Unexpected token 'x' in expression"
        let parser =
            before.len() >= 11 && before[before.len() - 11..].eq_ignore_ascii_case(b"unexpected ");
        if parser || !is_secret_name(s, name, c.get(1)?.as_str()) {
            return None;
        }
        Some(Told {
            start: offset + c.get(0)?.end(),
            quote,
            blank: blank.is_some(),
        })
    }

    /// Does the value that ends at `end` look like a secret?
    fn tells(&self, s: &str, end: usize) -> bool {
        let start = self.start;
        let found = self.quote.map(|q| quoted(&s[start..], q, true));
        let open = found.as_ref().is_some_and(|f| f.len.is_none());
        let passed = found.as_ref().and_then(|f| f.passed);
        let first = found.and_then(|f| f.first);
        // A quote behind the bare name that stays open may be an apostrophe or
        // an inch sign: the first word has to look like a secret then.
        // A value that ends before the name of the next secret is judged with it.
        let judged = if let Some(n) = first {
            start + n
        } else if open && self.blank {
            // a value replaced further on the line took the closing quote with
            // it: all of the text before it counts then
            let line = &s[start..start + line_len(&s[start..])];
            let masked = line.find("<redacted:").filter(|n| *n > 0);
            start + masked.unwrap_or_else(|| word_len(&s[start..]))
        } else if open {
            end.max(start + line_len(&s[start..]))
        } else if self.quote.is_none() {
            start + word_len(&s[start..])
        } else {
            end
        };
        // the first word of an open value tells as well: the text behind it may
        // hold an address, which is no secret by its look
        let word = || &s[start..start + word_len(&s[start..])];
        end > start
            && (secret_like(&s[start..judged])
                || (open && secret_like(word()))
                || passed.is_some_and(|n| secret_like(&s[start..start + n])))
    }
}

/// Between the values of a property that is modified.
const NEW_VALUE: &str = "'. Its new value: '";

/// `Adding NAME property. Its value is '<value>'.` and the sentences for a
/// property that is modified or deleted, in a verbose log of the Windows
/// Installer. Runs behind the steps for named values, so none of them loses a
/// name to it.
pub(super) fn mask_property_changes(s: &str, put: Put) -> Option<String> {
    let mut out = Out::new(s, put);
    let mut found = forms().property.captures_iter(s).peekable();
    while let Some(c) = found.next() {
        let (Some(all), Some(property)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let near = &property.as_str()[super::near_end(property.as_str())..];
        let name = super::pats()
            .property_end
            .captures(near)
            .and_then(|c| c.get(1));
        let Some(name) = name.filter(|n| is_secret_name(near, n.start(), n.as_str())) else {
            continue;
        };
        // no further than to the next sentence of this kind: read once
        let next = found.peek().and_then(|n| n.get(0));
        let text = &s[all.end()..next.map_or(s.len(), |n| n.start())];
        let text = &text[..property_end(text)];
        let mut start = all.end();
        for v in text.rsplitn(2, NEW_VALUE).collect::<Vec<_>>().iter().rev() {
            if is_value(v) {
                out.redact(start, start + v.len(), &kind_of(name.as_str()));
            }
            start += v.len() + NEW_VALUE.len();
        }
    }
    out.done()
}

/// Start of the name of a secret in such a sentence that ends `text`
/// (`Adding PASSWORD property. Its value is `): the quote behind it opens the
/// value, a value before it that was never closed ends there.
pub(super) fn property_before(text: &str) -> Option<usize> {
    let text = text.strip_suffix(" value is ")?;
    let text = text.strip_suffix(" current").unwrap_or(text);
    let text = text.strip_suffix(" property. Its")?;
    let near = super::near_end(text);
    let name = super::pats().property_end.captures(&text[near..])?.get(1)?;
    let at = near + name.start();
    if !is_secret_name(text, at, name.as_str()) {
        return None;
    }
    let glued = |c: char| !c.is_whitespace() && !matches!(c, '"' | '\'');
    Some(near + text[near..at].trim_end_matches(glued).len())
}

/// Where the last value of such a sentence ends: at the last `'.` of its line
/// (the value may hold quotes itself), or at a line below that ends with one.
/// Without it the line is all of it.
fn property_end(text: &str) -> usize {
    let line = &text[..line_len(text)];
    // line breaks written with escapes
    let escaped = ["'.\\r", "'.\\n"].iter().filter_map(|e| line.find(e));
    let line = &line[..escaped.min().map_or(line.len(), |i| i + 2)];
    let closes = |t: &str| {
        let last = t.rfind("'.")?;
        (!t[last..].starts_with(NEW_VALUE)).then_some(last)
    };
    if let Some(end) = closes(line) {
        return end;
    }
    // the first piece is the end of the line itself
    let mut at = line.len();
    for below in text[at..]
        .split_inclusive('\n')
        .take(super::BELOW_LINES + 1)
    {
        let first = at == line.len();
        let own = super::pats().entry.is_match(below) || starts_entry(below);
        if !first && (own || at > super::BELOW_BYTES) {
            break;
        }
        let t = below.trim_end();
        if !first && t.ends_with("'.") {
            return at + t.len() - 2;
        }
        at += below.len();
    }
    let line = line.trim_end();
    line.strip_suffix('\'').unwrap_or(line).len()
}

/// A line of an installer log with an entry of its own.
fn starts_entry(line: &str) -> bool {
    ["MSI (", "Property(", "Action "]
        .iter()
        .any(|b| line.starts_with(b))
}

/// Length of a value in URL-encoded text (`password%3D<value>%26…`).
pub(super) fn encoded_len(rest: &str) -> usize {
    for (i, c) in rest.char_indices() {
        let ends = match c {
            '%' => {
                // encoded twice: %2526
                let mut code = &rest[i + 1..];
                for _ in 0..3 {
                    code = code.strip_prefix("25").unwrap_or(code);
                }
                let code = code.as_bytes().get(..2).unwrap_or_default();
                [b"26", b"22", b"0A", b"0D", b"7D"]
                    .iter()
                    .any(|e| code.eq_ignore_ascii_case(*e))
            }
            '&' | '"' | '\'' | '<' | '>' => true,
            c => c.is_whitespace() || at_record_end(rest, i, c),
        };
        if ends {
            return i;
        }
    }
    rest.len()
}
