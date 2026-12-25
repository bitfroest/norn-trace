//! Secret masking: what must never reach the archive, and what must stay
//! readable. All values are made up. Keys are glued together at run time where
//! a literal `key=value` would look like a real secret to a scanner.

//!
//! Taken over from norn-collect (`tests/masking.rs`, state 2054859). There every
//! case also runs over a file in each encoding; here over the text of a file.

use norn_core::secrets::{clean_text, mask_field, mask_secrets, mask_text};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const S: &str = "Zk7#vQ2pLm";

fn gone(text: &str, secret: &str) -> String {
    let (m, hits) = mask_secrets(text);
    assert!(!m.contains(secret), "{secret} left in: {m}");
    assert!(!hits.is_empty(), "no hit counted for: {text}");
    m
}

fn same(text: &str) {
    let (m, hits) = mask_secrets(text);
    assert_eq!(m, text);
    assert!(hits.is_empty(), "{hits:?} in {text}");
}

// ---- where a value ends

#[test]
fn value_ends_before_the_cmtrace_trailer() {
    for v in [S.to_string(), format!("\"{S}\"")] {
        let line = format!(
            "<![LOG[run {}={v}]LOG]!><time=\"10:00:00.000+000\" date=\"12-18-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"1\" file=\"\">",
            "password"
        );
        let m = gone(&line, S);
        assert!(m.contains("]LOG]!><time=\"10:00:00.000+000\""), "{m}");
    }
}

#[test]
fn quoted_value_is_masked_to_the_closing_quote() {
    let m = gone(&format!("{}=\"my long phrase\" next", "password"), "phrase");
    assert!(m.ends_with("\" next"), "{m}");
    gone(&format!("{}: 'a b c d'", "passphrase"), "b c d");
    // doubled quote inside the value (PowerShell, CSV)
    gone(&format!("{}=\"abcd\"\"tail9\" x", "password"), "tail9");
    // escaped quote inside the value
    let m = gone(&format!(r#"{}="abcd\"tail9" next"#, "password"), "tail9");
    assert!(m.ends_with("\" next"), "{m}");
    // no closing quote on the line
    let m = gone(&format!("{}=\"{S}\nnext line \"q\"", "password"), S);
    assert!(m.contains("next line \"q\""), "{m}");
}

#[test]
fn special_characters_do_not_end_a_value() {
    for v in [
        "P&ssw0rd9",
        "Pa;ssw0rd9",
        "Pa,ssw0rd9",
        "Pa'ssw0rd9",
        "Pa<ssw0rd9",
    ] {
        let m = gone(&format!("{}={v} next", "password"), "ssw0rd9");
        assert!(m.ends_with(" next"), "{m}");
    }
}

#[test]
fn neighbouring_fields_survive() {
    let m = gone(&format!("Server=db1;{}={S};Database=app1", "Password"), S);
    assert!(
        m.starts_with("Server=db1;") && m.ends_with(";Database=app1"),
        "{m}"
    );
    let m = gone(&format!("https://h.example/?sv=1&{}={S}&se=2026", "sig"), S);
    assert!(m.ends_with("&se=2026"), "{m}");
    let m = gone(&format!("?{}={S}&amp;se=2026", "sig"), S);
    assert!(m.ends_with("&amp;se=2026"), "{m}");
    let m = gone(&format!("{{{}:{S},user:bob}}", "password"), S);
    assert!(m.contains(",user:bob"), "{m}");
    let m = gone(&format!("<Data>{}={S}</Data><Data>7</Data>", "password"), S);
    assert!(m.ends_with("</Data><Data>7</Data>"), "{m}");
}

#[test]
fn json_inside_json() {
    let text = format!(r#"{{"body":"{{\"{}\":\"{S}\",\"id\":7}}"}}"#, "password");
    let m = gone(&text, S);
    assert!(m.contains(r#"\",\"id\":7}"#), "{m}");
    let v: serde_json::Value = serde_json::from_str(&m).expect("still valid JSON");
    assert!(v["body"].as_str().unwrap().contains("\"id\":7"));
}

// ---- spellings of the key

#[test]
fn key_spellings() {
    for k in [
        "db_password",
        "SqlPassword",
        "ADMIN_PWD",
        "password2",
        "x-api-key",
        "client-secret",
        "access-token",
        "private_key",
        "secret_access_key",
        "Subscription-Key",
        "Passwort",
        "Kennwort",
        "API key",
    ] {
        gone(&format!("{k}: {S}"), S);
        gone(&format!("\"{k}\" = \"{S}\""), S);
    }
}

#[test]
fn assembly_names_and_lookalikes_stay() {
    same("System.Xml, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089");
    same("publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"");
    same("<PublicKeyToken>31bf3856ad364e35</PublicKeyToken>");
    same("config=production msig=alpha1234");
    same("PasswordRequired=false TokenType: none");
}

// ---- other shapes

#[test]
fn command_line_switches() {
    let m = gone(
        &format!("tool.exe --user bob --{} {S} --quiet", "password"),
        S,
    );
    assert!(m.contains("--user bob") && m.ends_with(" --quiet"), "{m}");
    gone(
        &format!("setup.exe /{} \"two words9\" /qn", "password"),
        "words9",
    );
    gone(&format!("run.ps1 -Admin{} {S}", "Password"), S);
    gone(&format!("ConvertTo-SecureString \"{S}\" -AsPlainText"), S);
    gone(&format!("ConvertTo-SecureString -String '{S}' -Force"), S);
    same("tool.exe --password --quiet /qn");
    same("tool.exe /password /quiet");
}

#[test]
fn xml_elements_and_attributes() {
    let p = "Password";
    let m = gone(&format!("<{p}>{S}</{p}><User>bob</User>"), S);
    assert!(m.ends_with(&format!("</{p}><User>bob</User>")), "{m}");
    gone(&format!("<Admin{p}>\n  <Value>{S}</Value>\n</Admin{p}>"), S);
    gone(&format!("<keyMaterial>{S}</keyMaterial>"), S);
    gone(&format!("<add key=\"Db{p}\" value=\"{S}\" />"), S);
    same("<Password></Password><Password>********</Password>");
}

#[test]
fn private_key_cut_at_either_end() {
    let kind = "PRIVATE KEY";
    let l = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
    // file ends inside the key
    let m = gone(&format!("a\n-----BEGIN {kind}-----\n{l}\n{l}\n"), "MIIEvQ");
    assert!(m.starts_with("a\n"));
    // END missing, log goes on
    let m = gone(
        &format!("-----BEGIN {kind}-----\r\n{l}\r\n2026-12-18 ok\r\n"),
        "MIIEvQ",
    );
    assert!(m.contains("2026-12-18 ok"), "{m}");
    // head cut off by the size limit
    let m = gone(
        &format!("x y\n{l}\n{l}\nQ7ab==\n-----END RSA {kind}-----\nok"),
        "MIIEvQ",
    );
    assert!(
        m.starts_with("x y\n") && m.ends_with("\nok") && !m.contains("Q7ab"),
        "{m}"
    );
}

// ---- things that only look like a value

#[test]
fn next_log_line_is_not_a_value() {
    same("Requesting token:\r\n2026-12-18 10:00:00 Info next line");
    same("password=\n[Section]\nMode=Silent");
    same("Token:\n<![LOG[next]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">");
    same("Password:\nUserName: bob");
    // but a value on its own line is one
    gone(&format!("{}:\n  {S}\n", "Password"), S);
    gone(
        &format!("{}:\n  c2VjcmV0dmFsdWU=\n", "Password"),
        "c2VjcmV0",
    );
}

#[test]
fn status_words_stay() {
    for w in [
        "expired", "invalid", "missing", "acquired", "unknown.", "failed)", "null)",
    ] {
        same(&format!("AAD token: {w} for app"));
    }
}

#[test]
fn very_long_line() {
    let line = format!(
        "{} {}={S} {}",
        "a".repeat(3_000_000),
        "token",
        "b=".repeat(500_000)
    );
    gone(&line, S);
}

// ---- 9 second review

/// CPU time of this thread; the time of the clock where the system has no such
/// file. A busy machine makes a test wait, not work more.
fn cpu_time() -> Duration {
    static START: OnceLock<Instant> = OnceLock::new();
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    match stat.split(' ').next().and_then(|n| n.parse().ok()) {
        Some(ns) => Duration::from_nanos(ns),
        None => START.get_or_init(Instant::now).elapsed(),
    }
}

/// `form` again and again, in two lengths: four times the text takes about four
/// times as long when it is read once, and sixteen times when the rest of it is
/// read again for every match. The system counts CPU time in steps of some
/// milliseconds, so the short text grows until it takes much longer than that.
fn takes_linear_time(before: &str, form: &str, after: &str) {
    let time = |n: usize| {
        let text = format!("{before}{}{after}", form.repeat(n / form.len()));
        let runs = (0..3).map(|_| {
            let t0 = cpu_time();
            let _ = mask_text(&text);
            cpu_time() - t0
        });
        runs.min().unwrap()
    };
    let mut n = 2_000;
    let mut short = time(n);
    while short < Duration::from_millis(25) {
        n *= 2;
        short = time(n);
    }
    let long = time(4 * n);
    assert!(
        long < short * 8,
        "{form:?}: {short:?} -> {long:?} ({n} bytes)"
    );
}

#[test]
fn a_run_of_backslashes_is_read_once() {
    // every backslash looked at the rest of the run: 200 kB took minutes
    let line = format!("{}={} next", "password", "\\".repeat(40_000));
    assert_eq!(mask_secrets(&line).0, "password=<redacted:password> next");
    takes_linear_time("password=", "\\", " next");
}

#[test]
fn look_alike_names_do_not_read_the_line_again_and_again() {
    // 20 kB took 2.5 s, 200 kB minutes
    for name in ["asig=", "PublicKeyToken="] {
        let line = name.repeat(20_000);
        assert_eq!(mask_secrets(&line).0, line);
        takes_linear_time("", name, "");
    }
}

#[test]
fn a_value_starting_with_an_angle_bracket_is_masked() {
    gone(&format!("{}=<3LoveYou99 next", "password"), "LoveYou99");
    let m = gone(&format!("{}=\"<abc123xyz\" next", "password"), "abc123xyz");
    assert!(m.ends_with("\" next"), "{m}");
    // placeholders are no secrets
    same("password=<not set> next");
    same("Password: <hidden>");
    same("password=\"<removed>\"");
}

#[test]
fn error_codes_after_a_secret_name_stay_readable() {
    same("Failed to get AAD token: 0x80072ee7 while syncing");
    same("Failed to get AAD token: 0x80072EE7.");
    same("read secret: -2147024891");
    // a number alone is no error code
    gone(&format!("{}=12345678", "password"), "12345678");
    gone(&format!("{}=0x1234", "password"), "0x1234");
}

// ---- values the diagnosis needs (#7)

#[test]
fn the_working_directory_of_an_environment_dump_stays() {
    for text in [
        r"PWD=C:\Windows\System32",
        "PROMPT=$P\r\nPWD=C:\\Program Files (x86)\\Tool\r\nTEMP=C:\\Temp",
        r"PWD=\\srv.example\share$\logs",
        r"PWD=D:\",
    ] {
        same(text);
        stays(&format!("OS=x\r\n{text}"));
    }
    for (before, value) in [
        ("PWD=", S),
        // characters a folder of an environment dump hardly has
        ("PWD=", r"C:\Zk7#vQ2pLm"),
        ("PWD=", r"\\Zk7vQ2pLm"),
        // not the variable
        ("pwd=", r"C:\Zk7vQ2pLm"),
        ("Pwd=", r"C:\Zk7vQ2pLm"),
        ("PWD: ", r"C:\Zk7vQ2pLm"),
        ("ADMIN_PWD=", r"C:\Zk7vQ2pLm"),
        ("Server=db1;PWD=", r"C:\Zk7vQ2pLm"),
        (" PWD=", r"C:\Zk7vQ2pLm"),
    ] {
        gone(&format!("{before}{value}\r\nnext"), value);
    }
}

#[test]
fn type_names_and_sids_are_no_values() {
    for value in [
        "System.Threading.CancellationToken",
        "System.Security.SecureString",
        "System.Security.Cryptography.X509Certificates.X509Certificate2",
        "Microsoft.Win32.SafeHandles.SafeAccessTokenHandle",
        "System.String",
        "S-1-5-21-1111-2222-3333-1001",
        "S-1-5-18",
        "s-1-12-1-1234567890-1234567890-123456789-1234567890",
    ] {
        for name in ["CancellationToken", "Token", "Password"] {
            stays(&format!("{name}: {value}"));
            stays(&format!("{name}: {value}, next."));
        }
        stays(&format!("<Token>{value}</Token>"));
        assert_eq!(mask_field("AccessToken", value), None);
    }
    for value in [
        S,
        "System.Sommer2024",
        "System.Sommer",
        "Microsoft.Zk7vQ2pLm",
        "System.Threading.Zk7vQ2pLm",
        "System.Threading.zkvqplm",
        "System..Threading.Token",
        "System.Threading.Token#1",
        "Systems.Threading.Token",
        "system.threading.token",
        "S-1-Zk7vQ2pLm",
        "S-1-5",
        "S-1-5-21-Zk7vQ2pLm",
        "S-1-5-21-",
        "S-1-5--21",
        "S-2-5-21-1111",
    ] {
        gone(&format!("CancellationToken: {value} next"), value);
        gone(&format!("Token: {value}"), value);
    }
}

#[test]
fn a_scheme_without_a_value_stays() {
    for word in ["Bearer", "Basic", "Negotiate", "NTLM", "bearer"] {
        stays(&format!("AuthToken: {word}"));
        stays(&format!("AuthToken: {word}\r\nnext"));
    }
    gone(&format!("AuthToken: {S}"), S);
    gone(&format!("AuthToken: Bearer {LONG}"), LONG);
    gone("AuthToken: Bearer7", "Bearer7");
}

#[test]
fn the_path_of_a_file_stays() {
    for text in [
        r"Password: C:\ProgramData\x\y.txt",
        r"Password: C:\ProgramData\x\y.LOG.",
        r"Token = D:\a_b-c\y.v2.json, next",
        r#"Password: "C:\Program Files (x86)\Tool\y.xml" next"#,
        r#"{"password": "C:\\ProgramData\\x.cer"}"#,
    ] {
        stays(text);
    }
    for value in [
        S,
        r"C:\Zk7vQ2pLm",
        r"C:\Data\Zk7vQ2pLm",
        r"C:\Data\Zk7#vQ2pLm.txt",
        r"C:\Data\Zk7vQ2pLm.txt9",
        r"C:\Data\Zk7vQ2pLm.exe",
        r"C:\Data\.txt",
        r"C:Zk7vQ2pLm.txt",
        r"\\srv\Zk7vQ2pLm.txt",
        r"Zk7vQ2pLm.txt",
        r"Zk7\vQ2pLm.log",
        r"C:\Data\D:\Zk7vQ2pLm.txt",
    ] {
        gone(&format!("Password: {value}"), value);
        gone(&format!("Password: {value} next"), value);
    }
}

// ---- forms without `name=value` (#3)

/// Glued together so that no line of this file looks like a real secret.
const P: &str = "password";
const A: &str = "Authorization";
/// 48 characters, as a token service hands them out.
const LONG: &str = "q8Zr2LmX0vTn5KcWb7YpHd3SgJf6QeAu9RtMi4UoNx1BzVkE";

/// Masked exactly like this, also in the text of a whole file.
fn becomes(text: &str, want: &str) {
    let (m, hits) = mask_secrets(text);
    assert_eq!(m, want, "from: {text}");
    assert!(!hits.is_empty());
    // a second pass changes nothing
    assert_eq!(mask_secrets(&m).0, want);
    let (file, in_file) = clean_text(format!("{HEAD}{text}"));
    assert_eq!(in_file, hits);
    // the lines keep their numbers, and nothing else is different
    let breaks = |s: &str| s.matches('\n').count();
    assert_eq!(breaks(&file), breaks(HEAD) + breaks(text), "{file}");
    assert_eq!(without_filling(&file), format!("{HEAD}{want}"));
    assert_eq!(mask_text(&file).0, file);
    // UTF-16 appended to an ANSI log
    let (file, _) = clean_text(format!("{HEAD}{}", wide(text)));
    assert_eq!(
        without_filling(&file.replace('\0', "")),
        format!("{HEAD}{want}")
    );
}

/// Not touched, neither alone nor in the text of a file.
fn stays(text: &str) {
    same(text);
    for file in [format!("{HEAD}{text}"), format!("{HEAD}{}", wide(text))] {
        let (m, hits) = mask_text(&file);
        assert_eq!(m, file);
        assert!(hits.is_empty(), "{hits:?} in {text}");
    }
}

const HEAD: &str = "Grüsse vom ersten Werkzeug\r\n";

fn wide(text: &str) -> String {
    text.chars().flat_map(|c| [c, '\0']).collect()
}

/// The text without the line breaks that stand for those inside a value.
fn without_filling(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("<redacted:") {
        let end = i + rest[i..].find('>').unwrap() + 1;
        out.push_str(&rest[..end]);
        rest = &rest[end..];
        // the line break behind the value itself stays
        let n = rest.len() - rest.trim_start_matches('\n').len();
        let behind = &rest[n..];
        let quote = out.trim_end_matches(|c| c != '<');
        let quote = quote[..quote.len() - 1].chars().last();
        let closing = behind.trim_start_matches('\\');
        let closes = quote.is_some_and(|q| matches!(q, '"' | '\'') && closing.starts_with(q));
        let ends = behind.starts_with("\r\n") || behind.starts_with("]LOG]!>");
        let own = usize::from(!ends && !closes);
        rest = &rest[n.saturating_sub(own)..];
    }
    out + rest
}

#[test]
fn values_wrapped_over_several_lines() {
    // Format-List in an 80 column window
    let pad = " ".repeat(14);
    let (a, b) = (LONG, &LONG[..17]);
    for eol in ["\r\n", "\n"] {
        becomes(
            &format!("AccessToken : {a}{b}{eol}{pad}{a}{b}{eol}{pad}Zk7q{eol}User : bob{eol}"),
            &format!("AccessToken : <redacted:accesstoken>{eol}User : bob{eol}"),
        );
    }
    // the last line of a CMTrace message
    let end = "]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">";
    becomes(
        &format!("<![LOG[AccessToken : {a}{b}\n{pad}{a}{end}"),
        &format!("<![LOG[AccessToken : <redacted:accesstoken>{end}"),
    );
    // base64 block below its name
    becomes(
        &format!("Secret:\n  {a}{b}\n  {a}{b}\n  Zk7qLm==\nnext\n"),
        "Secret:\n  <redacted:secret>\nnext\n",
    );
    becomes(
        &format!("  {A} : Bearer {a}{b}\n                         {a}\n"),
        &format!("  {A} : Bearer <redacted:auth-header>\n"),
    );
}

#[test]
fn the_line_below_a_value_stays() {
    let r = "<redacted:token>";
    let line =
        |v: &str, next: &str| format!("2026-12-18 10:00:00 Info request sent, token={v}{next}");
    for next in [
        // not indented
        "\r\nFinished1\r\n",
        // indented, but no part of a token
        "\r\n    Result: ok\r\n",
        "\r\n    2026-12-18\r\n",
        "\r\n    10:00:01\r\n",
        "\r\n    UserName=bob\r\n",
        "\r\n    Success\r\n",
        "\r\n    at Sync.Run()\r\n",
        "\r\n    two words1\r\n",
        "\r\n\r\n    Zk7q\r\n",
    ] {
        becomes(&line(LONG, next), &line(r, next));
    }
    // the value does not fill its line
    let next = "\r\n    Zk7qLm==\r\n";
    becomes(&line("Zk7vQ2pLm", next), &line(r, next));
    let short = &LONG[..30];
    becomes(&format!("token={short}{next}"), &format!("token={r}{next}"));
    becomes(
        &format!("{} trailing\n    Zk7q\n", line(LONG, "")),
        &format!("{} trailing\n    Zk7q\n", line(r, "")),
    );
}

#[test]
fn cookies() {
    let r = "<redacted:cookie>";
    becomes(
        &format!("Cookie: sid={LONG}; lang=de; auth=\"{S}\"\r\nHost: h.example\r\n"),
        &format!("Cookie: sid={r}; lang=de; auth=\"{r}\"\r\nHost: h.example\r\n"),
    );
    becomes(
        &format!("Set-Cookie: sid={S}; Path=/; Expires=Wed, 23 Dec 2026 10:00:00 GMT; Secure\n"),
        &format!("Set-Cookie: sid={r}; Path=/; Expires=Wed, 23 Dec 2026 10:00:00 GMT; Secure\n"),
    );
    becomes(
        &format!("tool -H \"Cookie: a={S}; b={S}\" --quiet"),
        &format!("tool -H \"Cookie: a={r}; b={r}\" --quiet"),
    );
    becomes(
        &format!("{{\"Cookie\": \"a={S}\", \"id\": 7}}"),
        &format!("{{\"Cookie\": \"a={r}\", \"id\": 7}}"),
    );
    becomes(
        &format!("<![LOG[Cookie: a={S}]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">"),
        &format!("<![LOG[Cookie: a={r}]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">"),
    );
    stays("Cookie: disabled");
    stays("Set-Cookie: header missing in answer");
    stays("CookieContainer: size=1234567");
}

#[test]
fn passwords_by_position() {
    let r = "<redacted:password>";
    let share = r"\\srv.example\share";
    for (before, after) in [
        (format!("net use {share} "), " /user:bob"),
        (format!("net use X: {share} "), ""),
        (format!("NET.EXE USE * \"{share} x\" "), " /persistent:no"),
        (format!("net use {share} /user:EX\\bob "), "\r\nnext"),
        ("net user bob ".into(), " /add"),
        ("cmd /c \"net user bob ".into(), "\""),
        // one letter only together with a user
        ("tool.exe -u bob -p ".into(), " -v"),
        ("tool.exe /u:EX\\bob /p:".into(), " /q"),
        ("tool -p ".into(), " --user bob"),
        ("tool -username bob -p \"".into(), "\" -v"),
        ("tool -pw ".into(), " -v"),
        ("tool --pass ".into(), " -v"),
    ] {
        becomes(
            &format!("{before}{S}{after}"),
            &format!("{before}{r}{after}"),
        );
    }
    for text in [
        &format!(r"net use {share} /user:bob"),
        &format!(r"net use {share} * /user:bob"),
        &format!(r"net use {share} returned error 53"),
        &format!(r"mapped by net use {share} successfully"),
        r"net use X: /delete",
        "net user bob /active:yes",
        "net user command was not found",
        "mkdir -p Logs1/Sub2",
        "ssh -p 2222 h.example",
        "tool -u bob -p 8080",
        r"tool -u bob -p C:\Temp\Profile1",
        "msbuild /p:Configuration=Release1",
        "tool -u bob -v\r\nmkdir -p Folder123",
        "powershell -ExecutionPolicy Bypass -File Run1.ps1",
        "tool --bypass Folder123 /compass North1234",
    ] {
        stays(text);
    }
}

/// The same at the end of a line and at the end of the text.
/// The account of `net use` in quotes hides no password behind it (#136).
#[test]
fn a_password_behind_a_quoted_account() {
    for user in [
        r#"/user:"CONTOSO\ann lee""#,
        r#"/user:\"CONTOSO\\ann lee\""#,
        r#""/user:CONTOSO\ann lee""#,
        r"/user:'CONTOSO\ann lee'",
        r#"/persistent:no /u:"ann lee""#,
        r"/user:CONTOSO\ann",
        r"/user:CONTOSO\o'neil",
    ] {
        for (before, after) in [("", ""), ("X: ", " /persistent:no")] {
            let line = format!(r"net use {before}\\zzfs\zzdata {user} {S}{after}");
            let m = gone(&line, S);
            assert_eq!(m, line.replace(S, "<redacted:password>"));
        }
    }
    same(r#"net use \\zzfs\zzdata /user:"CONTOSO\ann lee" *"#);
    same(r#"net use \\zzfs\zzdata /user:"CONTOSO\ann lee" /persistent:no"#);
}

/// What norn-collect has replaced already is no secret of this package (#137).
#[test]
fn placeholders_are_not_counted_again() {
    let key = "-----BEGIN PRIVATE KEY-----";
    let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
    let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX2hlcmU";
    let [password, token] = ["password", "token"];
    let forms = [
        (format!("https://ann:{S}@h.example/x"), "url-password"),
        (format!("https://ann:{jwt}@h.example/x"), "jwt"),
        (format!("ann:{S}@h.example:8080"), "url-password"),
        (
            "https://Zk7vQ2pLmZk7vQ2pLmZk7v@h.example/x".into(),
            "url-token",
        ),
        (
            format!("{key}\n{line}\n{}", key.replace("BEGIN", "END")),
            "private-key",
        ),
        (format!("{key}\n{line}"), "private-key"),
        (format!("got {jwt} x"), "jwt"),
        (
            format!("used ghp_{} x", "Zk7vQ2pLm0".repeat(4)),
            "access-token",
        ),
        (
            format!("Authorization: Bearer {}", "Zk7vQ2pLm0".repeat(3)),
            "auth-header",
        ),
        ("Cookie: a=Zk7vQ2pLm; b=Zk7vQ2pLm".into(), "cookie"),
        (format!("{password}=\"{S}\" x"), "password"),
        (format!("{password}: {S}"), "password"),
        (format!("setup --{password} {S} /qn"), "password"),
        (format!("<Password>{S}</Password>"), "password"),
        (
            format!("<add key=\"DbPassword\" value=\"{S}\"/>"),
            "password",
        ),
        (format!("DefaultPassword    REG_SZ    {S}"), "password"),
        (format!("the {password} is {S}"), "password"),
        (format!("net user ann {S}"), "password"),
        (format!("tool -u ann -p {S}"), "password"),
        (format!("https://h.example/?{token}={S}&x=1"), "token"),
        ("key AKIAABCDEFGHIJKLMNOP x".into(), "cloud-key"),
        (
            format!("id {}", ["123456"; 8].join("-")),
            "recovery-password",
        ),
    ];
    for (text, kind) in &forms {
        let (once, hits) = mask_text(text);
        assert!(hits.contains_key(*kind), "{hits:?} in {text}");
        for (twice, hits) in [mask_text(&once), {
            let (m, h) = mask_secrets(&once);
            (m.into(), h)
        }] {
            assert_eq!(twice, once);
            assert!(hits.is_empty(), "{hits:?} in {once}");
        }
        // a real one next to it counts once
        let more = format!("{once}\n{password}={S}\n");
        let (_, hits) = mask_text(&more);
        assert_eq!(hits.values().sum::<usize>(), 1, "{hits:?} in {once}");
        assert_eq!(hits["password"], 1);
    }
    // every form in one text
    let all: Vec<String> = forms.iter().map(|(t, _)| mask_text(t).0.into()).collect();
    let all = all.join("\n\n");
    let (_, hits) = mask_text(&all);
    assert!(hits.is_empty(), "{hits:?}");
}

/// Every kind a name gives is known, however the name is written.
#[test]
fn the_placeholder_of_every_name_is_known() {
    for name in [
        "client_secret",
        "password",
        "passwd",
        "passphrase",
        "passwort",
        "kennwort",
        "pwd",
        "secret_access_key",
        "secret-key",
        "secret",
        "api_key",
        "XApiKey",
        "access_key",
        "AccountKey",
        "private_key",
        "subscription-key",
        "access_token",
        "refresh_token",
        "id_token",
        "AuthToken",
        "token",
        "sig",
        "code_verifier",
        "KeyMaterial",
    ] {
        let once = mask_secrets(&format!("<{name}>{S}</{name}>")).0;
        assert!(once.contains("<redacted:"), "{once}");
        // where the placeholder is replaced once more it counts for nothing
        let kind = once.split(['<', '>']).nth(3).unwrap();
        let (_, hits) = mask_secrets(&format!("https://ann:<{kind}>@h.example/x"));
        assert!(hits.is_empty(), "{hits:?} for {kind}");
    }
}

/// A password that looks like a placeholder, or one with text glued to it.
#[test]
fn what_only_looks_like_a_placeholder_is_a_secret() {
    for v in [
        "<redacted:hunter>",
        "<redacted:url-password>Zk7",
        "Zk7<redacted:url-password>",
        "<redacted:url-password>!!",
        "<redacted:url-password",
        "<redacted:URL-password>",
        "<redacted:>",
    ] {
        let text = format!("https://ann:{v}@h.example/x");
        let (m, hits) = mask_text(&text);
        assert_eq!(m, "https://ann:<redacted:url-password>@h.example/x");
        assert_eq!(hits["url-password"], 1, "{v}");
    }
    let known = "https://ann:<redacted:jwt>@h.example/x";
    let (m, hits) = mask_text(known);
    assert_eq!(m, known.replace("jwt", "url-password"));
    assert!(hits.is_empty(), "{hits:?}");
}

#[test]
fn a_last_word_in_lower_case() {
    let share = r"\\srv.example\share";
    for end in ["", "\r\nnext line", " \n", "]LOG]!><time=\"10:00:00.000\">"] {
        for word in ["successfully", "completed.", "returned", "failed"] {
            stays(&format!("mapped by net use {share} {word}{end}"));
        }
        becomes(
            &format!("net use {share} correcthorse{end}"),
            &format!("net use {share} <redacted:password>{end}"),
        );
    }
}

#[test]
fn digest_parameters() {
    let r = "<redacted:auth-header>";
    let hash = "0a4f113b2c5d6e7f8091a2b3c4d5e6f7";
    for (head, q) in [(A, "\""), ("WWW-Authenticate", "\""), (A, ""), (A, "\\\"")] {
        let line = |v: &str| {
            format!(
                "{head}: Digest username={q}bob{q}, realm={q}h.example{q},{q2} nonce={q}{v}{q}, uri={q}/a?b=1{q}, qop=auth, nc=00000001, cnonce={q}{v}{q}, response={q}{v}{q},opaque={q}{v}{q}\r\nHost: h",
                q2 = if q.is_empty() { "" } else { "\r\n " },
            )
        };
        becomes(&line(hash), &line(r));
        gone(&line(S), S);
    }
    // cut in the middle of a value
    becomes(
        &format!("{A}: Digest response=\"{hash}\r\nnext"),
        &format!("{A}: Digest response=\"{r}\r\nnext"),
    );
    // other parameters stay, a value without a name is still one
    stays(&format!(
        "{A}: Digest username=\"bob\", realm=\"Realm12345\", stale=false"
    ));
    stays("WWW-Authenticate: Digest nonce=\"\", opaque=\"\"");
    stays(&format!("Digest nonce=\"{hash}\""));
    becomes(&format!("{A}: Digest {LONG}"), &format!("{A}: Digest {r}"));
}

#[test]
fn proxy_credentials_without_a_scheme() {
    let r = "<redacted:url-password>";
    for (before, after) in [
        ("proxy set to bob:", "@proxy.example:8080 ok"),
        ("ProxyServer: http=EX\\bob:", "@10.0.0.1:8080;https=p:80"),
        ("\"ProxyServer\": \"bob:", "@proxy.example\""),
        ("https_proxy=bob:", "@proxy.example"),
        ("https://:", "@h.example/x"),
    ] {
        becomes(
            &format!("{before}{S}{after}"),
            &format!("{before}{r}{after}"),
        );
    }
    // facts are masked field by field, without the name in the text
    assert_eq!(
        mask_field("ProxyServer", &format!("bob:{S}@proxy.example")).as_deref(),
        Some("bob:<redacted:url-password>@proxy.example")
    );
    assert_eq!(mask_field("ProxyServer", "proxy.example:8080"), None);
    for text in [
        "ProxyServer: proxy.example:8080",
        "ProxyOverride=*.example;<local>",
        "call sip:bob1234@h.example:5060",
        "User:bob1234@h.example:443",
        "at 10:00@room:1200",
        "mailto:bob@example.org",
        // neither a port nor a proxy: any pair of names looks like this
        "job nightly:backup1@h.example done",
    ] {
        stays(text);
    }
}

#[test]
fn a_token_in_place_of_the_user_of_a_url() {
    becomes(
        &format!("clone https://{LONG}@h.example/x"),
        "clone https://<redacted:url-token>@h.example/x",
    );
    stays("https://bob@h.example/x");
    stays("https://firstname.lastname.external2@h.example/x");
    stays("https://h.example/a/verylongfoldername1234567890@2x.png");
}

#[test]
fn registry_output() {
    let r = "<redacted:password>";
    becomes(
        &format!(
            "    DefaultPassword    REG_SZ    {S} two\r\n    DefaultUserName    REG_SZ    bob\r\n"
        ),
        &format!(
            "    DefaultPassword    REG_SZ    {r}\r\n    DefaultUserName    REG_SZ    bob\r\n"
        ),
    );
    becomes(
        &format!("DefaultPassword\tREG_EXPAND_SZ\t{S}"),
        &format!("DefaultPassword\tREG_EXPAND_SZ\t{r}"),
    );
    stays("    DefaultPassword    REG_SZ    \r\n    Shell    REG_SZ    explorer1.exe\r\n");
    stays("    PasswordExpiryWarning    REG_DWORD    0x5\r\n");
    stays("    PublicKeyToken    REG_SZ    b77a5c561934e089\r\n");
}

#[test]
fn short_names() {
    let r = "<redacted:password>";
    for before in [
        "pass=",
        "DB_PASS=",
        "DbPass=",
        "cmdkey /add:srv /user:bob /pass:",
        "pw: ",
        "pw=",
        "user: bob pass: ",
        "\"pass\": \"",
    ] {
        becomes(&format!("{before}{S}"), &format!("{before}{r}"));
    }
    for text in [
        "Second pass: scanning files",
        "Pass: 1234 Fail: 0",
        "pass = completed",
        "bypass=Folder123 compass=North1234 BYPASS=Folder123",
        "ProxyByPass=*.example1234",
        "passenger=bob12345 passport: X1234567",
        "PassThru=Object1234",
    ] {
        stays(text);
    }
}

#[test]
fn names_in_an_attribute_and_cdata() {
    let n = "Password";
    let r = "<redacted:password>";
    for (before, after) in [
        (
            format!("<setting name=\"Db{n}\" serializeAs=\"String\">\r\n  <value>"),
            "</value>\r\n</setting>".to_string(),
        ),
        (format!("<Data Name='{n}'>"), "</Data>".into()),
        (format!("<{n}><![CDATA["), format!("]]></{n}>")),
        (
            format!("<{n}>\n<Value><![CDATA["),
            format!("]]></Value></{n}>"),
        ),
    ] {
        becomes(
            &format!("{before}{S}{after}"),
            &format!("{before}{r}{after}"),
        );
    }
    // CDATA is there for characters like these
    gone(&format!("<{n}><![CDATA[ab<{S}>&]]></{n}>"), S);
    for text in [
        "<setting name=\"PasswordLength\"><value>14 characters</value></setting>",
        "<setting name=\"Password\"><value></value></setting><value>Folder123</value>",
        "<Data Name='TokenType'>Primary12</Data>",
        "<Password><![CDATA[]]></Password><Note><![CDATA[Text 1234]]></Note>",
    ] {
        stays(text);
    }
}

#[test]
fn elements_without_a_text_of_their_own() {
    let n = "Password";
    for text in [
        // another element begins before this one ends
        format!("<{n}>see <Note>Folder123</Note></{n}>"),
        // three characters behind a name in an attribute
        format!("<setting name=\"{n}\"><value>abc</value></setting>"),
        // an empty element: what follows belongs to its parent
        format!("<Data Name='{n}' Encrypted='1'/>Folder123</EventData>"),
    ] {
        stays(&text);
    }
    let short = &S[..4];
    gone(
        &format!("<setting name=\"{n}\"><value>{short}</value></setting>"),
        short,
    );
}

#[test]
fn a_quoted_argument_behind_a_word_is_not_the_end_of_the_command() {
    let share = r"\\srv.example\share";
    // the word is the name of the next command: with it gone, its value stayed
    let text = format!("net use X: {share}; ConvertTo-SecureString \"{S}\" -AsPlainText");
    let m = gone(&text, S);
    assert!(m.contains("ConvertTo-SecureString"), "{m}");
    stays(&format!("net use {share} Drive1 \"Label 2\""));
}

#[test]
fn authorization_headers() {
    let r = "<redacted:auth-header>";
    for before in ["Negotiate ", "NTLM ", "Basic ", "Token ", "SharedKey ", ""] {
        becomes(
            &format!("{A}: {before}{LONG}==\r\nHost: h.example"),
            &format!("{A}: {before}{r}\r\nHost: h.example"),
        );
    }
    becomes(
        &format!("\"Proxy-{A}\": \"Zk7vQ2pLm\", \"id\": 7"),
        &format!("\"Proxy-{A}\": \"{r}\", \"id\": 7"),
    );
    becomes(&format!("{A}: Basic Ym9iOng="), &format!("{A}: Basic {r}"));
    becomes(
        &format!("WWW-Authenticate: Negotiate {LONG}"),
        &format!("WWW-Authenticate: Negotiate {r}"),
    );
    // a header without a value right before
    becomes(
        &format!("WWW-Authenticate: {A}: {LONG}"),
        &format!("WWW-Authenticate: {A}: {r}"),
    );
    for text in [
        "Authorization: Negotiate",
        "Authorization: failed for user bob",
        "Authorization: Basic authentication failed",
        "Authorization: 0x80070005",
        "WWW-Authenticate: Bearer realm=\"h.example\", error=\"invalid_token\"",
        "WWW-Authenticate: NTLM\r\nServer: Web1234567",
        "Negotiate AuthenticationPackageName",
    ] {
        stays(text);
    }
}

#[test]
fn url_encoded_pairs() {
    let r = "<redacted:password>";
    for (before, after) in [
        (format!("{P}%3D"), "%26user%3Dbob"),
        (format!("%26{P}%3d"), " next"),
        (format!("{P}%253D"), "%2526user%253Dbob"),
        (format!("%7B%22{P}%22%3A%22"), "%22%7D"),
    ] {
        becomes(
            &format!("{before}Zk7vQ2pLm{after}"),
            &format!("{before}{r}{after}"),
        );
    }
    becomes("%26sig%3DZk7vQ2pLm%26se", "%26sig%3D<redacted:sig>%26se");
    // in a plain pair `%26` belongs to the value
    becomes(&format!("{P}=Zk7%26vQ2&x=1"), &format!("{P}={r}&x=1"));
    stays("PasswordRequired%3Dfalse%26msig%3Dabcd1234");
}

#[test]
fn prose_and_columns() {
    let r = "<redacted:password>";
    for (before, after) in [
        (format!("The {P} is "), " now"),
        (format!("{P} is '"), "' now"),
        ("Kennwort lautet ".into(), ""),
        (format!("bob\t{P}\t"), "\t2026-12-18"),
        (format!("Using {P} '"), "' for bob"),
    ] {
        becomes(
            &format!("{before}{S}{after}"),
            &format!("{before}{r}{after}"),
        );
    }
    becomes(
        &format!("Using token '{LONG}'"),
        "Using token '<redacted:token>'",
    );
    for text in [
        "The password is required for this account",
        "Password is stored in C:\\Data\\Store1.xml",
        "The password is 14 days old",
        "token is 0x80072ee7",
        "Token is S-1-5-21-1111-2222-3333-1001",
        "token was 2026-12-18T10:00:00Z",
        "User\tPassword\tLastLogon",
        "Unexpected token 'item12345!' in expression",
        "Using token 'Identifier' for bob",
        "Using password from Store12345",
        "PublicKeyToken is b77a5c561934e089",
    ] {
        stays(text);
    }
}

#[test]
fn tokens_known_by_their_prefix() {
    for prefix in ["ghp_", "github_pat_", "glpat-", "xoxb-", "npm_", "AIza"] {
        let t = format!(
            "{prefix}{}",
            &LONG[..if prefix == "AIza" { 35 } else { 36 }]
        );
        becomes(
            &format!("found {t}, done"),
            "found <redacted:access-token>, done",
        );
    }
    stays("npm_config_registry=h.example glpat-short ghp_abc AIzaBC");
}

#[test]
fn a_placeholder_is_made_of_known_words() {
    becomes(
        &format!("{P}=<abc> next"),
        &format!("{P}=<redacted:password> next"),
    );
    becomes(
        &format!("{P}=\"<Zk7vQ2>\" next"),
        &format!("{P}=\"<redacted:password>\" next"),
    );
    for w in [
        "<not set>",
        "<hidden>",
        "<your password>",
        "<nicht gesetzt>",
        "<YOUR_TOKEN>",
        "<none>",
    ] {
        stays(&format!("{P}={w} next"));
        stays(&format!("{P}=\"{w}\" next"));
    }
}

// ---- a name that hides the one behind it (#10)

#[test]
fn a_name_in_the_value_of_a_short_name_is_read() {
    for (before, name, after) in [
        ("Second pass: /", "password", ""),
        ("pw = /", "token", " next"),
        ("pass: ./b/x_", "password", ""),
        // names one after the other, the last one has the value
        ("pw: /x_pw:/y_pw:/z/", "token", "\r\nnext"),
    ] {
        becomes(
            &format!("{before}{name}:{S}{after}"),
            &format!("{before}{name}:<redacted:{name}>{after}"),
        );
    }
    // the value of the inner name is the next name
    for (before, after) in [
        ("pw = /token: \"password\": \"", "\" next"),
        ("pw = /token:\r\n\"password\": \"", "\"\r\n"),
        ("pw = /token: DbPassword: ", " next"),
        ("pw = /token:password is ", " next"),
        ("pw = /token: /x_pw: ", ""),
        // the same without a short name in front
        ("X-Token: password: ", " next"),
        ("Token:\r\n\"password\": \"", "\"\r\n"),
    ] {
        becomes(
            &format!("{before}{S}{after}"),
            &format!("{before}<redacted:password>{after}"),
        );
    }
    // a value that only ends like a name is one
    gone(&format!("{P}=MySecret: ok"), "MySecret");
    // far behind the short name
    let far = "pw:/a_".repeat(2_000);
    becomes(
        &format!("{far}token:{S} next"),
        &format!("{far}token:<redacted:token> next"),
    );
    for text in [
        "Second pass: /quiet:yes",
        "pass: /a/b/c12345678",
        "pw: /token:none",
    ] {
        stays(text);
    }
}

#[test]
fn a_word_behind_an_unknown_scheme_may_be_the_next_command() {
    let r = "<redacted:auth-header>";
    for (before, after) in [
        ("ConvertTo-SecureString \"", "\" -AsPlainText"),
        ("CONVERTTO-SecureString -String '", "'"),
        ("DatabasePassword: ", " next"),
        ("DatabasePassword1 = ", " next"),
        ("DatabasePassword\": \"", "\""),
        ("DatabasePassword=\"", "\""),
        ("DatabasePassword= ", ""),
    ] {
        let m = gone(&format!("{A}: none {before}{S}{after}"), S);
        assert!(!m.contains(r), "{m}");
    }
    let word = "QbTnWcKdRsLmXvZp"; // no digit: a word or a token
    for after in ["", " \t", "\r\nnext", "\"", ", Host: h", "]LOG]!>"] {
        becomes(
            &format!("{A}: SharedKey {word}{after}"),
            &format!("{A}: SharedKey {r}{after}"),
        );
    }
    // a token without a digit looks like a command: only the one command a
    // later step looks for stays, anything else is masked
    for after in [" sent", " for bob", ": x", " \"x\""] {
        becomes(
            &format!("{A}: SharedKey {word}{after}"),
            &format!("{A}: SharedKey {r}{after}"),
        );
    }
    becomes(
        &format!("{A}: none GetServiceStatusNow for bob"),
        &format!("{A}: none {r} for bob"),
    );
    // an account in front of the signature, a token in front of a name
    becomes(
        &format!("{A}: SharedKey StorageAccount12:x"),
        &format!("{A}: SharedKey {r}:x"),
    );
    becomes(
        &format!("{A}: SharedKey {LONG}Token: {S}"),
        &format!("{A}: SharedKey {r}Token: <redacted:token>"),
    );
    // digits inside: no command, even when the line goes on
    becomes(
        &format!("{A}: SharedKey {LONG} sent"),
        &format!("{A}: SharedKey {r} sent"),
    );
}

/// A value that looks like the next name is left alone only when that name
/// has a value of its own on the line: else it may be the secret.
#[test]
fn a_value_like_a_name_with_no_value_behind_it() {
    let r = "<redacted:password>";
    for (value, after) in [
        ("secret:", ""),
        ("secret:", "\r\nnext line"),
        ("secret:", " ok"),
        ("secret:", " true"),
        ("token:", " 12 files"),
        ("Kennwort=", ""),
        ("Token=", "]LOG]!><time=\"10:00:00.000\">"),
    ] {
        becomes(&format!("{P}={value}{after}"), &format!("{P}={r}{after}"));
    }
    becomes(&format!("{P}=\"secret\": x"), &format!("{P}=\"{r}\": x"));
    becomes(
        &format!("{P}: 'token' = \"\""),
        &format!("{P}: '{r}' = \"\""),
    );
    // with a value behind it the name stays and its value goes
    becomes(
        &format!("{P}=secret: {S}"),
        &format!("{P}=secret: <redacted:secret>"),
    );
    becomes(
        &format!("{P}=\"secret\": \"two words\""),
        &format!("{P}=\"secret\": \"<redacted:secret>\""),
    );
}

/// `Token: password is x`: the word behind the first name is the name of the
/// value told in words, not the token.
#[test]
fn a_name_told_in_words_behind_another_name() {
    for before in ["Token: ", "token=\t", "pw = /token:"] {
        becomes(
            &format!("{before}{P} is {S} next"),
            &format!("{before}{P} is <redacted:password> next"),
        );
    }
    // in a quote that stays open all of the line is the value
    becomes(
        &format!("X-Secret: \"{P} is {S} next"),
        "X-Secret: \"<redacted:secret>",
    );
    stays(&format!("Token: {P} is wrong"));
    // nothing told: the word is the value, behind a short name too
    becomes(&format!("Token: {P}"), "Token: <redacted:token>");
    becomes(&format!("Token: {P} next"), "Token: <redacted:token> next");
    becomes(
        "Second pass: /token:secret",
        "Second pass: /token:<redacted:token>",
    );
}

/// Rows of names glued to a value that begins with a placeholder.
#[test]
fn a_row_of_glued_names_takes_linear_time() {
    for form in ["|pass:", "|pw=abcd", "|password=\"b", "|token:x_", "|pw: "] {
        takes_linear_time("token=<redacted:jwt>", form, "");
        takes_linear_time("token=abcd", form, "");
    }
}

/// Every new form in one large text without line breaks, and once per line.
#[test]
fn the_new_forms_take_linear_time() {
    let forms = [
        format!("token={LONG}{LONG}\n  {LONG}{LONG}\n"),
        "Cookie: a=b; ".into(),
        "Cookie: abcdef; Set-Cookie: ".into(),
        r"net use \\s\h ".into(),
        r"net use \\s\h /a /b".into(),
        "-u -p 12 ".into(),
        "-u b -p ab1cd".into(),
        "a:b@".into(),
        "a:b@c:80".into(),
        "https://abc".into(),
        "<Password><![CDATA[".into(),
        "<a name='Password'>".into(),
        "<a name=\"Password".into(),
        "password REG_SZ ".into(),
        "Authorization: ".into(),
        "Authorization: Token a".into(),
        "Authorization: Digest a=b, ".into(),
        "Authorization=Digest a=\"b\",".into(),
        "Authorization: Digest nonce=abcd,".into(),
        "password%3D".into(),
        "password%3Dabcd".into(),
        "password is ".into(),
        "password '".into(),
        "password\t".into(),
        "pass:".into(),
        "pw:".into(),
        "pw:/a1_".into(),
        "pw:/token:".into(),
        "=<".into(),
        r"token:C:\a".into(),
        "token:System.".into(),
        "PWD=C:\\a\n".into(),
        "token:S-1-5".into(),
        "password=<".into(),
        "password=<a".into(),
        // quotes that open and never close
        "password=\"".into(),
        "password='a ".into(),
        "password=\"a b\n".into(),
        "password=\"\n".into(),
        "password=\\\"a 'b\n".into(),
        "password=@\"\na\n".into(),
        "'password=' ".into(),
        "password is \"a b\n".into(),
        "-u b -p \"a b\n".into(),
        // names with a quote that opens the next value, or may close the last
        "password=\"a token=\"b ".into(),
        "password=\")a ".into(),
        "password=\" ".into(),
        "password \")a ".into(),
        "password is \")a ".into(),
        "--password \")a ".into(),
        "net user b \"a token=\")b ".into(),
        "Authorization: Digest nonce=\")a, password=\")b, ".into(),
        "password=\"a token=\n".into(),
        "password=\"a token='b\n".into(),
        // a scheme at the end of a line
        "Bearer\n".into(),
        "Basic\nX-Content-Type-Options: ".into(),
        "Bearer\n  Bearer-Bearer-Bearer\n".into(),
        // a block below an open quote
        format!("password=\"\n{LONG}\n"),
        format!("{LONG}\npassword=\"a\n{LONG}\n{LONG}\n"),
        // quotes inside words close nothing
        "password='a'b ".into(),
        "password 'a'b ".into(),
        format!("password{}'a'b ", " ".repeat(70)),
        "--pass 'a'b ".into(),
        "-p 'a'b ".into(),
        "-u b -p 'a'b ".into(),
        "net user b 'a'b ".into(),
        "ConvertTo-SecureString 'a'b ".into(),
        "password=\"\ntoken=\")a\n".into(),
        // names glued to a value without quotes
        "token=abcd|password=\"b".into(),
        "abcd|password=\"b".into(),
        "token=abcd|pw: ".into(),
        "token=abcd|password is ".into(),
        "abcd|password=\"b\"c".into(),
        "<redacted:jwt>|token=abcd|pw:a".into(),
        "|pw=abcd".into(),
        "<redacted:jwt>|pass:".into(),
        // keys without their end
        "-----BEGIN PRIVATE KEY-----\n".into(),
        format!("-----BEGIN PRIVATE KEY-----\n{LONG}\n"),
        format!("{LONG}\n"),
    ];
    for form in &forms {
        takes_linear_time("", form, "");
    }
}

/// A name masked before is no value, whatever stands before it.
#[test]
fn placeholders_of_names_stay() {
    for ph in ["<user-1>", "<upn-12>", "<host-x01af>", "<redacted:token>"] {
        for name in ["password=", "Token: ", "--password ", "pwd is ", "-u x -p "] {
            stays(&format!("{name}{ph} next"));
        }
        stays(&format!("<Password>{ph}</Password>"));
    }
    for value in ["<user-Zk7>", "<peter-1>", "<user-1", "<host-xZk7q>"] {
        gone(&format!("{P}={value}9vQ next"), value);
    }
}

/// The text of a file keeps its lines: row numbers of the Explorer and of the
/// findings mean the original file.
#[test]
fn lines_keep_their_number() {
    let kind = "PRIVATE KEY";
    let l = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
    let text =
        format!("one\r\n-----BEGIN {kind}-----\r\n{l}\r\n{l}\r\n-----END {kind}-----\r\nsix\r\n");
    let (m, hits) = mask_text(&text);
    assert!(!m.contains("MIIE") && !m.contains("-----"), "{m}");
    assert_eq!(m.lines().nth(5), Some("six"));
    assert_eq!(m.lines().count(), text.lines().count());
    assert_eq!(hits.values().sum::<usize>(), 1);
}

/// A binary value of a registry export goes on behind a backslash.
#[test]
fn hex_values_of_a_registry_export() {
    let r = "<redacted:password>";
    for eol in ["\r\n", "\n"] {
        for kind in ["hex", "hex(1)", "hex(2)"] {
            becomes(
                &format!("\"Db{P}\"={kind}:5a,00,6b,00,\\{eol}  37,00,76,00,\\{eol}  51,00{eol}\"Id\"=dword:00000007{eol}"),
                &format!("\"Db{P}\"={r}{eol}\"Id\"=dword:00000007{eol}"),
            );
        }
    }
    // a line that holds no bytes is no part of it: the name on it stays
    for next in [
        "  apikey=",
        "  add ",
        "  ab ",
        "\"Token\"=",
        "  5a5a token=",
    ] {
        let m = gone(&format!("\"Db{P}\"=hex:5a,00,\\\r\n{next}{S}\r\n"), "5a,00");
        assert!(m.contains(&format!("\r\n{next}")), "{m}");
    }
    // a word of hex letters alone on its line is none either
    let m = gone(&format!("\"Db{P}\"=hex:5a,00,\\\r\n  add\r\nnext"), "5a,00");
    assert!(m.ends_with("\r\n  add\r\nnext"), "{m}");
    // the file was cut in the middle of a byte
    let text = format!("\"Db{P}\"=hex:5a,00,\\\r\n  37,0");
    assert_eq!(mask_secrets(&text).0, format!("\"Db{P}\"={r}"));
    // the line break in the value stays in the text of a file
    assert_eq!(mask_text(&text).0, format!("\"Db{P}\"={r}\n"));
    // no byte on the first line: a long name left no room for one
    for eol in ["\r\n", "\n"] {
        let next = format!("{eol}\"Id\"=dword:00000007{eol}");
        for kind in ["hex", "hex(2)", "HEX(7)"] {
            becomes(
                &format!("\"Db{P}\"={kind}:\\{eol}  5a,00,6b,00,\\{eol}  37,00{next}"),
                &format!("\"Db{P}\"={r}{next}"),
            );
        }
        // nothing below that is a byte
        becomes(
            &format!("\"Db{P}\"=hex:\\{next}"),
            &format!("\"Db{P}\"={r}{next}"),
        );
        // a line below that holds no bytes keeps its beginning, and the name
        // of a secret on it keeps its value masked
        let m = gone(&format!("\"Db{P}\"=hex:\\{eol}  apikey={S}{eol}next"), S);
        let want = format!("{eol}  apikey=<redacted:apikey>{eol}next");
        assert!(m.ends_with(&want), "{m}");
        let m = gone(
            &format!("\"Db{P}\"=hex:\\{eol}Description=a text{eol}"),
            "hex",
        );
        assert!(m.ends_with(&format!("{eol}Description=a text{eol}")), "{m}");
        // the last byte of a line without its comma
        becomes(
            &format!("\"Db{P}\"=hex:5a,00\\{eol}  37,00{next}"),
            &format!("\"Db{P}\"={r}{next}"),
        );
        // only a binary value goes on like this
        let m = gone(&format!("Db{P}={S}\\{eol}  5a,00{eol}next"), S);
        assert!(m.ends_with(&format!("{eol}  5a,00{eol}next")), "{m}");
    }
    stays("\"Data\"=hex:5a,00,\\\r\n  37,00\r\n");
    stays("\"Data\"=hex(2):\\\r\n  5a,00,\\\r\n  37,00\r\n");
}

// ---- quotes that are not closed on their line (norn-trace#12)

/// Opening quote without its end on the line: the value takes the line.
#[test]
fn a_quote_that_stays_open_takes_the_line() {
    let r = "<redacted:password>";
    let end = "]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">";
    for q in ["\"", "'", "\\\""] {
        for value in [
            format!("my {S} and more words"),
            format!("{S} tail 9"),
            // shorter than a value up to the first blank
            format!("ab {S} cd"),
            format!("!!! {S}"),
        ] {
            for after in ["", "\nnext line", "\r\nnext line\r\n", end] {
                becomes(
                    &format!("Db{P}: {q}{value}{after}"),
                    &format!("Db{P}: {q}{r}{after}"),
                );
            }
            becomes(
                &format!("tool --{P} {q}{value}\nnext"),
                &format!("tool --{P} {q}{r}\nnext"),
            );
        }
    }
    becomes(
        &format!("net user bob \"two {S} words\r\nnext"),
        &format!("net user bob \"{r}\r\nnext"),
    );
    becomes(
        &format!("the {P} is \"two {S} words\r\nnext"),
        &format!("the {P} is \"{r}\r\nnext"),
    );
    // a blank first: no quote before it that this one could close
    becomes(
        &format!("{P}=\" two {S} words\nnext"),
        &format!("{P}=\"{r}\nnext"),
    );
}

/// The closing quote stands on one of the next lines.
#[test]
fn a_quoted_value_over_several_lines() {
    let r = "<redacted:password>";
    let end = "]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">";
    for eol in ["\n", "\r\n"] {
        for q in ["\"", "'"] {
            for value in [
                format!("one {S}{eol}two {S}"),
                format!("{S}{eol}{S}{eol}  {S} x"),
                format!("{eol}{S}{eol}"),
                format!("{S}{eol}Zk7q=="),
                format!("{S}{eol}Note: {S}"),
            ] {
                for after in ["", " next", ";", eol, end] {
                    becomes(
                        &format!("a{eol}{P} = {q}{value}{q}{after}"),
                        &format!("a{eol}{P} = {q}{r}{q}{after}"),
                    );
                }
            }
        }
        // a here-string of PowerShell
        for q in ["\"", "'"] {
            becomes(
                &format!("${P} = @{q}{eol}say \"{S}\"{eol}{S}{eol}{q}@{eol}next"),
                &format!("${P} = @{q}{r}{q}@{eol}next"),
            );
        }
    }
    // the lines behind it keep their numbers
    let text = format!("{P}=\"a b\r\n{S}\r\nc\"\r\nfour\r\n");
    let (m, _) = mask_text(&text);
    assert_eq!(m.lines().nth(3), Some("four"), "{m}");
    assert_eq!(m.lines().count(), 4, "{m}");
}

/// Without a closing quote that belongs to the value the next lines stay.
#[test]
fn an_open_quote_leaves_the_next_lines() {
    let r = "<redacted:password>";
    let far = "words\n".repeat(12);
    let long = "words ".repeat(1_000);
    for next in [
        // opens a value of its own
        "say \"hi\" now",
        "Name=\"x\"",
        "Name=\"\"",
        "  \"id\": 7",
        // another entry of the log
        "2026-12-18 10:00:00 done\"",
        "10:00:00 done\"",
        "[12-18-2026 10:00:00.000] done\"",
        "<![LOG[done\"]LOG]!>",
        "[Section]\nMode=1\"",
        // too far away
        &format!("{far}end\""),
        &format!("{long}end\""),
    ] {
        for eol in ["\n", "\r\n"] {
            becomes(
                &format!("{P}=\"ab {S}{eol}{next}"),
                &format!("{P}=\"{r}{eol}{next}"),
            );
        }
    }
    // an apostrophe inside a word
    becomes(
        &format!("{P}='ab {S}\nit doesn't matter, the users' files"),
        &format!("{P}='{r}\nit doesn't matter, the users' files"),
    );
}

/// Ordinary text with a single apostrophe, inch sign or closing quote.
#[test]
fn a_single_quote_in_ordinary_text() {
    for text in [
        "The user's password: none, it's empty",
        "Parameter 'password:' is missing in line 14",
        "Parameter \"password=\" is missing in line 14",
        "ends with 'token='. Please try again with 2 more",
        "Property (\"password:\"), 12 characters or more",
        "monitor 27\" wide, token: none, 14\" high",
        "The user's token isn't valid12 any more",
        "Using token 'Identifier for bob, 14 days",
        "Enter the password 'now or in 14 days",
        "password=\"\r\nnext line without a quote 14",
        "'password='\r\nnext 'line' 14",
        "$password = @\"\r\nno end 14",
    ] {
        stays(text);
    }
}

// ---- a private key without its end (B1 of the review)

const L: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

/// Only lines that hold nothing but base64 belong to it.
#[test]
fn a_key_without_its_end_takes_only_its_own_lines() {
    let r = "<redacted:private-key>";
    let begin = "-----BEGIN PRIVATE KEY-----";
    for eol in ["\n", "\r\n"] {
        for next in [
            "InstallationCompletedSuccessfully after 12 s",
            "ComputerName12345678=Zk7q",
            "SubjectUserName12345=ABCDEFGHIJKLMNOPQRSTUVWX",
            "Finished",
            "IntuneManagementExtension.log",
            "2026-12-18 ok",
            // a rule of the log, no padding of base64
            "========================================",
        ] {
            let text = format!("a{eol}{begin}{eol}{L}{eol}{L}{eol}{next}{eol}b");
            let want = format!("a{eol}{r}{eol}{next}{eol}b");
            becomes(&text, &want);
        }
    }
}

/// A real key stays masked as a whole, wherever it was cut.
#[test]
fn a_key_without_its_end_is_masked_as_a_whole() {
    let r = "<redacted:private-key>";
    let begin = "-----BEGIN RSA PRIVATE KEY-----";
    let head = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n\n";
    for key in [
        format!("{begin}\n{L}\n{L}"),
        format!("{begin}\n{L}\n{L}\nQ7ab"),
        format!("{begin}\n{L}\n{L}\nQ7ab==\n"),
        format!("{begin}\r\n  {L}\r\n  {L}\r\n  Q7abZk==\r\n"),
        format!("{begin}\n{head}{L}\n{L}\n"),
        // line breaks written as `\n`, or lost
        format!("{begin}\\n{L}\\n{L}\\nQ7ab"),
        format!("{begin}\\r\\n{L}\\r\\n{L}\\r\\n"),
        format!("{begin} {L} {L}"),
        format!("{begin}{L}{L}"),
    ] {
        let m = gone(&key, "MIIE");
        for part in ["Q7ab", "BAQEF", "DEK", "BEGIN"] {
            assert!(!m.contains(part), "{part} in {m}");
        }
    }
    let end = "]LOG]!><time=\"10:00:00.000\" date=\"12-18-2026\">";
    for after in [end, "\"", "\", \"id\": 7", "</Data>"] {
        let text = format!("x {begin}\n{L}\n{L}{after}");
        assert_eq!(mask_secrets(&text).0, format!("x {r}{after}"));
        assert_eq!(mask_text(&text).0, format!("x {r}\n\n{after}"));
    }
}

// ---- review of the fixes

/// A value that begins with a token an earlier step replaced goes as a whole;
/// what is masked already stays as it is in a second pass.
#[test]
fn a_value_that_begins_with_a_replaced_token() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    let token = format!("ghp_{}", &LONG[..36]);
    let r = "<redacted:password>";
    for (text, want) in [
        (
            format!("{P}=\"{jwt} {S}\" next"),
            format!("{P}=\"{r}\" next"),
        ),
        (
            format!("{P}='{token} and {S}' next"),
            format!("{P}='{r}' next"),
        ),
        (format!("{P}=\"{jwt}+{S}\""), format!("{P}=\"{r}\"")),
        // without quotes: what is glued to the token
        (format!("{P}={jwt}+{S} next"), format!("{P}={r} next")),
        (
            format!("--{P} \"{jwt} {S}\" -q"),
            format!("--{P} \"{r}\" -q"),
        ),
        (format!("{P} is \"{jwt} {S}\""), format!("{P} is \"{r}\"")),
        (
            format!("<Password>{jwt} {S}</Password>"),
            format!("<Password>{r}</Password>"),
        ),
    ] {
        let (m, hits) = mask_secrets(&text);
        assert_eq!(m, want, "from: {text}");
        assert!(!hits.is_empty());
        assert_eq!(mask_secrets(&m).0, want, "second pass");
        assert_eq!(mask_text(&text).0, want);
    }
    // masked before, with nothing of a value left: as it is
    for text in [
        format!("{P}=\"<redacted:{P}>\" next"),
        format!("{P}=<redacted:jwt> next"),
        format!("{P}=\"<redacted:jwt>, <redacted:jwt>\""),
        format!("{P}=\"<redacted:jwt>==\""),
        format!("<Password><redacted:{P}></Password>"),
        format!("{P}=\"<redacted:pass"),
        format!("{P}=<user-1>"),
    ] {
        same(&text);
    }
}

/// A form feed in a text is a character like any other: a value in quotes
/// goes on behind it. Only between the parts of a record it ends one.
#[test]
fn a_form_feed_ends_no_quoted_value() {
    let r = "<redacted:password>";
    for (text, want) in [
        (
            format!("{P}=\"{S}\u{c}tail9 x\" next"),
            format!("{P}=\"{r}\" next"),
        ),
        (
            format!("{P}=\"\u{c}{S}\" next"),
            format!("{P}=\"{r}\" next"),
        ),
        (
            format!("net user bob \"{S}\u{c}tail9\" /add"),
            format!("net user bob \"{r}\" /add"),
        ),
    ] {
        assert_eq!(mask_secrets(&text).0, want, "from: {text:?}");
        assert_eq!(mask_text(&text).0, want);
    }
    // in a record: the same, and a part keeps a form feed of its own
    let part = |n: &str, v: &str| (n.to_string(), v.to_string());
    let parts = [
        part("", &format!("{P}=\"{S}\u{c}tail9\"")),
        part("Text", "page\u{c}"),
    ];
    let (m, _) = norn_core::secrets::mask_parts(&parts).unwrap();
    assert_eq!(m, [format!("{P}=\"{r}\""), "Text=page\u{c}".to_string()]);
}

/// A token wrapped over two lines is masked to its end, also when the field of
/// a record ends there.
#[test]
fn a_wrapped_value_at_the_end_of_a_part() {
    let part = |n: &str, v: &str| (n.to_string(), v.to_string());
    let text = format!(
        "AccessToken : {LONG}{}\n              {}",
        &LONG[..4],
        &LONG[..20]
    );
    for parts in [
        vec![part("", &text), part("Name", "b")],
        vec![part("", &text)],
    ] {
        let (m, _) = norn_core::secrets::mask_parts(&parts).unwrap();
        assert_eq!(m[0], "AccessToken : <redacted:accesstoken>\n");
        assert_eq!(m.len(), parts.len());
    }
}

/// A line of a key without its end that has text behind it (a line that was
/// cut, a note): its base64 still goes. A word does not.
#[test]
fn a_key_line_with_text_behind_it() {
    let begin = "-----BEGIN PRIVATE KEY-----";
    for behind in [" (cut)", "... [truncated]", ",", ";"] {
        let text = format!("{begin}\n{L}\n{L}{behind}\nnext");
        let m = gone(&text, "MIIE");
        assert_eq!(m, format!("<redacted:private-key>{behind}\nnext"));
    }
    // literal line breaks, the line cut off
    let m = gone(&format!("\"key\": \"{begin}\\n{L}\\n{L}#cut"), "MIIE");
    assert_eq!(m, "\"key\": \"<redacted:private-key>#cut");
    // an ordinary word of that length is no base64
    let word = "InstallationCompletedSuccessfullyAfterReboot now";
    let m = mask_secrets(&format!("{begin}\n{L}\n{word}\nnext")).0;
    assert_eq!(m, format!("<redacted:private-key>\n{word}\nnext"));
}

/// A quote with a placeholder behind it opened a value that an earlier step
/// replaced: it does not close the value of the line above, and a second pass
/// changes nothing.
#[test]
fn a_quote_before_a_replaced_value_closes_nothing() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    let r = "<redacted:password>";
    // the password by position would stay with the next line taken for its end
    let text = format!("net user bob \"{S}\ntoken = \"{jwt}\"");
    let m = gone(&text, S);
    assert_eq!(m, format!("net user bob \"{r}\ntoken = \"<redacted:jwt>\""));
    for text in [
        format!("--{P} \"{S} tail9\n--{P} \"{S}\""),
        format!("{P}=\"{S} tail9\n{P}=\"{S}\" next"),
    ] {
        let m = gone(&text, S);
        assert_eq!(mask_secrets(&m).0, m, "second pass");
        assert!(m.contains(&format!("\n--{P} \"{r}")) || m.contains(&format!("\n{P}=\"{r}")));
    }
}

/// The quote of the next value closes nothing either, also with a blank
/// between the separator and the quote.
#[test]
fn the_quote_of_the_next_value_closes_nothing() {
    let r = "<redacted:password>";
    for (sep, first) in [(": ", '!'), (" = ", '/'), ("=", '.'), (":\t", '<')] {
        for q in ['\'', '"'] {
            let text = format!("{P}{sep}{q}{S} tail9\n{P}{sep}{q}{first}{S}{q}\nnext");
            let m = gone(&text, S);
            assert_eq!(m, format!("{P}{sep}{q}{r}\n{P}{sep}{q}{r}{q}\nnext"));
        }
    }
}

/// An apostrophe earlier on the line does not make the quote of a value a
/// closing one: the value follows it at once.
#[test]
fn a_value_right_behind_its_quote_is_opened_by_it() {
    let r = "<redacted:password>";
    let m = gone(&format!("it's set: {P}='{S} tail9"), S);
    assert_eq!(m, format!("it's set: {P}='{r}"));
    let m = gone(&format!("say \"go, {P}=\"{S} tail9"), S);
    assert_eq!(m, format!("say \"go, {P}=\"{r}"));
}

/// A key that begins in one field of a record and whose END stands in a later
/// one takes nothing of the fields between them.
#[test]
fn a_key_ends_with_its_part_also_before_an_end_line() {
    let part = |n: &str, v: &str| (n.to_string(), v.to_string());
    let k = "<redacted:private-key>";
    let parts = [
        part("", &format!("-----BEGIN PRIVATE KEY-----\n{L}")),
        part("Hash", "9f86d081884c7d65"),
        part("", "-----END PRIVATE KEY-----"),
    ];
    let (m, _) = norn_core::secrets::mask_parts(&parts).unwrap();
    assert_eq!(m[..2], [format!("{k}\n"), "Hash=9f86d081884c7d65".into()]);
}

/// The closing quote is found below longer lines too, and a doubled quote on
/// one of them is part of the value.
#[test]
fn a_quoted_value_over_longer_lines() {
    let r = "<redacted:password>";
    let filling = "and a second line of the passphrase that is longer than a few words";
    for inner in [
        format!("{filling} tail9\nthe end"),
        "says \"\"tail9\"\" and then the end".to_string(),
    ] {
        let m = gone(&format!("{P}=\"{S} first\n{inner}\"\nnext"), "tail9");
        assert_eq!(m, format!("{P}=\"{r}\"\nnext"));
    }
}

/// The steps keep their order: a token is replaced as what it is before the
/// value of a name is looked at, and `name=value` before a value told in words.
#[test]
fn a_token_keeps_its_kind_inside_a_named_value() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    let m = gone(&format!("<add key=\"Db{P}\" value=\"{jwt}\" />"), part);
    assert_eq!(m, format!("<add key=\"Db{P}\" value=\"<redacted:jwt>\" />"));
    let m = gone(&format!("secret\t{P}={S}"), S);
    assert_eq!(m, "secret\t<redacted:secret><redacted:password>");
}

/// A quote behind the name of a secret and its separator opens the value of
/// that name; the value before it, whose own quote is missing, ends there. Both
/// values go, and both names stay (norn-trace#12).
#[test]
fn an_open_value_ends_before_the_next_name() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    for q in ["\"", "'", "\\\""] {
        for sep in ["=", ": ", " = ", " => ", ":\t"] {
            for after in ["", " next", "\nnext", "\r\nnext"] {
                becomes(
                    &format!("{P}={q}{S} token{sep}{q}{S}{q}{after}"),
                    &format!("{P}={q}{r} token{sep}{q}{t}{q}{after}"),
                );
            }
        }
        // one after the other, none of them closed
        becomes(
            &format!("{P}={q}{S} a token={q}{S} b pw={q}{S} c\nnext"),
            &format!("{P}={q}{r} token={q}{t} pw={q}{r}\nnext"),
        );
        // a passphrase, a switch, a value by position
        becomes(
            &format!("--{P} {q}two {S} words token={q}{S}{q} next"),
            &format!("--{P} {q}{r} token={q}{t}{q} next"),
        );
        becomes(
            &format!("net user bob {q}{S} token={q}{S}{q} next"),
            &format!("net user bob {q}{r} token={q}{t}{q} next"),
        );
        becomes(
            &format!("the {P} is {q}{S} token={q}{S}{q} next"),
            &format!("the {P} is {q}{r} token={q}{t}{q} next"),
        );
    }
    // the name glued to the value: it cannot be told where the value ends
    becomes(
        &format!("{P}=\"{S}Db{P}=\"{S}\" next"),
        &format!("{P}=\"{r}{P}=\"{r}\" next"),
    );
    // a name without a separator: a switch, also glued to the value; words
    becomes(
        &format!("--{P} \"{S} --{P} \"{S} x\" next"),
        &format!("--{P} \"{r} --{P} \"{r}\" next"),
    );
    becomes(
        &format!("--{P} \"{S}--{P} \"{S} x\" next"),
        &format!("--{P} \"{r}{P} \"{r}\" next"),
    );
    becomes(
        &format!("the {P} is \"{S}, the token is \"{S}\" next"),
        &format!("the {P} is \"{r} token is \"{t}\" next"),
    );
    // cut off by the name, three characters are a value too
    becomes(
        &format!("{P}=\"ab1 token=\"{S}\" next"),
        &format!("{P}=\"{r} token=\"{t}\" next"),
    );
    // a name that is none opens nothing: the quote closes
    becomes(
        &format!("{P}=\"{S} PublicKeyToken=\"31bf3856ad364e35\" next"),
        &format!("{P}=\"{r}\"31bf3856ad364e35\" next"),
    );
    // a parameter of a header
    let nonce = &LONG[..20];
    becomes(
        &format!("{A}: Digest nonce=\"{nonce} {P}=\"{S}\" next"),
        &format!("{A}: Digest nonce=\"<redacted:auth-header> {P}=\"{r}\" next"),
    );
}

/// The next name stands at the end of the line and its value below, or its
/// value goes on below: the open value takes the line only up to that name.
#[test]
fn an_open_value_leaves_the_name_of_the_value_below() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    for eol in ["\n", "\r\n"] {
        for q in ["\"", "'"] {
            for sep in ["=", ":", ": ", " = "] {
                becomes(
                    &format!("{P}={q}{S} tail token{sep}{eol}{S}{eol}next"),
                    &format!("{P}={q}{r} token{sep}{eol}{t}{eol}next"),
                );
            }
            let other = if q == "'" { '"' } else { '\'' };
            becomes(
                &format!("{P}={q}{S} token={other}{S}{eol}{S}{other}{eol}next"),
                &format!("{P}={q}{r} token={other}{t}{other}{eol}next"),
            );
            becomes(
                &format!("{P}={q}{S} token=@{other}{eol}{S}{eol}{other}@{eol}next"),
                &format!("{P}={q}{r} token=@{other}{t}{other}@{eol}next"),
            );
            // nothing below that belongs to the name: the line goes
            for below in ["", "Name=x", "2026-12-18 10:00:00 done"] {
                becomes(
                    &format!("{P}={q}{S} tail token:{eol}{below}"),
                    &format!("{P}={q}{r}{eol}{below}"),
                );
            }
        }
    }
}

/// A quote behind a bare name: when a later value on the line was replaced with
/// the closing quote in it, all of the text up to it is looked at.
#[test]
fn a_bare_name_with_a_masked_value_further_on() {
    let r = "<redacted:password>";
    let text = format!("tool.exe:{P} \"two {S}; token='x{S} y\", next");
    let m = gone(&text, S);
    assert_eq!(m, format!("tool.exe:{P} \"{r}"));
    assert_eq!(mask_secrets(&m).0, m);
    // no such value: the first word tells
    same("Enter the password 'now or in 14 days");
}

/// Another kind of quote on the same line: the open value takes all of it.
#[test]
fn an_open_value_takes_names_with_another_quote() {
    let r = "<redacted:password>";
    for (q, other) in [("\"", "'"), ("'", "\""), ("\"", "\\\"")] {
        becomes(
            &format!("{P}={q}{S} token={other}{S}{other} tail9\nnext"),
            &format!("{P}={q}{r}\nnext"),
        );
        // closed: the name is text of the value
        becomes(
            &format!("{P}={q}{S} token={other}{S}{other} tail9{q} next"),
            &format!("{P}={q}{r}{q} next"),
        );
    }
}

/// The value of the next line may begin with a mark that could follow a closing
/// quote as well: a name at the start of a line is no end of the value above.
#[test]
fn a_name_at_the_start_of_the_next_line_stays() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    for eol in ["\n", "\r\n"] {
        for first in [")", ";", ",", "]", "}"] {
            becomes(
                &format!("{P}=\"{S} tail{eol}token=\"{first}{S}{eol}next"),
                &format!("{P}=\"{r}{eol}token=\"{t}{eol}next"),
            );
        }
        // the name above, its quote below
        gone(&format!("{P}=\"{S} token={eol}\")x{eol}next"), S);
    }
}

/// A closing quote stays one, whatever the value ends with.
#[test]
fn a_value_that_ends_like_a_name_is_closed() {
    let r = "<redacted:password>";
    for value in [
        // padding of base64
        "Zk7qvQ2pLmxT0w==".to_string(),
        "Zk7qvQ2pLmxT0w=".to_string(),
        format!("{S}:"),
        // names that are none, and a part of a word
        format!("{S} PublicKeyToken="),
        format!("{S} bypass="),
        format!("{S} Name="),
        // the name of a secret as the last word
        format!("{S}secret="),
        format!("{S} my secret:"),
        // a doubled quote is one inside the value
        format!("{S} token=\"\"{S}\"\" tail9"),
    ] {
        for after in ["", " next", ", next", "; next", "/>", "\nnext", "\r\nnext"] {
            becomes(
                &format!("{P}=\"{value}\"{after}"),
                &format!("{P}=\"{r}\"{after}"),
            );
        }
    }
    // the same on a line below
    becomes(
        &format!("{P}=\"{S}\n{S} my secret=\" next"),
        &format!("{P}=\"{r}\" next"),
    );
}

/// A blank behind the quote: it may open a value or close one, both go.
#[test]
fn a_name_before_a_quote_and_a_blank() {
    let r = "<redacted:password>";
    becomes(
        &format!("{P}=\"{S} token=\" {S}\" next"),
        &format!("{P}=\"{r}\" next"),
    );
    becomes(
        &format!("net user bob \"{S} token=\" {S}\" next"),
        &format!("net user bob \"{r}\" next"),
    );
    becomes(
        &format!("{P}=\"{S} token=\"\n{S}\"\nnext"),
        &format!("{P}=\"{r}\"\nnext"),
    );
    becomes(
        &format!("{P}=\"{S}\n{S} token=\" {S}\"\nnext"),
        &format!("{P}=\"{r}\"\nnext"),
    );
}

/// A password by position behind a quote that is closed on a later line, with
/// text behind it that ends no command: the line of the password goes, as when
/// the quote stays open.
#[test]
fn a_password_by_position_with_a_quote_further_down() {
    let r = "<redacted:password>";
    for eol in ["\n", "\r\n"] {
        for (command, below) in [
            ("net user bob", "    more words\" and text"),
            ("net user bob", "say \"hello\" and \"bye\" there"),
            ("net use z: \\\\host\\share", "  more\" for it"),
        ] {
            becomes(
                &format!("{command} \"{S}{eol}{below}{eol}next"),
                &format!("{command} \"{r}{eol}{below}{eol}next"),
            );
            becomes(
                &format!("{command} \"two {S} words{eol}{below}{eol}next"),
                &format!("{command} \"{r}{eol}{below}{eol}next"),
            );
        }
        // the end of a command behind the quote further down: all of it
        let m = gone(&format!("net user bob \"{S}{eol}tail9\" /add{eol}next"), S);
        assert!(
            !m.contains("tail9") && m.ends_with(&format!("\" /add{eol}next")),
            "{m}"
        );
    }
    // the name of another secret on that line stays: its value is told by it
    let other = "Qr8#xT2pLm";
    for (name, value) in [
        // the value of the name stands on the next line
        (" pwd=", format!("\n{other}\" and text")),
        (" pass: ", format!("\n{other}\" and text")),
        // or behind it
        (&*format!(" --{P} "), format!("{other}\nmore\" and text")),
        (" -u bob -p '", format!("{other}'\nmore\" and text")),
        (" token is ", format!("'{other}'\nmore\" and text")),
    ] {
        let text = format!("net user bob \"two {S} words{name}{value}\nnext");
        let m = gone(&text, S);
        assert!(!m.contains(other), "{m}");
        assert!(m.starts_with(&format!("net user bob \"{r}{name}")), "{m}");
        assert!(m.ends_with("\" and text\nnext"), "{m}");
        assert_eq!(mask_secrets(&m).0, m);
    }
    // closed on its own line, text behind it: a sentence, as before
    same("net user bob \"guest\" was not found");
}

/// Places of the change for #12 that no other test reads.
#[test]
fn quotes_behind_a_name_at_their_limits() {
    let r = "<redacted:password>";
    let other = "Qr8#xT2pLm";
    // a bare name at the end of a value, and a blank behind the quote: closed
    becomes(
        &format!("{P}=\"{S} the token \" and \"more\" text"),
        &format!("{P}=\"{r}\" and \"more\" text"),
    );
    // of several names on the line of an open value the last one stays
    becomes(
        &format!("{P}=\"{S} token=abcd pwd=\n{other}\nnext"),
        &format!("{P}=\"{r} pwd=\n{r}\nnext"),
    );
    // a quote behind a name further down ends the value when a new entry
    // begins behind it, or no other quote follows within the lines searched
    for below in [
        "10:00:01 next",
        "[Section]\nnext",
        "a\nb\nc\nd\ne\nf\ng\nh\ni",
    ] {
        becomes(
            &format!("{P}=\"{S}\ntail9 {S} token=\"\n{below}"),
            &format!("{P}=\"{r}\"\n{below}"),
        );
    }
    // a parameter of a Digest header that ends like a name
    becomes(
        &format!("{A}: Digest response=\"two {S} sig=\""),
        &format!("{A}: Digest response=\"<redacted:auth-header>\""),
    );
    // a sentence stays one when the word in quotes ends like a name
    same("net user bob \"the token:\" was not found");
}

/// An element whose end stands in a later field of a record: the fields between
/// keep their names, and no value shows that went with the element before.
#[test]
fn an_element_over_several_fields_keeps_their_names() {
    let part = |n: &str, v: &str| (n.to_string(), v.to_string());
    let mask = |parts: &[(String, String)]| norn_core::secrets::mask_parts(parts).unwrap().0;
    let r = "<redacted:password>";
    let m = mask(&[
        part("Xml", &format!("<{P}>{S}")),
        part("Hash", "9f86d081"),
        part("", S),
        part("User", &format!("bob</{P}> x")),
        part("Id", "7"),
    ]);
    let want = ["Hash=", "", "User=", "Id=7"];
    assert_eq!(m[0], format!("Xml=<{P}>{r}"));
    for (m, want) in m[1..].iter().zip(want) {
        assert!(m.starts_with(want) && !m.contains(S), "{m}");
    }
    assert_eq!(m[1], format!("Hash={r}"));
    assert_eq!(m[3], format!("User={r}</{P}> x"));
    // a scheme at the end of a field
    let m = mask(&[part("", "Bearer"), part("Data1", &LONG[..20])]);
    assert_eq!(m, ["Bearer", "Data1=<redacted:auth-header>"]);
    // the name holds a secret itself: it does not come back
    let m = mask(&[
        part("", &format!("<{P}>")),
        part(&format!("{P}={S}"), "x</"),
    ]);
    assert!(!m.concat().contains(S), "{m:?}");
}

/// What is glued to a replaced token may hold the name of the next secret:
/// that name stays, and its value goes (found by comparing with 24b952d).
#[test]
fn a_name_glued_to_a_replaced_token() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    let r = "<redacted:password>";
    for (text, want) in [
        (
            format!("token={jwt}|{P}=\"two {S}\" next"),
            format!("token=<redacted:jwt>|{P}=\"{r}\" next"),
        ),
        (
            format!("token={jwt}/{P}: '{S} x' next"),
            format!("token=<redacted:jwt>/{P}: '{r}' next"),
        ),
        (
            format!("token={jwt}+Zk7|{P}=\"two {S}\" next"),
            format!("token=<redacted:token>{P}=\"{r}\" next"),
        ),
        (
            format!("token={jwt}|{P} is \"{S} x\" next"),
            format!("token=<redacted:jwt>|{P} is \"{r}\" next"),
        ),
        // a look-alike before the name: the name behind it still counts
        (
            format!("token={jwt}|bypass=x|{P}=\"two {S}\" next"),
            format!("token=<redacted:token>{P}=\"{r}\" next"),
        ),
    ] {
        becomes(&text, &want);
    }
    // told in words behind a quote that stays open: judged with what is glued to
    // the token, and all of the line goes
    for told in ["passphrase '", "the password is \""] {
        becomes(
            &format!("{told}{jwt}|pw=ab1 two {S}\nnext"),
            &format!("{told}{r}\nnext"),
        );
    }
    // look-alikes are part of the value
    becomes(
        &format!("token={jwt}+Zk7|bypass=x next"),
        "token=<redacted:token> next",
    );
}

/// The same behind a first value that no earlier step replaces (#52): it ends
/// before the name, so that the value of that name goes as a whole.
#[test]
fn a_name_glued_to_a_value_without_quotes() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    let token = &LONG[..20];
    for mark in ["|", "/", "#", "+"] {
        for (glued, want) in [
            (format!("{P}=\"two {S}\""), format!("{P}=\"{r}\"")),
            (format!("{P}: '{S} x'"), format!("{P}: '{r}'")),
            (format!("{P} = \"{S} x\""), format!("{P} = \"{r}\"")),
            (format!("{P}: {S}"), format!("{P}: {r}")),
            (format!("{P} is \"{S} x\""), format!("{P} is \"{r}\"")),
            (format!("{P}=\"{S}\""), format!("{P}=\"{r}\"")),
            // a look-alike before the name: the name behind it still counts
            (format!("bypass=x|{P}=\"two {S}\""), format!("{P}=\"{r}\"")),
        ] {
            becomes(
                &format!("token={token}{mark}{glued} next"),
                &format!("token={t}{want} next"),
            );
        }
    }
    // a longer name: what stands before its last word goes with the value
    becomes(
        &format!("token={token}|Db_{P}=\"two {S}\" next"),
        &format!("token={t}{P}=\"{r}\" next"),
    );
    // three in a row, and a first value too short to be one by itself
    becomes(
        &format!("token={token}|pw=\"a {S}\"|{P}=\"two {S}\" next"),
        &format!("token={t}pw=\"{r}\"|{P}=\"{r}\" next"),
    );
    becomes(
        &format!("token=a1|{P}: \"two {S}\" next"),
        &format!("token={t}{P}: \"{r}\" next"),
    );
    // on a command line
    becomes(
        &format!("net user bob {S}|token:\n{token}"),
        &format!("net user bob {r}token:\n{t}"),
    );
    becomes(
        &format!("tool --{P} {S}|token=\"two {token}\" -q"),
        &format!("tool --{P} {r}token=\"{t}\" -q"),
    );
}

/// A value that only contains such a word stays whole.
#[test]
fn a_value_with_a_name_in_it_stays_whole() {
    let part = &LONG[..12];
    for v in [
        // a key in base64
        format!("{part}/token=="),
        format!("{part}+{P}{part}="),
        format!("{part}/{P}/{part}"),
        // a path, a query string
        format!("/run/secrets/db_{P}:{part}"),
        format!("/cb?{P}={part}"),
        format!("{part}|{P}={part}"),
        // look-alikes, and a name whose value is none
        format!("{part}|bypass=x"),
        format!("{part}|compass=\"x"),
        format!("{part}#{P}=true"),
        format!("{part}#My{P}"),
    ] {
        becomes(&format!("token={v} next"), "token=<redacted:token> next");
    }
    // the end of a sentence, no name
    becomes(
        &format!("{P}=MySecret: \"some text\""),
        &format!("{P}=<redacted:{P}> \"some text\""),
    );
    // text behind the quotes of the inner value is part of the first one
    gone(&format!("token={part}|{P}=\"ab12\"{S} next"), S);
    // ordinary lines with marks between their fields
    for text in [
        "result=0x0|user=bob|state=ok|pass: 12",
        "Token acquired|user=bob|app=\"Contoso Portal\"",
        "bypass=a|compass=\"north west\"|user=bob|token=none",
    ] {
        stays(text);
    }
    becomes(
        &format!("a=1|token={part} |user=\"bob b\"|state=ok"),
        "a=1|token=<redacted:token> |user=\"bob b\"|state=ok",
    );
}

/// A name glued to a replaced token stays only when its value is masked: else
/// both go with the token (#52).
#[test]
fn a_glued_name_whose_value_would_stay() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    for glued in [
        "|pw:ab1",
        "|pass:ab12",
        "|pw:/a/b1",
        "|password=true",
        "|password=ab1",
        "/token:none",
    ] {
        becomes(
            &format!("token={jwt}{glued} next"),
            "token=<redacted:token> next",
        );
    }
    // a quote inside a word closes nothing: the value takes its line
    becomes(
        &format!("token={jwt}|{P}=\"ab12\"tail9 next"),
        &format!("token=<redacted:jwt>|{P}=\"<redacted:{P}>"),
    );
    // a switch behind it keeps its name
    becomes(
        &format!("--token {jwt},--{P} {S}"),
        &format!("--token <redacted:jwt>,--{P} <redacted:{P}>"),
    );
    // the value of the second name is masked, the one of the first is not
    becomes(
        &format!("token={jwt}|pw:ab1|{P}=\"two {S}\" next"),
        &format!("token=<redacted:token>{P}=\"<redacted:{P}>\" next"),
    );
}

/// The value of the glued name stands behind a blank and a quote that stays
/// open: a value replaced further on the line makes it a secret, so the name
/// has to be there still (#64).
#[test]
fn a_glued_name_with_an_open_value_behind_a_blank() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    let r = format!("<redacted:{P}>");
    for (token, left) in [
        (jwt.as_str(), "<redacted:jwt>|"),
        ("<redacted:jwt>", "<redacted:jwt>|"),
        (&LONG[..20], "<redacted:token>"),
    ] {
        for open in [" \"", " '", "\t\""] {
            becomes(
                &format!("token={token}|{P}{open}two words here, token={LONG} end\nnext"),
                &format!("token={left}{P}{open}{r}\nnext"),
            );
        }
    }
    // closed, and no secret by its look: as before
    becomes(
        &format!("token={jwt}|{P} \"north west\" end"),
        "token=<redacted:token> \"north west\" end",
    );
}

/// A value told in words behind a quote that stays open, a URL behind it and a
/// value on the same line that an earlier step replaced: the first word tells
/// what it is, the address behind it does not make it ordinary text.
#[test]
fn an_open_value_told_in_words_before_an_address() {
    for told in ["the password is \"", "the password is '", "x&-secret \""] {
        let text = format!("{told}{S}, see https://example.invalid/a?x=1&sig={LONG}&z=2\nnext");
        let m = gone(&text, S);
        assert!(m.ends_with("\nnext"), "{m}");
        assert_eq!(mask_secrets(&m).0, m);
    }
    // the first word begins with a replaced token: all that is glued to it
    // counts, the name of another secret too
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    for told in ["the password is \"", "the password is '"] {
        let text = format!("{told}{jwt}|pw=ab1 two {S}, see https://example.invalid/a\nnext");
        let m = gone(&text, S);
        assert!(m.ends_with("\nnext"), "{m}");
    }
    // no secret by its look: the sentence stays, as without the address
    let m = mask_secrets(&format!(
        "Enter the password 'now, see https://example.invalid/a?sig={LONG}&z=2"
    ));
    assert!(
        m.0.starts_with("Enter the password 'now, see https://"),
        "{}",
        m.0
    );
    // closed, the text in quotes is judged as a whole: a sentence
    same("the token 'page2024 of https://example.invalid/a' is no secret");
}

/// An open quote that ends before the name of the next secret leaves this name
/// whole, with its quote or its switch. Else the value behind it is not found.
#[test]
fn the_name_behind_an_open_quote_stays_whole() {
    for (text, want) in [
        (
            "net user bob \"Zk7q#aa /add tool.exe --DbPassword \"Zk8q#bb cc dd\" /quiet",
            "net user bob \"<redacted:password> --DbPassword \"<redacted:password>\" /quiet",
        ),
        (
            "client_secret=\"Zk6q#aa\ntool.exe --pwd 'Zk7q#bb /quiet | {\"pwd\": \"Zk8q#cc\n  Zk9q\", \"id\": 2}",
            "client_secret=\"<redacted:clientsecret>\ntool.exe --pwd '<redacted:password>\"pwd\": \"<redacted:password>\", \"id\": 2}",
        ),
        (
            "apikey:\"Zk6q#aa, net user bob 'Zk7q#bb /add | {\"DbPassword\": \"Zk8q#cc\n  Zk9q\", \"id\": 3}",
            "apikey:\"<redacted:apikey>\"DbPassword\": \"<redacted:password>\", \"id\": 3}",
        ),
    ] {
        let (out, _) = mask_secrets(text);
        assert_eq!(out, want);
    }
    // three characters before a name in quotes are a value too
    let (out, _) = mask_secrets("pwd='ab1 \"DbPassword\": \"Zk8q#cc\n  Zk9q\", \"id\": 3}");
    let r = "<redacted:password>";
    assert_eq!(
        out,
        format!("pwd='{r} \"DbPassword\": \"{r}\", \"id\": 3}}")
    );
    // the quote of that name may be escaped: the name stays whole as well
    let (out, _) =
        mask_secrets("pwd='ab1 \\\"DbPassword\\\": \\\"Zk8q#cc\n  Zk9q\\\", \\\"id\\\": 3}");
    assert_eq!(
        out,
        format!("pwd='{r} \\\"DbPassword\\\": \\\"{r}\\\", \\\"id\\\": 3}}")
    );
    // what is glued to a name without a quote of its own belongs to the value
    // and so does a quote in the middle of it
    for glued in ["Zk7qpwd: ", "\"Zkabpwd\": "] {
        let (out, _) = mask_secrets(&format!("--pwd 'Zk7q#bb{glued}\"Zk8q#cc\n  Zk9q\""));
        assert!(!out.contains("Zk"), "{out}");
    }
}

/// An open value takes its line, with the name of another value on it. When
/// that value went on in the next lines, they go as well: nothing tells them
/// from the value any more.
#[test]
fn an_open_value_takes_the_wrapped_lines_of_a_value_on_its_line() {
    let r = "<redacted:password>";
    for end in ["\n", "\r\n"] {
        let text = format!(
            "{P}=\"{S} and AccessToken : {LONG}{LONG}{end}    {LONG}{LONG}{end}    {LONG}8{end}next"
        );
        becomes(&text, &format!("{P}=\"{r}{end}next"));
    }
    // a short line was not wrapped, an ordinary word below it stays
    becomes(
        &format!("{P}=\"{S} and more\n    indented\nnext"),
        &format!("{P}=\"{r}\n    indented\nnext"),
    );
}

/// An open value told in words that ends before the name of the next secret is
/// judged with its whole line: the part before that name may be short.
#[test]
fn an_open_value_told_in_words_before_a_name() {
    becomes(
        &format!("the {P} is \"ab cd9# token:\n  {S}\nnext"),
        "the password is \"<redacted:password> token:\n  <redacted:token>\nnext",
    );
}

/// A value behind an open quote is judged by what follows on its line. When
/// that is a value which a later step replaces, the first one is judged again:
/// a second pass finds nothing more.
#[test]
fn an_open_value_is_judged_again_after_a_later_one() {
    let r = "<redacted:password>";
    for command in ["net user bob ", "net use z: \\\\host\\share "] {
        becomes(
            &format!("{command}'{S} and more /pass:\"{S}\nnext"),
            &format!("{command}'{r}\nnext"),
        );
    }
    // told in words, and a value by position behind it
    becomes(
        &format!("net use z: \\\\host\\share '{S}, x /pass:\"{S}\", y"),
        &format!("net use z: \\\\host\\share '{r}"),
    );
    // only told in words: one pass was not enough for these
    becomes(
        &format!("x#sig \"two {S} words; {P} is '{S}\nnext"),
        "x#sig \"<redacted:sig>\nnext",
    );
    becomes(
        &format!("the {P} was 'two {S}, the {P} was \"{S}\nnext"),
        &format!("the {P} was '{r}\nnext"),
    );
    // ordinary text behind such a quote stays
    same("net user alice \"failed: no such user\" was logged");
}

#[test]
fn values_that_are_judged_again_take_linear_time() {
    takes_linear_time("", &format!("net user b '{S} /pass:\"{S} "), "");
    takes_linear_time("", &format!("net user b '{S} /pass:\"{S}\n"), "");
    takes_linear_time("", &format!("the {P} is \"{S} net user b '{S} "), "");
}

// ---- #105: changes of a property in a verbose installer log

/// The three sentences of the installer, for a property and its value(s).
fn property_changes(name: &str, v: &str) -> [String; 3] {
    let at = "MSI (s) (5C:44) [10:00:00:123]: PROPERTY CHANGE:";
    [
        format!("{at} Adding {name} property. Its value is '{v}'."),
        format!(
            "{at} Modifying {name} property. Its current value is '{v}'. Its new value: '{v}'."
        ),
        format!("{at} Deleting {name} property. Its current value is '{v}'."),
    ]
}

#[test]
fn a_changed_property_named_like_a_secret() {
    let r = "<redacted:password>";
    for name in [
        "PASSWORD",
        "DBPASSWORD",
        "Sql_Pwd",
        "SERVICE_PASSWORD2",
        "PW",
    ] {
        // also a value that holds quotes, blanks or the end of the sentence
        for v in [
            S.to_string(),
            format!("{S} it's"),
            format!("a'. {S}"),
            format!("'{S}'"),
        ] {
            for (text, expected) in property_changes(name, &v)
                .iter()
                .zip(property_changes(name, r))
            {
                for end in ["", "\r\nMSI (s) (5C:44): it's 'done'.", "\nnext"] {
                    becomes(&format!("{text}{end}"), &format!("{expected}{end}"));
                }
            }
        }
    }
    let [m, ..] = property_changes("CLIENT_SECRET", S);
    assert!(gone(&m, S).ends_with("'<redacted:clientsecret>'."));
}

/// Several of them in one line, as in JSON or in a CMTrace record.
#[test]
fn changed_properties_on_one_line() {
    let all = |v: &str| property_changes("PASSWORD", v).join("\\r\\n") + "\\r\\nit's 'done'.";
    becomes(&all(S), &all("<redacted:password>"));
    let mixed = |v: &str| {
        let [a, ..] = property_changes("PASSWORD", v);
        let [_, b, _] = property_changes("INSTALLDIR", "C:\\Program Files\\Tool");
        format!("<![LOG[{a} {b}]LOG]!><time=\"10:00:00.000\" date=\"12-20-2026\">\nit's 'on'.")
    };
    becomes(&mixed(S), &mixed("<redacted:password>"));
}

#[test]
fn a_changed_property_over_several_lines_or_cut_off() {
    let r = "<redacted:password>";
    let text = format!("one\r\n{S}\r\nthree");
    for (t, e) in property_changes("PASSWORD", &text)
        .iter()
        .zip(property_changes("PASSWORD", r))
    {
        becomes(&format!("{t}\r\nnext 'x'."), &format!("{e}\r\nnext 'x'."));
    }
    // never closed: the line, not the entries behind it
    let [t, ..] = property_changes("PASSWORD", S);
    let cut = &t[..t.len() - 2];
    let kept = cut.replace(S, r);
    for next in [
        "",
        "\r\nMSI (s) (5C:44): 'x'.",
        "\n2026-12-20 10:00:00 'x'.",
        "\nProperty(S): A = 'x'.",
    ] {
        becomes(&format!("{cut}{next}"), &format!("{kept}{next}"));
    }
    becomes(&format!("{cut}'"), &format!("{kept}'"));
}

#[test]
fn other_properties_and_hidden_values_stay() {
    for name in ["INSTALLDIR", "BYPASS", "PublicKeyToken", "PASSWORDPOLICY"] {
        property_changes(name, "C:\\Tool\\it's")
            .iter()
            .for_each(|t| same(t));
    }
    for v in [
        "**********",
        "",
        "none",
        "<redacted:password>",
        "<redacted:token>",
    ] {
        property_changes("PASSWORD", v).iter().for_each(|t| same(t));
    }
    same("the password property. Its value is not logged");
}

#[test]
fn changed_properties_take_linear_time() {
    let [a, b, c] = property_changes("PASSWORD", S);
    let open = a.trim_end_matches("'.");
    for form in [
        &a,
        &format!("{b} "),
        &format!("{c}\n"),
        open,
        &format!("{open}\n"),
    ] {
        takes_linear_time("", form, "");
    }
    takes_linear_time(open, "'. Its new value: '", "");
    takes_linear_time(open, "x\n", "");
    takes_linear_time("", " property. Its value is '", "");
}

// ---- #106: names of properties with the id of a merge module

/// Made up, in the form of the Windows Installer: a GUID with underscores.
const MODULE: &str = "1A2B3C4D_0001_4AAA_8BBB_0123456789AB";

/// The value goes in every place such a name is written.
#[test]
fn a_property_with_the_id_of_a_merge_module() {
    for (name, kind) in [
        ("PASSWORD", "password"),
        ("SERVICE_PASSWORD2", "password"),
        ("DbPwd", "password"),
        ("PW", "password"),
        ("CLIENT_SECRET", "clientsecret"),
        (
            "A_LONG_NAME_OF_A_SERVICE_ACCOUNT_AND_ITS_PASSWORD",
            "password",
        ),
    ] {
        for id in [MODULE.to_string(), MODULE.to_lowercase()] {
            let name = format!("{name}.{id}");
            let r = format!("<redacted:{kind}>");
            let lines = |v: &str| {
                let mut all = property_changes(&name, v).to_vec();
                all.push(format!("Property(S): {name} = {v}"));
                all.push(format!("msiexec /i x.msi {name}={v} /qn"));
                all.push(format!("msiexec /i x.msi {name}=\"{v}\" /qn"));
                all.push(format!("{{\"{name}\": \"{v}\", \"n\": 1}}"));
                all
            };
            for (text, want) in lines(S).iter().zip(lines(&r)) {
                becomes(text, &want);
            }
            let two = format!("msiexec {name}=\"{S} and more\" /qn");
            becomes(&two, &format!("msiexec {name}=\"{r}\" /qn"));
        }
    }
    // names of more than one letter case and the forms without `name=value`
    let name = format!("DbPassword.{MODULE}");
    let r = "<redacted:password>";
    for form in [
        format!("    {name}    REG_SZ    @"),
        format!("<add key=\"{name}\" value=\"@\"/>"),
        format!("<Data Name='{name}'>@</Data>"),
        format!("the {name} is '@' now"),
    ] {
        becomes(&form.replace('@', S), &form.replace('@', r));
    }
    let field = |n: &str| mask_field(n, S);
    assert_eq!(field(&name).as_deref(), Some(r));
    assert_eq!(field(&format!("INSTALLDIR.{MODULE}")), None);
}

/// Next to other values such a name counts like the same one without the id.
#[test]
fn a_name_with_the_id_of_a_merge_module_next_to_other_values() {
    let id = format!(".{MODULE}");
    for name in ["PASSWORD", "DB_PASSWORD", "Token", "PW"] {
        for form in [
            "pwd=\"@\" §=\"@\" /qn",
            "§=\"@\" pwd=\"@\" /qn",
            "§=@ pwd=@ /qn",
            "§=\"@ §=\"@\" /qn",
            "{\"a_pwd\": \"@\", \"§\": \"@\"}",
            "{\"§\": \"@\", \"a_pwd\": \"@\"}",
            "§=\n  @\nnext",
            "net user bob \"@\" /add; §='@'",
            "§=**********",
            "§=",
        ] {
            let text = form.replace('@', S);
            let (with, _) = mask_secrets(&text.replace('§', &format!("{name}{id}")));
            let (without, _) = mask_secrets(&text.replace('§', name));
            assert!(!with.contains(S), "{with}");
            assert_eq!(with.replace(&id, ""), without, "{name}: {form}");
        }
    }
}

/// A word behind the dot is no id: the name says something about the secret.
#[test]
fn a_name_with_a_word_behind_a_dot_stays() {
    for name in [
        "password.length",
        "token.type",
        "password.txt",
        "token.lifetime_in_minutes_2026",
        "secret.version2",
    ] {
        stays(&format!("{name}=Zk7vQ2pLm"));
        stays(&format!("{name}: \"Zk7vQ2pLm\""));
        stays(&format!("Property(S): {name} = Zk7vQ2pLm"));
        property_changes(name, S).iter().for_each(|t| same(t));
        assert_eq!(mask_field(name, S), None);
    }
    for name in ["INSTALLDIR", "BYPASS", "PublicKeyToken", "PASSWORDPOLICY"] {
        let name = format!("{name}.{MODULE}");
        stays(&format!("{name}=Zk7vQ2pLm"));
        property_changes(&name, S).iter().for_each(|t| same(t));
    }
    stays(&format!("Copying file password.txt.{MODULE}, 12 bytes"));
}

#[test]
fn names_with_the_id_of_a_merge_module_take_linear_time() {
    let name = format!("PASSWORD.{MODULE}");
    for form in [
        format!("{name} "),
        format!("{name}="),
        format!("{name}=\""),
        "PASSWORD.1A2B3C4D_0001_".to_string(),
    ] {
        takes_linear_time("", &form, "");
    }
}

// ---- #107: a password by position with an open quote before a field in quotes

/// A password by position that is never closed ends at the quote of a field
/// behind it: it goes up to the name of that field, which stays with its value.
#[test]
fn an_open_value_by_position_ends_before_a_field() {
    let r = "<redacted:password>";
    for command in [
        "net use z: \\\\host\\share ",
        "net use \\\\host\\share ",
        "net user bob ",
    ] {
        for field in [
            "status=\"5\"",
            "status = \"5\" and more",
            "exit-code: \"-5\"",
            "PublicKeyToken=\"b77a5c561934e089\"",
            "/add status=\"5\"",
            "result=\"it's done\", id=\"7\"",
        ] {
            for v in [S.to_string(), format!("{S} it's"), format!("{S} and more")] {
                let name = field.trim_start_matches("/add ");
                becomes(
                    &format!("{command}\"{v} {field}"),
                    &format!("{command}\"{r} {name}"),
                );
            }
        }
        let single = format!("{command}'{S} status='5' x");
        becomes(&single, &format!("{command}'{r} status='5' x"));
        let json = format!("{command}\"{S} {{\"id\": 5}}");
        becomes(&json, &format!("{command}\"{r}\"id\": 5}}"));
        // glued to it: no telling where the name begins
        for v in [format!("{S}="), format!("{S}status="), format!("{S} a#b: ")] {
            let glued = format!("{command}\"{v}\"5\" and more");
            becomes(&glued, &format!("{command}\"{r}\"5\" and more"));
        }
        // glued to a value that was replaced: what is left is that name
        for name in ["status=", "exit-code: ", "Status.Code ="] {
            same(&format!("{command}\"{r}{name}\"5\""));
        }
        // not only a name: it may be the rest of the value
        for rest in [S, "Zk9q", "#status"] {
            let glued = format!("{command}\"{r}{rest}=\"5\"");
            becomes(&glued, &format!("{command}\"{r}\"5\""));
        }
        // behind any other placeholder it may be the rest of a password, even
        // when it is made of letters only
        for other in ["<user-3>", "<redacted:token>"] {
            for rest in ["status", "2026"] {
                let glued = format!("{command}\"{other}{rest}=\"5\" and more");
                becomes(&glued, &format!("{command}\"{r}\"5\" and more"));
            }
        }
        // a secret of its own behind that field
        let two = format!("{command}\"{S} status=\"5\" pwd=\"{S}\"");
        becomes(&two, &format!("{command}\"{r} status=\"5\" pwd=\"{r}\""));
    }
}

/// The name of a field glued to a password that is replaced already is no part
/// of it: it stays (#114). Whatever else stands there still goes.
#[test]
fn the_name_of_a_field_glued_to_a_replaced_password_stays() {
    let r = "<redacted:password>";
    for command in ["net use z: \\\\host\\share ", "net user bob "] {
        for field in [
            "status=\"5\"",
            "exit-code: \"-5\" and more",
            "a.b_c = \"5\"",
        ] {
            same(&format!("{command}\"{r}{field}"));
        }
        same(&format!("{command}'{r}status='5' x"));
    }
}

/// No name, or a digit in it: it can be the rest of the password.
#[test]
fn what_is_no_plain_name_behind_a_replaced_password_goes() {
    let r = "<redacted:password>";
    for command in ["net use z: \\\\host\\share ", "net user bob "] {
        for rest in ["status2=", "a#b=", "Zk7#vQ2pLm status#x="] {
            let glued = format!("{command}\"{r}{rest}\"5\" and more");
            becomes(&glued, &format!("{command}\"{r}\"5\" and more"));
        }
    }
}

/// A quote that closes something is no beginning of a password: the text behind
/// it stays, and the value of a name in it still goes.
#[test]
fn a_closing_quote_behind_a_command_begins_no_value() {
    same("he ran \"net user bob \" with status=\"5\" twice");
    same("he ran 'net use z: \\\\host\\share ' and got result='x'");
    let text = format!("he ran \"net user bob \" with id=\"5\" and pwd=\"{S}\"");
    becomes(&text, &text.replace(S, "<redacted:password>"));
}

#[test]
fn open_values_by_position_before_a_field_take_linear_time() {
    takes_linear_time("", "net user b \"a c=\"5\" ", "");
    takes_linear_time("net user b \"", "a c=", "\"5\"");
    takes_linear_time("", "net user b 'a ", "' x");
    takes_linear_time("", "net user b \"a ", "");
    takes_linear_time("", &format!("net user b \"{S} c=\"5\" "), "");
    takes_linear_time("", "net user b \"<redacted:password>c=\"5\" ", "");
    takes_linear_time("net user b \"<redacted:password>", "c", "=\"5\"");
}

// ---- forms taken over from norn-collect (state 12d4432), #97

/// A value told in words behind a quote that stays open begins with a replaced
/// token, and a name is glued to that token: it is judged with all that is
/// glued to the token, and all of the line goes.
#[test]
fn an_open_value_told_in_words_begins_with_a_replaced_token() {
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    let r = "<redacted:password>";
    for told in ["passphrase '", "the password is \""] {
        for tail in ["", ", see https://example.invalid/a"] {
            becomes(
                &format!("{told}{jwt}|pw=ab1 two {S}{tail}\nnext"),
                &format!("{told}{r}\nnext"),
            );
        }
    }
}

/// The open value takes the separator before a switch with it; the switch is
/// still one right behind the placeholder, and its value is masked.
#[test]
fn a_switch_glued_to_a_separator_behind_an_open_value() {
    let r = "<redacted:password>";
    let other = "Qr8#xT2pLm";
    for q in ["\"", "'", "\\\""] {
        for sep in [";", ",", "(", " ;", ";;"] {
            for switch in ["-", "--", "/", "--Db"] {
                for open in [
                    format!("{P}={q}"),
                    format!("net user bob {q}"),
                    format!("tool --{P} {q}"),
                    format!("ConvertTo-SecureString {q}"),
                ] {
                    becomes(
                        &format!("{open}{S}{sep}{switch}{P} {q}{other} and more{q} next"),
                        &format!("{open}{r}{switch}{P} {q}{r}{q} next"),
                    );
                    // the second one open as well
                    becomes(
                        &format!("{open}{S}{sep}{switch}{P} {q}{other} and more\nnext"),
                        &format!("{open}{r}{switch}{P} {q}{r}\nnext"),
                    );
                }
            }
        }
    }
    // a value without quotes behind a placeholder of an earlier step
    let token = format!("gh{}_{}", "p", &LONG[..36]);
    becomes(
        &format!("run {token}--{P} {S} next"),
        &format!("run <redacted:access-token>--{P} {r} next"),
    );
}

/// A quote in the middle of a word closes no value: with the value never closed
/// it may be a character of another secret, whose rest would stay.
#[test]
fn a_quote_inside_a_later_secret_closes_nothing() {
    let r = "<redacted:password>";
    for (q, other) in [
        ("'", "Qr8#x'T2pLm\"9k"),
        ("\"", "Qr8#x\"T2pLm'9k"),
        ("'", "Qr8='T2pLm"),
    ] {
        for open in [
            format!("{P}={q}"),
            format!("--{P} {q}"),
            format!("net user bob {q}"),
            format!("tool -u bob -p {q}"),
            format!("the {P} is {q}"),
        ] {
            for eol in ["\n", "\r\n"] {
                becomes(
                    &format!("{open}{S} | x=1&Db{P}={other}&z=2{eol}next"),
                    &format!("{open}{r}{eol}next"),
                );
            }
            // the word in a value that is closed
            becomes(
                &format!("{open}it{q}s {S}{q} /quiet"),
                &format!("{open}{r}{q} /quiet"),
            );
        }
    }
    // the parameters of a header follow each other at once
    let nonce = &LONG[..20];
    becomes(
        &format!("{A}: Digest nonce=\"{nonce}\"response=\"{nonce}\" next"),
        &format!(
            "{A}: Digest nonce=\"<redacted:auth-header>\"response=\"<redacted:auth-header>\" next"
        ),
    );
}

/// What an open value must not take with it when its line has a quote inside a
/// word: the name of a value in quotes that goes on below, with or without a
/// separator, and the name of a here-string.
#[test]
fn an_open_value_leaves_the_names_of_values_that_go_on_below() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    let other = "Qr8#x'T2pLm\"9k";
    for eol in ["\n", "\r\n"] {
        for (q, o) in [("'", "\""), ("\"", "'"), ("'", "\\\"")] {
            for name in [
                "--token ",
                "-Token ",
                "token is ",
                "ConvertTo-SecureString ",
            ] {
                // the step that finds the name runs with or behind this one
                let kind = if name.starts_with('C') { r } else { t };
                becomes(
                    &format!("tool --{P} {q}{S}; x{q}s {name}{o}{S}{eol}  {S}{o}{eol}next"),
                    &format!("tool --{P} {q}{r} {name}{o}{kind}{o}{eol}next"),
                );
            }
        }
        for q in ["'", "\""] {
            let here = format!("token=@{q}{eol}{S}{eol}{q}@{eol}next");
            let masked = format!("token=@{q}{t}{q}@{eol}next");
            // on the same line, on the next one
            becomes(
                &format!("{P}={q}{S}; {here}"),
                &format!("{P}={q}{r} {masked}"),
            );
            becomes(
                &format!("{P}={q}{S} {other}{eol}{here}"),
                &format!("{P}={q}{r}{eol}{masked}"),
            );
        }
        // a value may end like that
        becomes(
            &format!("{P}=\"{S}@\"{eol}next"),
            &format!("{P}=\"{r}\"{eol}next"),
        );
    }
    // told in words: the text up to the quote inside the word tells
    becomes(
        &format!("x&--{P} 'Zk7q aa1 bb, don't retry\nnext"),
        &format!("x&--{P} '{r}\nnext"),
    );
}

/// Two more names an open value leaves: the attribute with the name of a secret
/// further on, and a here-string some lines below. The lines up to it go.
#[test]
fn an_open_value_ends_before_an_attribute_and_a_here_string() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    for open in [
        format!("<add key=\"Db{P}\" value=\""),
        format!("--{P} \""),
        "net user bob \"".to_string(),
    ] {
        for v in [S.to_string(), format!("{S}'Lr\"7Wm")] {
            becomes(
                &format!("{open}{v} /> <add key=\"MyToken\" value=\"{S}\" />\nnext"),
                &format!("{open}{r} key=\"MyToken\" value=\"{t}\" />\nnext"),
            );
        }
    }
    for eol in ["\n", "\r\n"] {
        for between in ["", "  Zk9q", "Zk9q;", "a\nb\n\n"] {
            let here = format!("token = @\"{eol}{S}{eol}\"@{eol}next");
            let m = gone(&format!("{P}=\"{S}{eol}{between}{here}"), "Zk");
            assert!(m.starts_with(&format!("{P}=\"{r}")), "{m}");
            assert!(m.ends_with(&format!("token = @\"{t}\"@{eol}next")), "{m}");
            assert_eq!(mask_secrets(&m).0, m);
        }
    }
}

/// The name of a secret in quotes right behind a value: its first quote closes
/// the value, the name stays.
#[test]
fn a_quoted_name_glued_to_a_value_stays() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    for open in [
        format!("{P}=\""),
        format!("--{P} \""),
        "net user bob \"".into(),
    ] {
        becomes(
            &format!("{open}{S}\"MyToken\": \"{S}\"\nnext"),
            &format!("{open}{r}\"MyToken\": \"{t}\"\nnext"),
        );
        becomes(
            &format!("{open}{S}\"Token\"=hex:5a,00,6b\nnext"),
            &format!("{open}{r}\"Token\"={t}\nnext"),
        );
    }
    // told in words, but no secret by its look: it goes with the open value
    becomes(
        &format!("{P}='{S} the token is \"2026-12-20 {S}\n{S}\" next"),
        &format!("{P}='{r}\n{S}\" next"),
    );
}

/// Told in words behind an open quote, or behind one that may as well close:
/// the text up to the first quote in a word is judged and masked as before.
#[test]
fn text_before_a_quote_that_closes_nothing_is_judged() {
    let r = "<redacted:password>";
    becomes(
        &format!("x&--{P} \"Zk7q aa1 bb token = @\"\nno end"),
        &format!("x&--{P} \"{r}\nno end"),
    );
    becomes(
        &format!("Parameter '{P}:' {S} is missing, don't retry\nnext"),
        &format!("Parameter '{P}:'{r}'t retry\nnext"),
    );
}

/// A value that was cut off by the next name stays so in a second pass, also
/// with a quote inside a word further on; a token at the start of a passphrase
/// is no such value.
#[test]
fn a_second_pass_takes_no_more_than_the_first() {
    let r = "<redacted:password>";
    let t = "<redacted:token>";
    for (text, want) in [
        (
            format!("{P}='{S} the token is \"{S}\", 5 o'clock\nnext"),
            format!("{P}='{r} token is \"{t}\", 5 o'clock\nnext"),
        ),
        (
            format!("--{P} \"{S} token=@'\n{S}\n'@ and it\"s more\nnext"),
            format!("--{P} \"{r} token=@'{t}'@ and it\"s more\nnext"),
        ),
    ] {
        let m = gone(&text, S);
        let twice = mask_secrets(&m).0;
        assert_eq!(twice, m);
        if text.starts_with('-') {
            assert_eq!(m, want);
        }
    }
    let part = &LONG[..12];
    let jwt = format!("eyJ{part}.eyJ{part}.{part}");
    becomes(
        &format!("{P}=\"{jwt} token=abcd {S}\" next"),
        &format!("{P}=\"{r}\" next"),
    );
}

/// A block of base64 in quotes is masked up to its closing quote, however many
/// full lines it has, indented or not, and however the value is introduced.
#[test]
fn a_block_in_quotes_over_many_lines() {
    let r = "<redacted:password>";
    for eol in ["\n", "\r\n"] {
        for indent in ["", "    "] {
            for (n, last) in [(9, "Zk7qLm=="), (40, "Zk7q"), (200, LONG)] {
                let block = format!("{indent}{LONG}{eol}").repeat(n);
                for open in [
                    format!("{P} = "),
                    format!("--{P} "),
                    format!("the {P} is "),
                    "net user bob ".into(),
                ] {
                    becomes(
                        &format!("{open}\"{LONG}{eol}{block}{indent}{last}\"{eol}next"),
                        &format!("{open}\"{r}\"{eol}next"),
                    );
                }
            }
        }
        // eight other lines may stand between, as before
        let block = format!("{LONG}{eol}").repeat(20);
        let few = format!("two words{eol}").repeat(7);
        becomes(
            &format!("{P}=\"{S}{eol}{block}{few}end\"{eol}next"),
            &format!("{P}=\"{r}\"{eol}next"),
        );
    }
}

/// A quote that never closes does not take the lines below, whatever they are.
#[test]
fn lines_below_an_open_quote_that_are_no_block_stay() {
    let r = "<redacted:password>";
    let far = |line: &str| format!("{line}\n").repeat(12);
    let end = "end\"";
    for below in [
        // no closing quote behind the block
        far(LONG),
        // full lines, but words, paths and fields: they count
        far("Averylongordinarywordwithoutanydigitorsign") + end,
        far("/opt/example/share/doc/tool-1.2/readme.txt") + end,
        far("Setting1=averylongvaluewithoutanyblankinit") + end,
        far("--------------------------------------------") + end,
        // too short for a full line
        far(&LONG[..31]) + end,
        // a new entry of the log behind the block
        far(LONG) + "10:00:00 done\"",
        // larger than any key
        format!("{LONG}\n").repeat(900) + end,
    ] {
        let text = format!("{P}=\"ab {S}\n{below}\nnext");
        assert_eq!(mask_secrets(&text).0, format!("{P}=\"{r}\n{below}\nnext"));
    }
}

/// The header below a scheme without a token keeps its name, and so does
/// ordinary text; what it holds itself is masked by its own name.
#[test]
fn the_line_below_a_scheme_stays() {
    for eol in ["\n", "\r\n", "\r\n\r\n"] {
        for indent in ["", "  "] {
            for (scheme, next) in [
                (
                    "WWW-Authenticate: Bearer",
                    "Strict-Transport-Security: max-age=300",
                ),
                (
                    "Proxy-Authenticate: Basic",
                    "X-Content-Type-Options: nosniff",
                ),
                ("Proxy-Authenticate: Basic", "X-Correlation-Number-12 : 7"),
                (
                    "WWW-Authenticate: Bearer",
                    "authorization_uri=\"https://example.invalid/\"",
                ),
                ("scheme is basic", "RequestIdentifier=4711"),
                ("scheme is basic", "2026-12-18_10-00-00_done"),
            ] {
                stays(&format!("{scheme}{eol}{indent}{next}{eol}end"));
            }
        }
        stays(&format!(
            "scheme is basic{eol}Synchronisationsdienst started"
        ));
        becomes(
            &format!("WWW-Authenticate: Bearer{eol}SubscriptionApiKey={S}{eol}end"),
            &format!("WWW-Authenticate: Bearer{eol}SubscriptionApiKey=<redacted:apikey>{eol}end"),
        );
    }
}

/// The token of a wrapped header is masked, on the same line and on the next.
#[test]
fn a_token_below_its_scheme_is_masked() {
    let r = "<redacted:auth-header>";
    let letters = "qZrLmXvTnKcWbYpHdSgJfQeAuRtMiUoN";
    for scheme in ["Bearer", "Basic", "bearer"] {
        for token in [LONG, "Zk7qvQ2pLmxT0wAb==", "Zk7q-vQ2p_LmxT.0wAb~1"] {
            for gap in [" ", "\t", "\n  ", "\r\n\t", "\n", "\r\n"] {
                becomes(
                    &format!("{A}: {scheme}{gap}{token}\nnext: 1"),
                    &format!("{A}: {scheme}{gap}{r}\nnext: 1"),
                );
            }
        }
        // in quotes, with padding
        for q in ["\"", "'", "\\\""] {
            becomes(
                &format!("{q}{scheme}\n  Zk7qvQ2pLmxT0wAb=={q}, next"),
                &format!("{q}{scheme}\n  {r}{q}, next"),
            );
        }
        for gap in [" ", "\r\n  "] {
            becomes(
                &format!("{A}: {scheme}{gap}{letters}\nnext: 1"),
                &format!("{A}: {scheme}{gap}{r}\nnext: 1"),
            );
        }
    }
}

/// A switch behind a separator or a placeholder is found as a switch: its value
/// is masked although it does not look like a secret.
#[test]
fn a_glued_switch_with_ordinary_words() {
    let r = "<redacted:password>";
    for open in [format!("tool --{P} "), "ConvertTo-SecureString ".into()] {
        for sep in [";", ",", "("] {
            becomes(
                &format!("{open}\"{S}{sep}--Db{P} \"two words\" next"),
                &format!("{open}\"{r}--Db{P} \"{r}\" next"),
            );
        }
    }
    let token = format!("gh{}_{}", "p", &LONG[..36]);
    becomes(
        &format!("{P}=\"ab {token}--Db{P} \"two words\" next"),
        &format!("{P}=\"{r}--Db{P} \"{r}\" next"),
    );
    // a token at the start of a passphrase is not all of it
    becomes(
        &format!("{P}=\"{token} token=abcd {S}\" next"),
        &format!("{P}=\"{r}\" next"),
    );
}

/// Longer than the name of any field: a token, also with a colon behind it.
#[test]
fn a_long_word_below_a_scheme_is_a_token() {
    for (tail, behind) in [("", ": x"), ("=ab", ""), ("=", "\"x")] {
        let m = gone(&format!("{A}: Bearer\n{LONG}{tail}{behind}\nnext"), LONG);
        assert!(
            m.starts_with(&format!("{A}: Bearer\n<redacted:auth-header>")),
            "{m}"
        );
    }
}

/// A command whose value is left alone may hold another command: the value of
/// that one still goes.
#[test]
fn a_command_inside_a_value_that_is_left_alone() {
    let text = format!("net user alice \"failed: net user bob '{S}' /add\" was logged");
    let m = gone(&text, S);
    assert_eq!(
        m,
        "net user alice \"failed: net user bob '<redacted:password>' /add\" was logged"
    );
}

/// The name of the field is glued to the password: where it begins cannot be
/// told, so all goes up to the quote of the field.
#[test]
fn an_open_value_by_position_ends_at_the_quote_of_a_glued_field() {
    let r = "<redacted:password>";
    for command in ["net use \\\\host\\share ", "net user bob "] {
        for (field, rest) in [
            ("status=", "5\" more"),
            ("status = ", "5\" more"),
            ("exit-code: ", "-5\" more"),
            ("status=", "5 and 6\" more"),
            ("status=", "it's done\", id=\"7\" x"),
            ("status=", " 5\" more"),
        ] {
            for v in [S.to_string(), format!("{S} it's {S}")] {
                becomes(
                    &format!("{command}\"{v}{field}\"{rest}"),
                    &format!("{command}\"{r}\"{rest}"),
                );
            }
        }
        becomes(
            &format!("{command}'{S}status='5' x"),
            &format!("{command}'{r}'5' x"),
        );
        // an apostrophe before it is not the quote of the field
        becomes(
            &format!("{command}'it's {S}status='5' x"),
            &format!("{command}'{r}'5' x"),
        );
        becomes(
            &format!("{command}\\\"{S}status=\\\"5\\\" x"),
            &format!("{command}\\\"{r}\\\"5\\\" x"),
        );
        // a secret of its own behind that field
        becomes(
            &format!("{command}\"{S}status=\"5\" pwd=\"{S}\" x"),
            &format!("{command}\"{r}\"5\" pwd=\"{r}\" x"),
        );
    }
    // glued to a replaced value: the name is known, and a second pass keeps it
    for rest in ["status=\"5\" more", "status=\" 5\" more"] {
        same(&format!("net user bob \"{r}{rest}"));
        becomes(
            &format!("net user bob \"{S}\"{rest}"),
            &format!("net user bob \"{r}{rest}"),
        );
    }
    // the quote closes a command, no password begins there
    same("he ran \"net user bob \" with a#status=\"5\" twice");
    // a word between closed quotes is left alone, as before
    same("net user bob \"first\" and a#status=\"5\" more");
}

/// The value of the field begins with a blank, so its quote looks like a closing
/// one. The next quote tells: it closes, so this one has opened it.
#[test]
fn an_open_value_by_position_ends_before_a_field_with_a_blank() {
    let r = "<redacted:password>";
    for command in ["net use \\\\host\\share ", "net user bob "] {
        // the quotes further on do not count: they may be gone in a second pass
        for rest in [
            "\" 5\" more",
            "\" 5\", id=\"7\" x",
            "\"  a b\"",
            "\" 5\" and 6\" x",
        ] {
            becomes(
                &format!("{command}\"{S} status={rest}"),
                &format!("{command}\"{r} status={rest}"),
            );
        }
        // the quote may close the value: the text stays as it is
        for text in [
            "\"look at the status=\" and more",
            "\"look at the status=\" was \"ok\" today",
            "\"look at the status=\" and \" more",
            "\"look at the status=\" \" more",
            "\"look at the status=\" and more\nit is 5\" wide",
            "\"look at the status=\", it is 5\" wide",
            "\"look at the status=\" and id=\"7\" more",
        ] {
            same(&format!("{command}{text}"));
        }
    }
    same("he ran \"net user bob \" with status=\" 5\" twice");
}

/// The value holds another command, whose password goes on behind the quote the
/// value ends at. Once its command is replaced nothing tells that password.
#[test]
fn an_open_value_by_position_takes_the_password_of_a_command_in_it() {
    let r = "<redacted:password>";
    for inner in ["net user eve", "net use \\\\host\\share"] {
        for name in ["Ab#id='", "Ab id='", "Ab#id = '", "id=' ", "Ab#'id': '"] {
            for field in [" status=", "#status=", " and status = "] {
                let text = format!("net user bob ' {inner} \"{name}#{S}{field}\"5\" x");
                let (masked, _) = mask_secrets(&text);
                assert!(!masked.contains(S), "from: {text}\n  to: {masked}");
            }
        }
        // the field behind it goes as well: the quote behind the first command is
        // closed nowhere once the inner one is replaced
        for name in ["Ab#id=", "Ab id=", "id="] {
            let text = format!("net user bob ' {inner} \"{name}'#{S} status=\"5\" x");
            let (masked, _) = mask_secrets(&text);
            assert_eq!(masked, format!("net user bob '{r}"), "from: {text}");
            assert_eq!(mask_secrets(&masked).0, masked, "from: {text}");
        }
    }
    for (text, want) in [
        // the second command in it has the password
        (
            format!("net user bob ' net user amy pw net user eve \"Ab#id='#{S} status=\"5\" x"),
            format!("net user bob '{r}"),
        ),
        // the command in it ends first
        (
            format!("net user bob \"Ab net user eve 'Cd#id=' 5' #{S}#status=\"5\" x"),
            format!("net user bob \"{r}\"5\" x"),
        ),
    ] {
        assert_eq!(mask_secrets(&text).0, want, "from: {text}");
    }
}

/// Which quote counts when there are several, and a name with nothing before it.
#[test]
fn an_open_value_by_position_with_more_than_one_field() {
    let r = "<redacted:password>";
    // the text up to the field with a name of its own is part of the value
    becomes(
        &format!("net user bob \"{S}a=\"{S} b=\"6\" x"),
        &format!("net user bob \"{r} b=\"6\" x"),
    );
    // a doubled quote is part of the value and opens nothing
    becomes(
        &format!("net user bob \"{S}a=\"\"{S} b=\"6\" x"),
        &format!("net user bob \"{r} b=\"6\" x"),
    );
    // the first one of two glued names
    becomes(
        &format!("net user bob \"{S}a=\"5 and#b=\"6\" x"),
        &format!("net user bob \"{r}\"5 and#b=\"6\" x"),
    );
    // it may be a value that ends with `=`
    becomes(
        "net user bob \"status=\"5\" x",
        &format!("net user bob \"{r}\"5\" x"),
    );
}

/// A line of such commands is not read once for each of them.
#[test]
fn commands_that_are_left_alone_take_linear_time() {
    takes_linear_time("", "net user b 'a ", "' x");
    takes_linear_time("", "net user b \"a ", "");
    takes_linear_time("", "net user b \"a c=\"5\" ", "");
    takes_linear_time("net user b \"", "a c=", "\"5\"");
    takes_linear_time("", "net user b \"a#c=\" 5\" x ", "");
    takes_linear_time("", "net user b \"a#c=\"5 ", "");
    takes_linear_time("net user b \"", "a\"b ", "#c=\"5\" x");
    takes_linear_time("net user b '", " net user c \"a#d", "e='5\" f=\"5\" x");
}

/// An open value by position that took its line, with the name of a wrapped
/// value on it: the wrapped lines go as well, as below an open value with a
/// name. Told in words it comes after the values with a name.
#[test]
fn an_open_value_without_a_name_takes_the_wrapped_lines() {
    let r = "<redacted:password>";
    let below = format!(
        "AccessToken='{LONG}{}\n    {LONG}{}\n    {}\nnext",
        &LONG[..12],
        &LONG[..12],
        &LONG[..20]
    );
    for open in [
        "net user bob \"ab\"cd1 /add, ",
        "the password is \"ab1#cd22 for ",
    ] {
        let m = gone(&format!("{open}{below}"), &LONG[..20]);
        let head = &open[..open.find('"').unwrap() + 1];
        assert_eq!(m, format!("{head}{r}\nnext"));
    }
}

/// An open value ends before a command whose password in quotes goes on in
/// the next lines: that command stays, and both passwords go.
#[test]
fn an_open_value_ends_before_a_command_whose_value_goes_on_below() {
    let r = "<redacted:password>";
    let text = format!(
        "net use z: \\\\host\\share \"{S} /user:bob;net user bob '{LONG}{}\n{LONG}{}\n{}'\nnext",
        &LONG[..16],
        &LONG[..16],
        &LONG[..20]
    );
    let m = gone(&text, &LONG[..20]);
    assert_eq!(
        m,
        format!("net use z: \\\\host\\share \"{r}net user bob '{r}'\nnext")
    );
}

/// The name of a secret in quotes of its own behind a value by position that
/// stays open ends that value, as before #12.
#[test]
fn a_quoted_name_behind_an_open_value_by_position() {
    for name in ["'password:'", "'token='", "'passphrase'"] {
        let m = gone(
            &format!("net user bob '{S} /add, {name} is missing, don't retry"),
            S,
        );
        assert!(m.starts_with("net user bob '<redacted:password>"), "{m}");
    }
}

/// A placeholder of an earlier pass at the start of a value in quotes is all
/// of it only when the name of the next secret follows.
#[test]
fn a_placeholder_at_the_start_of_a_value_in_quotes() {
    let r = "<redacted:password>";
    let m = gone(&format!("{P}=\"{r} two {S}\" next"), S);
    assert_eq!(m, format!("{P}=\"{r}\" next"));
}

/// Text behind a closing quote is taken up to the first quote inside a word,
/// not to the last one.
#[test]
fn text_behind_a_closing_quote_ends_at_the_first_quote_in_a_word() {
    let (m, _) = mask_secrets("'password:' wasn't found, don't retry");
    assert_eq!(m, "'password:'<redacted:password>'t found, don't retry");
}

/// A switch behind an open value keeps its name when the quote of its value
/// stands in a column far behind it.
#[test]
fn a_switch_in_columns_behind_an_open_value() {
    let blanks = " ".repeat(90);
    let m = gone(
        &format!("token=\"abc1#def and tool --{P}{blanks}\"{S} two\" next"),
        S,
    );
    assert_eq!(
        m,
        format!("token=\"<redacted:token> --{P}{blanks}\"<redacted:password>\" next")
    );
}

/// A field with blanks before its separator below a scheme stays.
#[test]
fn a_field_with_blanks_before_its_separator_below_a_scheme() {
    same("WWW-Authenticate: Basic\n  MaxConnectionsPerServer = 10\nnext");
}

/// A here-string behind an open value: a second pass changes nothing.
#[test]
fn a_here_string_behind_an_open_value_in_a_second_pass() {
    let m = gone(
        &format!("token=\"abc1#def ${P} = @\"\nline {S}\n\"@\nnext"),
        S,
    );
    assert_eq!(mask_secrets(&m).0, m);
}

/// A word below a scheme that stays may end with the next scheme.
#[test]
fn a_word_below_a_scheme_ends_with_the_next_scheme() {
    let token = &LONG[..24];
    let m = gone(
        &format!("WWW-Authenticate: Bearer\nX-Proxy-Authorization-Basic {token}\nnext"),
        token,
    );
    assert_eq!(
        m,
        "WWW-Authenticate: Bearer\nX-Proxy-Authorization-Basic <redacted:auth-header>\nnext"
    );
}

/// The property of a merge module glued to a value, its own value below it: the
/// name went with the first value and left the second one without it.
#[test]
fn a_property_of_a_merge_module_glued_to_a_value() {
    let id = "PASSWORD.1A2B3C4D_0001_4AAA_8BBB_0123456789AB";
    for before in ["net use \\\\srv\\sh /user:bob Xk7aB3,", "secret=Xk7aB3,"] {
        let (masked, hits) = mask_secrets(&format!("{before}{id}=\n\"{S} {S}\"|"));
        assert!(
            !masked.contains(S) && !masked.contains("Xk7aB3"),
            "{masked}"
        );
        assert!(
            masked.ends_with(&format!("{id}=\n\"<redacted:password>\"|")),
            "{masked}"
        );
        assert_eq!(hits.values().sum::<usize>(), 2, "{masked}");
    }
}

/// Two pairs on one line, the first value with an apostrophe in it: the quote of
/// the second value opened that value and was taken as the end of the first.
#[test]
fn a_pair_behind_a_value_with_an_apostrophe() {
    let text = format!(
        "<add key=\"DbPassword\" value='it's {S}'/><add key=\"DbPassword\" value='{S} {S}'/>"
    );
    let (masked, _) = mask_secrets(&text);
    assert!(!masked.contains(S), "{masked}");
    let text =
        format!("<add key=\"DbPassword\" value='{S}'x <add key=\"DbPassword\" value='{S}'/>");
    let (masked, _) = mask_secrets(&text);
    assert!(!masked.contains(S), "{masked}");
}

/// A name glued to the closing quote of a password by position, whose value
/// comes without a sign: that quote closes the password.
#[test]
fn a_password_by_position_with_a_name_glued_to_its_quote() {
    let two = format!("\"{S} {S}\"");
    for (name, value) in [
        ("passphrase%3D", S),
        ("DbPassword REG_SZ ", &two),
        ("password ", &two),
        ("password is ", &two),
    ] {
        let (masked, _) = mask_secrets(&format!("net user bob \"{S}\"{name}{value},"));
        assert!(!masked.contains(S), "{masked}");
        assert!(masked.contains(name.trim_end()), "{masked}");
    }
}

/// The name of a secret alone on the line below a token is no wrapped part of
/// the token: it stays, and its own value on the next line goes.
#[test]
fn a_name_below_a_token_is_no_part_of_it() {
    let token = "Zq9k7aB3dE6gH9".repeat(4);
    for name in ["sig=", "DbPassword="] {
        let text = format!("Authorization: Bearer {token}\n  {name}\n\"{S} {S}\"");
        let (masked, _) = mask_secrets(&text);
        assert!(!masked.contains(S) && !masked.contains(&token), "{masked}");
        assert!(masked.contains(&format!("\n  {name}\n")), "{masked}");
    }
}

/// An open value ends before the sentence an installer log tells a property
/// with, and before a property of a merge module whose value stands below.
#[test]
fn an_open_value_leaves_the_property_behind_it() {
    let id = "PASSWORD.1A2B3C4D_0001_4AAA_8BBB_0123456789AB";
    for text in [
        format!("password='{S}, Adding PASSWORD property. Its value is '\"{S} {S}\"'"),
        format!("secret=\"{S} {id}=\n\"{S} {S}\""),
        format!("secret=\"{S}, {id}=\n{S}"),
    ] {
        let (masked, hits) = mask_secrets(&text);
        assert!(!masked.contains(S), "from: {text}\n  to: {masked}");
        assert!(masked.contains("PASSWORD"), "from: {text}\n  to: {masked}");
        assert_eq!(hits.values().sum::<usize>(), 2, "{masked}");
    }
}

/// A value that was cut off does not take the name of the value on a line below:
/// the quote behind that name opens a value of its own.
#[test]
fn an_open_value_leaves_the_names_told_on_the_next_lines() {
    let r = "<redacted:password>";
    for open in [
        format!("setup {P}='{S}"),
        format!("setup --{P} '{S}"),
        format!("net user bob '{S}"),
        format!("{P}='it's {S}"),
    ] {
        for pre in ["", "MSI (s) (A8:3C): PROPERTY CHANGE: "] {
            for eol in ["\n", "\r\n"] {
                let told = format!("{pre}Adding DB{P} property. Its value is '");
                for v in [
                    S.to_string(),
                    format!("\"{S}\""),
                    format!("!{S}"),
                    format!("\\{S}"),
                ] {
                    let text = format!("{open}{eol}{told}{v}'.{eol}next");
                    let masked = gone(&text, S);
                    assert!(
                        masked.contains(&format!("{told}{r}'.{eol}next")),
                        "{masked}"
                    );
                }
                let text = format!("{open}{eol}<add key=\"Db{P}\" value='!{S}'/>{eol}next");
                let masked = gone(&text, S);
                assert!(masked.contains(&format!("value='{r}'/>")), "{masked}");
            }
        }
    }
}

/// The same without a separator: a blank before a quote and none behind it, so
/// the quote opens something and closes no value of a line above.
#[test]
fn a_quote_behind_a_blank_closes_nothing_of_the_line_above() {
    let r = "<redacted:password>";
    for (q, open) in [
        ("'", format!("setup {P}='{S}")),
        ("'", format!("{P}='{S}'x")),
        ("\"", format!("tool -u bob -p \"{S}")),
        ("\"", format!("setup /{P} \"{S}\"x")),
    ] {
        for told in [
            format!("the {P} is "),
            format!("setup /{P} "),
            "tool -u eve -p ".into(),
            "net user eve ".into(),
            "ConvertTo-SecureString ".into(),
        ] {
            for mark in ["<", "!", ".", "&", "\\"] {
                let text = format!("{open}\nexit code 5\nINFO: {told}{q}{mark}{S}{q} /x\nnext");
                let masked = gone(&text, S);
                let rest = format!("\nexit code 5\nINFO: {told}{q}{r}{q} /x\nnext");
                assert!(masked.ends_with(&rest), "{text}\n{masked}");
            }
        }
    }
    // a value that goes on below and ends behind a word, a mark or its line
    for end in ["pLm9\".", "pLm9!\";", "pLm9\n\".", "pLm9\n  \"."] {
        becomes(
            &format!("{P}=\"{S}\nZk7vQ{end} next"),
            &format!("{P}=\"{r}{} next", &end[end.find('"').unwrap()..]),
        );
    }
}

// ---- the password of a scheduled task (schtasks /ru <account> /rp <password>)

/// Every way schtasks takes the two: a slash or a dash, a blank or a colon,
/// either one first, in any case.
#[test]
fn the_password_of_a_scheduled_task() {
    let r = "<redacted:password>";
    for (before, after) in [
        ("schtasks /create /tn Demo /ru bob /rp ", " /sc daily"),
        ("schtasks.exe /Create /RU EX\\bob /RP ", ""),
        ("schtasks /change /tn Demo /rp ", " /ru bob"),
        ("schtasks -create -ru bob -rp ", " -sc daily"),
        ("schtasks /create /ru:bob /rp:", " /sc:daily"),
        ("/tn Demo /Ru \"EX\\bob lee\" /Rp ", "\r\nnext"),
        ("cmd /c \"schtasks /create /ru bob /rp ", "\""),
        ("args: '/ru bob /rp ", "' done"),
        ("/s srv /u eve /p <redacted:password> /ru bob /rp ", ""),
        // without /ru: the command itself tells
        ("schtasks /change /tn Demo /rp ", ""),
        (
            "\"C:\\Windows\\schtasks.exe\" /create /xml a.xml /rp ",
            " /f",
        ),
    ] {
        for quote in ["", "\"", "'", "\\\""] {
            let in_quotes = before.contains("c \"") || before.contains("args");
            if in_quotes && !quote.is_empty() {
                continue;
            }
            for value in [
                S.to_string(),
                format!("{S} x"),
                "Sommer".into(),
                "7391046".into(),
            ] {
                if quote.is_empty() && value.contains(' ') {
                    continue;
                }
                becomes(
                    &format!("{before}{quote}{value}{quote}{after}"),
                    &format!("{before}{quote}{r}{quote}{after}"),
                );
            }
        }
    }
    // as a list of arguments, and with the switch in the same quotes
    for (before, after) in [
        ("schtasks '/create','/ru','bob','/rp','", "','/f'"),
        ("@(\"/ru\", \"bob\", \"/rp\", \"", "\")"),
        ("schtasks \"/ru\" \"bob\" \"/rp\" \"", "\" /f"),
        ("schtasks /ru bob \"/rp:", "\" /f"),
    ] {
        for value in [S.to_string(), format!("{S} x")] {
            becomes(
                &format!("{before}{value}{after}"),
                &format!("{before}{r}{after}"),
            );
        }
    }
    // schtasks takes a password that begins like a switch, a path or a variable
    for v in [
        "/Zk7vQ2pLm",
        "-Zk7vQ2pLm",
        "%Zk7vQ2pLm",
        "/sommer",
        "$Zk7#vQ2",
        "$Zk7vQ2pLm",
    ] {
        becomes(
            &format!("schtasks /create /ru bob /rp {v} /f"),
            &format!("schtasks /create /ru bob /rp {r} /f"),
        );
    }
    becomes(
        "schtasks /create /ru bob /rp '$Zk7vQ2' /f",
        &format!("schtasks /create /ru bob /rp '{r}' /f"),
    );
    // in single quotes a `$` is one of the password, also before letters only
    for v in ["$Sommer", "$(Sommer"] {
        becomes(
            &format!("schtasks /create /ru bob /rp '{v}' /f"),
            &format!("schtasks /create /ru bob /rp '{r}' /f"),
        );
    }
    // however far the two are from each other, and once per command
    let tr = format!("/tr \"C:\\Tools\\{}.exe\"", "a".repeat(400));
    becomes(
        &format!("schtasks /create /ru bob {tr} /rp {S}"),
        &format!("schtasks /create /ru bob {tr} /rp {r}"),
    );
    becomes(
        &format!("schtasks /create /s srv /u eve /p {S} /ru bob /rp {S}1 /f"),
        &format!("schtasks /create /s srv /u eve /p {r} /ru bob /rp {r} /f"),
    );
    // the value holds what a later step would look for
    becomes(
        &format!("schtasks /create /ru bob /rp token={S} /f"),
        &format!("schtasks /create /ru bob /rp {r} /f"),
    );
}

/// A command written over several lines, with the marks of the two shells.
#[test]
fn a_scheduled_task_over_several_lines() {
    let r = "<redacted:password>";
    for mark in [" ^\r\n", " `\r\n", " ^\n  ", " `\n\t", "^\n"] {
        for parts in [
            vec!["schtasks /create", "/tn Demo", "/ru bob", "/rp ", " /f"],
            vec!["schtasks /change /tn Demo", "/rp ", ""],
            vec!["/rp ", " /sc daily", "/ru bob"],
            vec!["/ru bob", "/rp ", ""],
        ] {
            let text = |value: &str| {
                let mut out = String::from("before\r\n");
                for (i, part) in parts.iter().enumerate() {
                    let behind = i > 0 && parts[i - 1].ends_with("/rp ");
                    out += if i > 0 && !behind { mark } else { "" };
                    out += part;
                    out += if part.ends_with("/rp ") { value } else { "" };
                }
                out + "\r\nafter"
            };
            becomes(&text(S), &text(r));
        }
    }
}

/// The value on a line below its switch, and a mark right behind a value.
#[test]
fn a_scheduled_task_that_goes_on_at_the_value() {
    let r = "<redacted:password>";
    for (before, after) in [
        ("schtasks /create /ru bob /rp ^\r\n  ", " /f"),
        ("schtasks /create /ru bob /rp `\n", " /f"),
        ("schtasks /create /rp^\n", " ^\n /ru bob"),
        ("schtasks /create /ru bob /rp ^\n \"", "\" /f"),
        ("schtasks /create /ru bob /rp ^\n  ^\r\n ", " /f"),
        ("schtasks /create /ru bob /rp:`\n", " /f"),
        ("schtasks \"/ru\" \"bob\" \"/rp\" `\r\n  \"", "\" /f"),
        ("schtasks '/ru','bob','/rp', `\n '", "' /f"),
        // the lines are counted from the switch, not from the value
        (
            "schtasks /create ^\n/f ^\n/f ^\n/f ^\n/f ^\n/f ^\n/f ^\n/f ^\n/rp ^\n",
            "",
        ),
        ("schtasks /create ^\n /rp ", "^\r\n /ru bob"),
        ("before\n/rp ", "`\n /ru bob"),
    ] {
        becomes(
            &format!("{before}{S}{after}"),
            &format!("{before}{r}{after}"),
        );
    }
    // what is masked leaves the lines behind it alone
    becomes(
        &format!("schtasks /create /ru bob /rp ^\n{S}\nFolder1234 /f"),
        &format!("schtasks /create /ru bob /rp ^\n{r}\nFolder1234 /f"),
    );
    for text in [
        "schtasks /create /ru bob /rp ^\n /f",
        "schtasks /create /ru bob /rp ^\n * /f",
        "schtasks /create /ru bob /rp ^\n\nFolder1234",
        "schtasks /create /ru bob /rp\nFolder1234",
        "/rp ^\nFolder1234",
    ] {
        stays(text);
    }
    // letters of several bytes on both sides of every cut, and the next line stays
    for mark in ["^", "`"] {
        let text = |v: &str| {
            format!("ä{mark}\r\nschtasks /create /tn Grüße{mark}\r\n /ru bob /rp {v}{mark}\r\n üö goes on\nß")
        };
        becomes(&text("Kälte-ö7ü"), &text(r));
    }
}

/// The mark has to stand at the end of the line, and only so many lines are one.
#[test]
fn lines_that_do_not_go_on_stay_apart() {
    for text in [
        "schtasks /create /ru bob\n/rp Folder1234",
        "schtasks /create ^x\n/rp Folder1234",
        "schtasks /create ^ \n/rp Folder1234",
        "schtasks /create ^\n\n/rp Folder1234",
        "x ^\n/rp Folder1234 ^\ny",
    ] {
        stays(text);
    }
    let far = |n: usize| format!("schtasks /create{} ^\n/rp ", " ^\n/f".repeat(n));
    becomes(&(far(7) + S), &(far(7) + "<redacted:password>"));
    stays(&(far(8) + "Folder1234"));
}

/// No password, or not this switch.
#[test]
fn a_switch_like_the_one_of_a_scheduled_task_stays() {
    for text in [
        // asked for, a variable, none at all
        "schtasks /create /ru bob /rp * /sc daily",
        "schtasks /create /ru bob /rp \"*\" /sc daily",
        "schtasks /create /ru bob /rp %TASKPW% /sc daily",
        "schtasks /create /ru bob /rp $taskValue /sc daily",
        "schtasks /create /ru bob /rp \"$env:TASKVALUE\" /sc daily",
        "schtasks /create /ru bob /rp $(Get-Value) /sc daily",
        "schtasks /create /ru bob /rp /sc daily",
        "schtasks /create /ru bob /rp /RL HIGHEST",
        "schtasks /create /ru bob /rp /delay:0001:00",
        "schtasks /create /ru bob /rp",
        "schtasks /create /ru SYSTEM /rp \"\" /sc daily",
        "schtasks /create /ru \"\" /tn Demo",
        // sentences and the help of the command
        "Can be combined with /RU and /RP switches, or with /RP alone.",
        "use /rp with /ru to set it, /ru or /rp must be given",
        "/ru ist gesetzt, /rp fehlt noch immer",
        "    [/RU username [/RP secretword]] /SC schedule [/MO modifier]",
        "    /RP  [secretword]  Specifies it for the \"run as\" user, see /RU username",
        // paths, addresses, other tools
        "GET https://h.example/ru/index /rp/home1234 200",
        "https://h.example/rp Folder1234 https://h.example/ru x",
        r"C:\Data\rp Folder1234 C:\Data\ru x",
        "copy /ru/a1 /rp/b1234",
        "tool /rp Folder1234",
        "cp -rp Folder1234 Target1234",
        "tool --ru bob --rp Folder1234",
        "tool /ru=bob /rp=Folder1234",
        "tool /rpx Folder1234 /ru bob",
        "schtasks /query /tn Demo",
        "schtasks /create /ru bob\r\ntool /rp Folder1234",
    ] {
        stays(text);
    }
}

/// Read once, however many of them stand on a line.
#[test]
fn passwords_of_scheduled_tasks_take_linear_time() {
    for form in [
        "/ru b /rp ab1cd ",
        "/rp ab1cd ",
        "/ru b ",
        "/rp \"a ",
        "/ru \"a /rp \"b ",
        "/rp /sc ",
        "/ru b\n/rp ab1cd\n",
        "schtasks /create /rp ab1cd ",
        "/rp ab1cd ^\n",
        "schtasks /rp ab1cd `\r\n",
        "/rp ^\n",
        "schtasks /create /rp ^\nab1cd ",
        "schtasks /create /rp ^\n^\n",
        "^\n",
        "\"/rp\",\"ab1cd\",",
    ] {
        takes_linear_time("", form, "");
        takes_linear_time("/ru b ", form, " /ru b");
    }
}

/// What norn-collect wrote is known as a placeholder: nothing is replaced or
/// counted again.
#[test]
fn the_masked_password_of_a_scheduled_task_is_not_counted_again() {
    for text in [
        "schtasks /create /ru bob /rp <redacted:password> /sc daily",
        "schtasks /create /ru \"<domain-1>\\<user-1>\" /rp \"<redacted:password>\"",
        "schtasks '/ru','bob','/rp','<redacted:password>'",
        "token=<redacted:token>password=\"<redacted:password>\" next",
    ] {
        same(text);
    }
}

/// A quote that is never closed ends with its line, the last value on a line is
/// one, and every command on a line has its own.
#[test]
fn the_password_of_a_scheduled_task_at_the_end_and_twice_on_a_line() {
    let r = "<redacted:password>";
    for (before, after) in [
        ("schtasks /create /ru bob /RP \"", ""),
        ("schtasks /create /ru bob /rp '", "\r\nschtasks /run"),
        ("schtasks /create /ru bob /rp", ""),
    ] {
        let blank = if before.ends_with("rp") { "\t" } else { "" };
        becomes(
            &format!("{before}{blank}{S}{after}"),
            &format!("{before}{blank}{r}{after}"),
        );
    }
    becomes(
        &format!("schtasks /create /ru a /rp {S} && schtasks /change /tn b /rp \"{S} ä\" & schtasks /create /ru c /rp *"),
        &format!("schtasks /create /ru a /rp {r} && schtasks /change /tn b /rp \"{r}\" & schtasks /create /ru c /rp *"),
    );
    // a letter of several bytes on either side of what is cut out
    becomes(
        &format!("ä schtasks /tn ü /ru zoé /rp é{S}ß\u{a0}é"),
        &format!("ä schtasks /tn ü /ru zoé /rp {r}\u{a0}é"),
    );
}

/// The same for what norn-collect leaves of a property with the id of a merge
/// module: its name, glued to the value before it, and its placeholder.
#[test]
fn a_masked_property_of_a_merge_module_is_not_counted_again() {
    let name = "PASSWORD.1A2B3C4D_0001_4AAA_8BBB_0123456789AB";
    let r = "<redacted:password>";
    for text in [
        format!("token=<redacted:token>{name}={r} next"),
        format!("token=<redacted:token>{name} = \"{r}\" next"),
        format!("token=<redacted:token>{name} is {r}"),
        format!("token=<redacted:token>{name} is \"{r}\""),
        format!("token=<redacted:token>{name}\t{r}"),
        format!("token=<redacted:token>|{name} '{r}'"),
        format!("Property(C): {name} = {r}"),
    ] {
        same(&text);
    }
}

/// An open value of a property with the id of a merge module, in escaped quotes:
/// the search for its end reached into the first letter of the next line, which
/// ended the program when that letter has several bytes.
#[test]
fn an_open_value_before_a_line_that_begins_with_a_long_letter() {
    let r = "<redacted:password>";
    let name = "PASSWORD.1A2B3C4D_0001_4AAA_8BBB_0123456789AB";
    for next in ["\nä", "\n€ x", "\n😀"] {
        for quote in ["\\\"", "\\'", "\\\\\""] {
            becomes(
                &format!("{name}={quote}{S}{next}"),
                &format!("{name}={quote}{r}{next}"),
            );
        }
    }
}

/// UTF-16 behind the text of an ANSI log: a letter such as `ä` does not end what is
/// read there, so nothing of a value stays behind it.
#[test]
fn a_letter_outside_ascii_in_a_value_in_any_encoding() {
    let r = "<redacted:password>";
    for value in ["Zk7#vQäpLm9", "äZk7#vQ2pLm", "Zk7#vQ2pLmüß"] {
        becomes(&format!("{P}={value} next"), &format!("{P}={r} next"));
        becomes(
            &format!("schtasks /create /ru bob /rp \"{value}\" /f"),
            &format!("schtasks /create /ru bob /rp \"{r}\" /f"),
        );
    }
}

// ---- commands over several lines, all switches

/// The places in `form` where a command may go on, `~`, become a blank or the
/// mark of a shell with the end of the line.
fn over_lines(form: &str, value: &str) -> Vec<String> {
    let glue = [" ", " ^\r\n  ", " `\n", "^\n ", " ^\n ^\r\n\t"];
    let form = form.replace('$', value);
    glue.iter().map(|g| form.replace('~', g)).collect()
}

#[test]
fn a_command_over_several_lines_is_one() {
    let r = "<redacted:password>";
    for form in [
        "tool --password~$",
        "tool --password~\"$\"~--quiet",
        "tool -AdminPassword~'$'~/quiet",
        "tool /password:~$",
        "tool --password=~$~--quiet",
        "tool /pass:~$",
        "Set-It (ConvertTo-SecureString~\"$\"~-AsPlainText)",
        "ConvertTo-SecureString~-String~'$'",
        "net user bob~$",
        "net user~bob~\"$\"~/add",
        "net user bob~$~/add",
        "net use X:~\\\\srv\\share~/user:bob~$",
        "net use X:~\\\\srv\\share~/user:^\nbob~$",
        "net~use \\\\srv\\share~\"$\"~/persistent:no",
        "tool -u bob~-p~$",
        "tool -u~bob~-p:^\n$",
        "tool -p~$~-u~bob",
        "tool -p~\"$\"~-u bob",
        "schtasks /create~/ru bob~/rp~$~/f",
    ] {
        for (text, want) in over_lines(form, S).iter().zip(over_lines(form, r)) {
            becomes(text, &want);
        }
    }
    let r = "<redacted:token>";
    for (text, want) in over_lines("tool --token~$~-v", S)
        .iter()
        .zip(over_lines("tool --token~$~-v", r))
    {
        becomes(text, &want);
    }
    // letters of several bytes on both sides of every cut
    for (text, want) in over_lines("ä --password~$~ü", "Kälte-ö7ü")
        .iter()
        .zip(over_lines("ä --password~$~ü", "<redacted:password>"))
    {
        becomes(text, &want);
    }
}

/// The arguments of a script are a list: behind a comma it goes on.
#[test]
fn a_list_of_arguments_goes_on_behind_a_comma() {
    let r = "<redacted:password>";
    for form in [
        "Start-Process tool -ArgumentList '--password',~'$'",
        "Start-Process tool -ArgumentList \"-Password\",~\"$\",~\"-Quiet\"",
        "@('/password' ,~'$')",
        "@('-u',~'bob',~'-p',~'$')",
        "@('-u',~$name,~'-p',~'$')",
        "@('-p',~'$',~'-u',~'bob')",
        "schtasks @('/create',~'/ru',~'bob',~'/rp',~'$',~'/f')",
        "$a = '/create',~'/tn',~$name,~'/ru',~'bob',~'/rp',~'$'",
    ] {
        let form = form.replace("$a", "%a").replace("$name", "%name");
        let fill = |v: &str, glue: &str| {
            let text = form.replace('$', v).replace('~', glue);
            text.replace("%a", "$a").replace("%name", "$name")
        };
        for glue in ["", " ", "\n", "\r\n    ", " `\n  "] {
            becomes(&fill(S, glue), &fill(r, glue));
        }
    }
    for text in [
        // the next switch is no value, and neither is a variable
        "@('-Password', '-User', 'bob')",
        "@('--token',\n '/quiet')",
        "@('-Password', $value)",
        "Param('-Password' 'Folder1234')",
        // ordinary lines that end with a comma
        "schtasks /create /ru bob,\n/rp Folder1234",
        "'-u' and 'bob',\n-p Folder1234",
    ] {
        stays(text);
    }
}

/// Only looks like a command that goes on.
#[test]
fn text_that_does_not_go_on_stays() {
    for text in [
        "tool --password\nFolder1234",
        "tool --password ^x\nFolder1234",
        "tool --password ^ \nFolder1234",
        "tool --password ^\n\nFolder1234",
        "tool --password ^\n --quiet",
        "tool --password `\n /quiet",
        "tool /password: ^\n /quiet",
        // a name in Markdown, the backtick closes it
        "Call it with `--password`\nFolder1234 is next",
        "Set `password=`\nFolder1234 is next",
        "Run `net user bob`\nFolder1234",
        "Give `-u bob` and `-p`\nFolder1234",
        // a log whose line was cut there
        "run tool --password ^\n2026-12-18 10:00:00 Folder1234",
        "run tool --password= ^\n[12-18-2026 10:00:00.000] Folder1234",
        "net user bob ^\nFolder1234 was made",
        "net use X: \\\\srv\\share /user:^\n ^\nFolder1234 /persistent:no",
        // the user belongs to another command
        "tool -u bob\nx -p Folder1234",
        "tool -u bob ^x\nx -p Folder1234",
        "tool -u bob ^\n\n-p Folder1234",
    ] {
        stays(text);
    }
    // so many lines are one command and no more
    let far = |n: usize| format!("tool --password{} ", " ^\n".repeat(n));
    becomes(&(far(8) + S), &(far(8) + "<redacted:password>"));
    stays(&(far(9) + "Folder1234"));
    // the mark behind a value and the lines below it stay
    becomes(
        &format!("tool --password {S}^\n--name Folder1234"),
        "tool --password <redacted:password>^\n--name Folder1234",
    );
}

/// A caret right behind a part of a value: the shell reads both lines as one word.
#[test]
fn a_value_that_goes_on_in_the_next_line_is_masked_as_a_whole() {
    let r = "<redacted:password>";
    for form in [
        "tool --password $ --quiet",
        "tool --password=$",
        "net user bob $ /add",
        "tool -u bob -p $",
        "schtasks /create /ru bob /rp $ /f",
    ] {
        for end in ["\n", "\r\n"] {
            let text = form.replace('$', &format!("Zk7#v^{end}Q2pLm"));
            becomes(&text, &form.replace('$', &format!("{r}^{end}{r}")));
            let text = form.replace('$', &format!("Zk7#v^{end}Q2^{end}pLm"));
            becomes(&text, &form.replace('$', &format!("{r}^{end}{r}^{end}{r}")));
        }
    }
    for rest in [
        "--name Folder1234",
        "/quiet",
        " Folder1234",
        "Folder: x",
        "user=Folder1234",
        "2026-12-18 10:00:00 Folder1234",
        "",
    ] {
        becomes(
            &format!("tool --password {S}^\n{rest}"),
            &format!("tool --password {r}^\n{rest}"),
        );
    }
}

#[test]
fn commands_over_several_lines_take_linear_time() {
    for form in [
        "--password ^\n",
        "--password ^\n^\n",
        "--password ^\nab1cd ",
        "password=^\n",
        "password=`\n",
        "net user ^\n",
        "net user bob ^\nab1cd ",
        "net use \\\\s\\h ^\n/a ",
        "-u ^\n-p ^\n",
        "-p ^\nab1cd ",
        "'-p',\n'ab1cd',\n",
        "'-Password',\n",
        "--password ab1cd^\nab1cd^\n",
        "'a',\n",
        "$a,\n",
        ",\n",
    ] {
        takes_linear_time("", form, "");
        takes_linear_time("-u b ", form, " -u b");
        takes_linear_time("schtasks /create /rp ab1cd ", form, " /rp ab1cd");
    }
}

// ---- UTF-16 text inside an ANSI log

/// What stands behind a character outside Latin-1 is part of the value.
const WIDE_VALUES: [&str; 9] = [
    "Zk7#v\u{416}Q2pLm",
    "Zk7#\u{20AC}vQ2pLm",
    "Zk7#v\u{4E2D}\u{6587}Q2pLm",
    "Zk7#v\u{1F511}Q2pLm",
    "Zk7\u{141}\u{105}#vQ2\u{2022}pLm",
    "\u{416}\u{44F}Zk7#vQ2pLm",
    "\u{E4}Zk7\u{2019}\u{E9}Q2pLm",
    "Zk7#vQ2pLm\u{416}\u{44F}",
    "Zk7#v\u{8020}\u{4E2D}Q2pLm",
];

#[test]
fn a_value_with_letters_of_any_script_in_utf16_behind_ansi() {
    let ansi = |b: &[u8]| {
        let (text, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(b);
        text.into_owned()
    };
    let wide = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let file = |s: &str| format!("{HEAD}{}", ansi(&wide(s)));
    let r = "<redacted:password>";
    for value in WIDE_VALUES {
        for (before, after) in [
            ("Password=", " next\r\nlast line"),
            ("Password=\"", "\" next"),
            (
                "the first line\r\nPassword: ",
                "\r\nthe \u{416}\u{44F} \u{391}\u{8A9E} last line",
            ),
            ("run schtasks /create /ru bob /rp ", " /f"),
            ("Password=", ""),
        ] {
            let text = file(&format!("{before}{value}{after}"));
            let want = file(&format!("{before}{r}{after}"));
            let (m, hits) = mask_text(&text);
            assert_eq!(m, want, "{value}{after}");
            assert_eq!(hits["password"], 1);
            assert_eq!(mask_text(&m).0, want);
        }
        // big endian, where the first letter of the value is Latin
        if !value.starts_with('\u{416}') {
            let big: Vec<u8> = (format!("Password={value} next").encode_utf16())
                .flat_map(u16::to_be_bytes)
                .collect();
            let m = mask_text(&format!("{HEAD}{}", ansi(&big))).0.into_owned();
            assert!(
                m.contains(&ansi(&wide(r))) && !m.contains("Q\x002"),
                "{value}: {m:?}"
            );
        }
        // as a file is read
        let bytes = [
            &encoding_rs::WINDOWS_1252.encode(HEAD).0[..],
            &wide(&format!("Password={value} next")),
        ]
        .concat();
        let (m, _) = clean_text(norn_core::text::decode(&bytes));
        assert!(m.contains(r) && !m.contains("Q2"), "{value}: {m:?}");
    }
    // a second text at an odd place, shorter than what belongs to the first
    let text = file("the first line ") + "{" + &ansi(&wide(&format!("Password={S}")));
    let (m, _) = mask_text(&text);
    assert!(m.ends_with(&ansi(&wide(r))), "{m:?}");
    // half of a letter looks like the end of a line: the lines behind keep their
    // numbers
    let text = file("Password=Zk7#v\u{4E0A}Q2pLm next\r\n") + "ansi\r\n";
    let (m, _) = mask_text(&text);
    assert!(
        m.contains(&ansi(&wide(r))) && !m.contains("Q\x002"),
        "{m:?}"
    );
    assert_eq!(m.lines().count(), text.lines().count());
    // nothing to replace: not a byte is different
    for text in WIDE_VALUES {
        let text = file(&format!("a line with {text} in it\r\n"));
        assert_eq!(mask_text(&text).0, text);
    }
}

/// Random bytes with pieces of commands and of UTF-16 between them, always the same.
fn random_files(n: usize) -> impl Iterator<Item = Vec<u8>> {
    let pieces = [
        "password=",
        "Zk7#vQ2",
        "\r\n",
        "\"",
        "\u{416}",
        "\u{4E0A}",
        "\u{1F511}",
        "--token ",
        "^\n",
        "net user bob ",
    ];
    let mut x = 0x2545_F491_4F6C_DD1D_u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as usize
    };
    (0..n).map(move |_| {
        let mut b = Vec::new();
        for _ in 0..next() % 24 {
            match next() % 4 {
                0 => b.push(next() as u8),
                1 => b.extend([next() as u8, 0]),
                2 => b.push(b" aP=\n\0"[next() % 6]),
                _ => {
                    let piece = pieces[next() % pieces.len()];
                    b.extend(piece.encode_utf16().flat_map(u16::to_le_bytes));
                }
            }
        }
        b
    })
}

#[test]
fn random_bytes_are_read_and_keep_their_lines() {
    let lines = |s: &str| s.bytes().filter(|b| *b == b'\n').count();
    for data in random_files(20_000) {
        let (text, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(&data);
        let (m, _) = mask_text(&text);
        assert!(lines(&m) >= lines(&text), "{text:?}: {m:?}");
        let _ = mask_text(&norn_core::text::decode(&data));
    }
}

#[test]
fn utf16_in_ansi_takes_linear_time() {
    for form in [
        "a\0",
        "\0",
        "a\0\0",
        "a\0\u{16}\u{4}",
        "\u{16}\u{4}\0",
        "a\0= ",
        "a\0\0\u{D8}",
        "p\0w\0d\0=\0\u{16}\u{4}",
        "a\0 b",
        "aaaa\0",
    ] {
        takes_linear_time("", form, "");
        takes_linear_time("a\0b\0c\0d\0e\0f\0g\0h\0i\0", form, "x\0");
    }
}

/// Parts of a record that change without a hit are taken as well.
#[test]
fn a_part_that_changes_without_a_hit_is_taken() {
    let part = |v: &str| (String::new(), v.to_string());
    let url = |kind: &str| format!("https://ann:<redacted:{kind}>@h.example/x");
    let (texts, hits) = norn_core::secrets::mask_parts(&[part(&url("password"))]).unwrap();
    assert_eq!(texts, [url("url-password")]);
    assert!(hits.is_empty());
}

/// A value that was cut off, and the sentence of the installer on the line below: its
/// quote opens the next value, also when that begins like the text behind a closing one.
#[test]
fn an_open_value_above_a_changed_property_ends_with_its_line() {
    for value in [" Tail9x b", ", Tail9x b", ")Tail9x b"] {
        becomes(
            &format!("{P}='{S} a\nPROPERTY CHANGE: Adding PASSWORD property. Its value is '{value}'."),
            &format!("{P}='<redacted:{P}>\nPROPERTY CHANGE: Adding PASSWORD property. Its value is '<redacted:{P}>'."),
        );
    }
}

/// The same for a pair on the line below, where its line is cut off behind the quote.
#[test]
fn an_open_value_above_a_pair_that_is_cut_off_ends_with_its_line() {
    for end in ["", ")", " "] {
        becomes(
            &format!("{P}=\"{S} a\nname='token' value=\"{end}"),
            &format!("{P}=\"<redacted:{P}>\nname='token' value=\"{end}"),
        );
    }
}
