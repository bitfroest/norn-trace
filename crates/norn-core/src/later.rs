//! Texts that are shortened after the names in them are masked.
//!
//! What reads a file does not know the names yet. A text it cut would lose the
//! last letters of a name at its end, and the rest is no longer found. So it only
//! says where the text ends ([`cut_later`]), and what shows it cuts it there behind
//! the masking ([`finish`]). The marks may stand anywhere in a longer text.

use crate::model::cut;

/// First of the characters that begin such a text; the number behind it is the
/// length. Private characters: no text of a log holds them.
const BEGIN: u32 = 0x10_0000;
/// Longest text that can be cut later.
const MAX: usize = 0xF000;
/// Ends a text that is here as a whole, or one whose end is missing.
const END: char = '\u{10FFFC}';
const END_CUT: char = '\u{10FFFD}';

/// So many times the length is kept, for texts that get shorter when names are
/// masked, and [`EDGE`] more. The end of the rest is never shown.
const TIMES: usize = 4;

/// Longer than any name: where the text was cut while reading, so much of its end
/// goes before it is shown.
pub const EDGE: usize = 256;

/// The text, to be cut to `max` characters by [`finish`]. `more` stands behind it
/// when something is cut.
pub fn cut_later(s: &str, max: usize, more: &str) -> String {
    cut_later_within(s, max, TIMES, more)
}

/// The same with `times` the length kept.
pub fn cut_later_within(s: &str, max: usize, times: usize, more: &str) -> String {
    let max = max.min(MAX);
    let own = |c: char| c as u32 >= BEGIN;
    if s.chars().nth(max).is_none() {
        return s.replace(own, "");
    }
    let begin = char::from_u32(BEGIN + max as u32).unwrap_or(END);
    let keep = s.char_indices().nth(max * times + EDGE);
    let (text, end) = match keep {
        Some((n, _)) => (&s[..n], END_CUT),
        None => (s, END),
    };
    format!("{begin}{}{end}{more}{END}", text.replace(own, ""))
}

/// Cut every text of [`cut_later`] in `s`, whose names were masked before (or are
/// shown).
pub fn finish(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find(|c: char| c as u32 >= BEGIN) {
        out.push_str(&rest[..at]);
        let mark = rest[at..].chars().next().unwrap_or(END);
        let text = &rest[at + mark.len_utf8()..];
        rest = text;
        let parts = text.find([END, END_CUT]).and_then(|n| {
            let whole = text[n..].starts_with(END);
            let more = &text[n + END.len_utf8()..];
            let end = more.find(END)?;
            Some((
                &text[..n],
                whole,
                &more[..end],
                &more[end + END.len_utf8()..],
            ))
        });
        let Some((text, whole, more, behind)) = parts.filter(|_| mark < END) else {
            continue; // a character of the log itself
        };
        let max = (mark as u32 - BEGIN) as usize;
        let shown = if whole {
            cut(text, max)
        } else {
            let len = text.chars().count().saturating_sub(EDGE);
            cut(text, len.min(max))
        };
        out.push_str(&shown);
        if !whole || shown.len() < text.len() {
            out.push_str(more);
        }
        rest = behind;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_cut_behind_the_masking() {
        let name = "wwolfgang";
        let mask = |s: &str| s.replace(name, "<user-1>");
        // the name begins five letters before the place
        let text = format!("{} {name} done", "x".repeat(14));
        let later = format!("said: {} (line 4)", cut_later(&text, 20, " …"));
        // names shown: as if it was cut at once
        assert_eq!(
            finish(&later),
            format!("said: {} wwolf … (line 4)", "x".repeat(14))
        );
        // half a placeholder is none
        assert_eq!(
            finish(&mask(&later)),
            format!("said: {}  … (line 4)", "x".repeat(14))
        );
        // short enough once it is masked
        let text = format!("{name} {name} ä");
        assert_eq!(
            finish(&mask(&cut_later(&text, 20, " …"))),
            "<user-1> <user-1> ä"
        );
        assert_eq!(cut_later("short ö", 7, " …"), "short ö");
    }

    /// Where not all of it was kept, the end may hold a part of a name.
    #[test]
    fn a_long_text_loses_its_end() {
        let name = "wwolfgang";
        let mask = |s: &str| s.replace(name, "<user-1>");
        for n in 0..12 {
            let text = format!("{}{}", "ö".repeat(n), format!("{name} ").repeat(400));
            let later = cut_later(&text, 200, "…");
            assert!(later.chars().count() < 200 * TIMES + EDGE + 5);
            let shown = finish(&mask(&later));
            assert!(shown.ends_with('…') && !shown.contains("ww"), "{shown}");
            assert!(shown.chars().count() <= 201);
            let raw = finish(&later);
            assert_eq!(
                raw,
                format!("{}…", text.chars().take(200).collect::<String>())
            );
        }
    }

    /// Long names make the text so much shorter that its end would be shown.
    #[test]
    fn a_text_full_of_long_names_shows_no_part_of_one() {
        let name = "w".repeat(60);
        let mask = |s: &str| s.replace(&name, "<user-1>");
        for n in 0..70 {
            let text = format!("{}{}", "x".repeat(n), format!("{name} ").repeat(60));
            let shown = finish(&mask(&cut_later(&text, 200, "…")));
            assert!(shown.ends_with('…') && !shown.contains('w'), "{shown}");
        }
    }

    #[test]
    fn marks_in_a_log_mean_nothing() {
        let odd = [
            "\u{100005}abc",
            "a\u{10FFFC}b",
            "\u{100001}\u{10FFFD}",
            "\u{10FFFD}",
        ];
        for text in odd {
            let shown = finish(text);
            assert!(!shown.contains(|c: char| c as u32 >= BEGIN), "{shown:?}");
        }
        let text = format!("{}{END}{}", "a".repeat(5), "b".repeat(9));
        assert_eq!(finish(&cut_later(&text, 8, "")), "aaaaabbb");
        assert_eq!(
            finish(&format!(
                "{} and {}",
                cut_later("aaaa", 2, "."),
                cut_later("bbbb", 3, ".")
            )),
            "aa. and bbb."
        );
        // one in a short text does not take what stands behind it
        let short = cut_later("a\u{100001}b\u{10FFFC}", 9, "");
        let line = format!("{short} (line 1), {} (line 2)", cut_later("cccc", 2, "."));
        assert_eq!(finish(&line), "ab (line 1), cc. (line 2)");
    }
}
