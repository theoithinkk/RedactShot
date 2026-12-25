//! QR codes.
//!
//! A code is a word, like OCR text: its payload and its box. The payload is untrusted: it is only ever shown as text,
//! never opened, and never logged.

use super::text::{find_all, ignore_case, is_digit, is_match, is_space, regex, split};
use super::{boxes_for, detect, looks_like_secret, norm, norm_terms, term_hits};
use crate::{Found, Line, Word};
use fancy_regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use unicode_general_category::{GeneralCategory, get_general_category};

/// Stands in for the payload.
pub const UNREADABLE: &str = "[unreadable QR code]";
pub const UNREADABLE_REASON: &str = "QR code that could not be read";

/// Named secrets: ?token=..., "password": "...". Unlike on a page, there are no buttons to confuse these with.
static NAMED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    ignore_case(concat!(
        r"(?:token|secret|passw(?:or)?d|pwd|passcode|(?:api|access|private)[-_ ]?key|signature|credential",
        r#"|session[-_]?id|(?<![a-zıİ])(?:sig|auth|otp))s?["']?\s*[=:]\s*["']?[^\s"'&;,]"#
    ))
});
static WIFI_PASSWORD: LazyLock<Regex> = LazyLock::new(|| ignore_case(r"wifi:(?:.*;)?p:[^;]"));
static URL_BEFORE_QUERY: LazyLock<Regex> = LazyLock::new(|| regex(r"\w+://[^\s?#]*"));
static NOT_IN_WORDS: LazyLock<Regex> = LazyLock::new(|| regex(r"[\W_]+"));

/// One line of visible text. Bidi overrides and zero-width characters could make a link look like a different one, so
/// they are removed; line breaks and other control characters become spaces.
pub fn clean_payload(text: &str) -> String {
    use GeneralCategory::*;
    let visible = |c| match get_general_category(c) {
        Control => Some(' '),
        Format | Unassigned | PrivateUse | Surrogate => None,
        _ => Some(c),
    };
    let text: String = text.chars().filter_map(visible).collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Undo percent-encoding. Bytes that are not UTF-8 become replacement characters.
fn unquote(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for run in text.as_bytes().chunk_by(|a, b| a.is_ascii() == b.is_ascii()) {
        out.push_str(&String::from_utf8_lossy(&unquote_bytes(run)));
    }
    out
}

fn unquote_bytes(text: &[u8]) -> Vec<u8> {
    let hex = |at: usize| text.get(at).and_then(|&c| char::from(c).to_digit(16));
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        if let (b'%', Some(high), Some(low)) = (text[at], hex(at + 1), hex(at + 2)) {
            out.push((high * 16 + low) as u8);
            at += 3;
        } else {
            out.push(text[at]);
            at += 1;
        }
    }
    out
}

/// Why a cleaned payload must be hidden; empty for an ordinary link.
pub fn qr_reasons(payload: &str, terms: &[String]) -> BTreeSet<String> {
    // Twice, because a link carried inside another link is encoded twice.
    let decoded = clean_payload(&unquote(&unquote(payload)));
    let mut reasons = text_reasons(payload, terms);
    if decoded != payload {
        reasons.extend(text_reasons(&decoded, terms));
    }
    reasons
}

fn text_reasons(text: &str, terms: &[String]) -> BTreeSet<String> {
    let mut reasons = BTreeSet::new();
    let mut add = |reason: &str| {
        reasons.insert(reason.to_owned());
    };
    if text.to_lowercase().contains("otpauth") {
        add("MFA seed");
    }
    if is_match(&WIFI_PASSWORD, text) {
        add("Wi-Fi password");
    }
    if is_match(&NAMED_SECRET, text) {
        add("password or token");
    }
    let words = text.split(is_space).filter(|word| !word.is_empty()).enumerate();
    let words: Line =
        words.map(|(i, word)| Word { text: word.to_owned(), x: i as f64, y: 0.0, w: 1.0, h: 1.0 }).collect();
    let size = (words.len() as i32 + 1, 2);
    for (_, found) in detect(&[words], size, terms) {
        found.split(", ").for_each(&mut add);
    }
    let parts: Vec<String> = split(&NOT_IN_WORDS, text).into_iter().map(norm).collect();
    if !term_hits(&parts, &norm_terms(terms)).is_empty() {
        add("user term");
    }
    if holds_random_value(text) {
        add("secret key or token");
    }
    reasons
}

/// Random-looking values, but not in a link's path: a form or document link has a long ID there.
fn holds_random_value(text: &str) -> bool {
    let mut start = 0;
    let mut outside = String::new();
    for path in find_all(&URL_BEFORE_QUERY, text) {
        outside.push_str(&text[start..path.start]);
        outside.push(' ');
        start = path.end;
    }
    outside.push_str(&text[start..]);
    let mut tokens = outside.split(|c: char| !c.is_ascii_alphanumeric()).filter(|token| token.len() >= 16);
    tokens.any(|token| looks_like_secret(token) && !is_word_and_year(token))
}

/// autumnfestival2026
fn is_word_and_year(token: &str) -> bool {
    let word = token.trim_end_matches(is_digit);
    token.len() - word.len() == 4 && word.bytes().all(|c| c.is_ascii_alphabetic())
}

/// A box over the whole code for every payload that must be hidden, in the format of detect(). A code that could not
/// be read may hold anything, so it is hidden too.
pub fn detect_qr(codes: &[Word], size: (i32, i32), terms: &[String]) -> Vec<Found> {
    let mut boxes = Vec::new();
    for code in codes {
        let reasons: Vec<String> = if code.text == UNREADABLE {
            vec![UNREADABLE_REASON.to_owned()]
        } else {
            qr_reasons(&code.text, terms).iter().map(|reason| format!("{reason} in QR code")).collect()
        };
        let hits = reasons.iter().map(|reason| (0, 0, 0, reason.as_str())).collect();
        boxes.extend(boxes_for(&[vec![code.clone()]], hits, size));
    }
    boxes
}

/// Lines for the Text view with each code's payload as its own line, instead of the stray characters OCR reads in its
/// squares.
pub fn add_qr_lines(mut lines: Vec<Line>, codes: &[Word]) -> Vec<Line> {
    let in_code = |word: &Word| {
        let (x, y) = (word.x + word.w / 2.0, word.y + word.h / 2.0);
        codes.iter().any(|code| code.x <= x && x <= code.x + code.w && code.y <= y && y <= code.y + code.h)
    };
    lines.iter_mut().for_each(|words| words.retain(|word| !in_code(word)));
    lines.retain(|words| !words.is_empty());
    lines.extend(codes.iter().map(|code| vec![code.clone()]));
    lines
}
