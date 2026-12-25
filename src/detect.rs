//! Detection rules: OCR words in, boxes out.
//!
//! Everything here is pure, which keeps the rules testable without OCR, and it is the part worth reading first.
//!
//! A line is a list of words; a word is its text and its box in pixels of the captured crop. Whole OCR words are
//! redacted, never slices of a word, so a partly wrong match still covers the full value.

mod payload;
mod repair;
mod text;
mod tokens;

pub use payload::{UNREADABLE, UNREADABLE_REASON, add_qr_lines, clean_payload, detect_qr, qr_reasons};
pub use repair::{fill_gaps, join_rows, ocr_text};

use crate::{Found, Line, PxBox, Word};
use fancy_regex::Regex;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::ops::Range;
use std::sync::LazyLock;
use text::{digit_value, find_all, find_groups, ignore_case, is_alnum, is_digit, is_match, is_word, length};
use text::{regex, similarity, slice, split};

/// Pixels of margin around each word box, so anti-aliased glyph edges are covered.
pub const PAD: i32 = 3;

/// Generic labels such as "access key" or "password" are left out on purpose: they also appear on buttons
/// ("Create access key"), and the word after a button is not a secret.
const LABELS: [&str; 12] = [
    "access key id",
    "secret access key",
    "session token",
    "account id",
    "account number",
    "canonical user id",
    "root user email",
    "email address",
    "phone number",
    "mfa device",
    "account name",
    "public ipv4", // OCR sometimes drops an IP's dots; the label still finds it
];

/// (reason, regex) for each label. That the label must be whole words is checked by is_whole(): without lookaround
/// in the pattern, the regex crate's linear engine runs it, which is several times faster.
static LABEL_RULES: LazyLock<Vec<(String, Regex)>> = LazyLock::new(|| {
    LABELS.iter().map(|label| (format!("value of '{label}'"), ignore_case(&label.replace(' ', r"\s+")))).collect()
});

/// 4-4-4 grouping: a hyphen (OCR may space it) or a space.
const SEP: &str = r"(?:\s?[-\u{2010}-\u{2015}]\s?|\s)?";

/// Which copy of the line a rule reads. The copies differ in single ASCII characters only, so match offsets line
/// up with the words in all three.
enum Reads {
    Raw,
    /// OCR often reads I as l or |. Access key IDs are uppercase, so match them on an uppercased copy.
    Upper,
    /// With letters that OCR confused with digits put right.
    Digits,
}

struct Pattern {
    reason: &'static str,
    regex: Regex,
    reads: Reads,
    /// An extra check on the matched text.
    check: fn(&str) -> bool,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let rule = |reason, regex, reads, check| Pattern { reason, regex, reads, check };
    let any: fn(&str) -> bool = |_| true;
    vec![
        rule(
            "AWS access key ID",
            // 16 characters after the prefix; OCR can add or drop some.
            regex(concat!(
                r"(?<![A-Z0-9])(?:A[KS][IL1]A|A[IL1]DA|AR[O0]A|A[IL1]PA|ANPA|ANVA|AGPA|ABIA|ACCA)",
                r"[A-Z0-9]{12,20}(?![A-Z0-9])"
            )),
            Reads::Upper,
            any,
        ),
        rule("AWS account ID", regex(&format!(r"(?<!\d)\d{{4}}{SEP}\d{{4}}{SEP}\d{{4}}(?!\d)")), Reads::Digits, any),
        rule(
            "ARN",
            // OCR sometimes reads "rn" as "m", hence "am:aws", or drops "aws:iam" and leaves the colons and the
            // account ID. The ARN runs until the colons stop.
            regex(r"(?i)(?<!\w)(?:arn|am)\s?:\s?(?:aws[\w-]*|(?=[\s:]*\d{12}))(?:\s?:\s?[^\s:]*)*"),
            Reads::Raw,
            any,
        ),
        rule("email address", regex(r"[\w.+%-]+\s?@\s?[\w-]+(?:\s?\.[\w-]+)*"), Reads::Raw, any),
        rule("public IP address", regex(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)"), Reads::Raw, is_public_ip),
        rule(
            "phone number",
            regex(concat!(
                r"(?<![\w+])(?:",
                r"\+\d{1,3}(?:[\s.-]?\(?\d{1,4}\)?){2,5}", // international: requires the leading +
                r"|\(\d{3}\)\s?\d{3}[\s.-]\d{4}",          // (206) 555-0100
                r"|\d{3}[.-]\d{3}[.-]\d{4}",               // 206-555-0100; dates are 4-2-2 so never match
                r")(?!\w)"
            )),
            Reads::Raw,
            |text| (8..=15).contains(&text.chars().filter(|&c| is_digit(c)).count()),
        ),
        rule(
            "key fingerprint",
            regex(r"(?i)(?<![0-9a-f:])[0-9a-f]{2}(?:\s?:\s?[0-9a-f]{2}){7,}(?![0-9a-f])"),
            Reads::Raw,
            any,
        ),
    ]
});

/// Where a value starts inside a word: KEY=value, or "key":"value" in JSON without spaces.
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| regex(r#"=|["'\u{201c}\u{201d}]:"#));
static CAP_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"[A-Z][a-z]{2,}"));

/// Issuer ranges with the lengths they use: Visa, Mastercard, American Express, Diners, JCB, Discover, UnionPay,
/// Maestro.
static ISSUER: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"^(?:4\d{12}(?:\d{3}){0,2}|(?:5[1-5]\d\d|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)\d{12}|3[47]\d{13}",
        r"|3(?:0[0-5]|[689]\d)\d{11}|35(?:2[89]|[3-8]\d)\d{12}|6(?:011|4[4-9]\d|5\d\d|2\d\d)\d{12}(?:\d{3})?",
        r"|(?:5018|5020|5038|5893|6304|6759|676[1-3])\d{9,15})$"
    ))
});
static CARD: LazyLock<Regex> = LazyLock::new(|| regex(&format!(r"(?<![\w.])(?=(\d(?:{SEP}\d){{12,18}}))")));
static CARD_GROUPS: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^(?:\d{4}(\D+)\d{4}\1\d{4}\1\d{4}|\d{4}(\D+)\d{6}\2\d{5})$"));

/// Words `first` to `last` of a line, and why they must be hidden.
type Hit<'a> = (usize, usize, usize, &'a str);

/// (x0, y0, x1, y1) before rounding.
type Rect = (f64, f64, f64, f64);

/// A line with its words joined by single spaces, and the byte range each word has in that text.
struct Row<'a> {
    words: &'a [Word],
    text: String,
    spans: Vec<(usize, usize)>,
}

impl<'a> Row<'a> {
    fn new(words: &'a [Word]) -> Self {
        let mut text = String::new();
        let mut spans = Vec::with_capacity(words.len());
        for (i, word) in words.iter().enumerate() {
            if i > 0 {
                text.push(' ');
            }
            spans.push((text.len(), text.len() + word.text.len()));
            text.push_str(&word.text);
        }
        Row { words, text, spans }
    }

    /// First and last index of the words a byte range touches.
    fn words_in(&self, start: usize, end: usize) -> (usize, usize) {
        let touched = |&(from, to): &(usize, usize)| from < end && to > start;
        let first = self.spans.iter().position(touched);
        let last = self.spans.iter().rposition(touched);
        first.zip(last).expect("a match covers no word")
    }

    /// The text of words `first` to `last`.
    fn text_of(&self, first: usize, last: usize) -> &str {
        slice(&self.text, self.spans[first].0, self.spans[last].1)
    }

    /// What is left of word `last` after a match that ends at `end`.
    fn rest_of(&self, last: usize, end: usize) -> &str {
        slice(&self.text, end, self.spans[last].1)
    }
}

/// A run of words without a column break.
struct Run {
    line: usize,
    first: usize,
    last: usize,
    rect: Rect,
}

/// Public addresses only: private VPC ranges, loopback and 0.0.0.0 stay readable.
fn is_public_ip(text: &str) -> bool {
    let Ok(ip) = text.parse::<Ipv4Addr>() else { return false };
    let reserved = match ip.octets() {
        [0, ..] | [240..=255, ..] => true,
        [100, 64..=127, ..] => true, // carrier-grade NAT
        [192, 0, 0, host] => !matches!(host, 9 | 10),
        [198, 18 | 19, ..] => true, // benchmarking
        _ => false,
    };
    !(reserved || ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation())
}

/// Undo OCR letter-for-digit swaps inside mostly-digit runs (1234567B9O12 -> 123456789012).
///
/// The output has the same length as the input, so match offsets still line up with words.
pub fn fix_digits(text: &str) -> String {
    let in_run = |c: char| c.is_ascii_alphanumeric() || c == '|';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let end = rest.find(|c| in_run(c) != in_run(first)).unwrap_or(rest.len());
        let (run, after) = rest.split_at(end);
        let digits = run.bytes().filter(u8::is_ascii_digit).count();
        if in_run(first) && run.len() >= 4 && digits as f64 >= 0.6 * run.len() as f64 {
            out.extend(run.chars().map(digit_for_lookalike));
        } else {
            out.push_str(run);
        }
        rest = after;
    }
    out
}

/// Letters OCR confuses with digits; only applied inside runs that are mostly digits.
fn digit_for_lookalike(c: char) -> char {
    match c {
        'O' | 'o' => '0',
        'I' | 'l' | '|' => '1',
        'S' => '5',
        'B' => '8',
        _ => c,
    }
}

/// True for policy and role names like AmazonEC2FullAccess: capitalised words plus short acronyms. Random keys
/// essentially never decompose this way.
fn camel_name(token: &str) -> bool {
    let pieces = split(&CAP_WORD, token);
    let in_words = length(token) - pieces.iter().map(|piece| length(piece)).sum::<usize>();
    let is_acronym = |piece: &&str| piece.len() <= 4 && piece.bytes().all(|c| matches!(c, b'A'..=b'Z' | b'0'..=b'9'));
    pieces.len() > 2 && in_words as f64 >= 0.6 * length(token) as f64 && pieces.iter().all(is_acronym)
}

/// Secret keys, session tokens and hex IDs, but not ordinary words, paths or policy names.
fn looks_like_secret(token: &str) -> bool {
    let count = |kind: fn(char) -> bool| token.chars().filter(|&c| kind(c)).count();
    let (upper, lower, digits) = (count(char::is_uppercase), count(char::is_lowercase), count(is_digit));
    if upper == 0 && lower == 0 {
        return false; // pure numbers are the account-ID and phone rules' business
    }
    if token.contains('/') && (upper == 0 || lower == 0) {
        return false; // a lowercase path, not base64
    }
    if digits == 0 && (upper < 2 || lower < 2) {
        return false; // one long word; a digit-free key fragment still mixes case heavily
    }
    !camel_name(token)
}

/// How often neighbouring letters and digits differ in kind (upper, lower, digit), from 0 to 1. Random base62 text
/// averages 0.62; words, dates and IDs like "lab-2026" stay under 0.2, CamelCase under 0.4.
fn changes(text: &str) -> f64 {
    let kind = |c| if is_digit(c) { 'd' } else if c.is_uppercase() { 'u' } else { 'l' };
    let kinds: Vec<char> = text.chars().filter(|&c| is_alnum(c)).map(kind).collect();
    let changed = kinds.windows(2).filter(|pair| pair[0] != pair[1]).count();
    changed as f64 / kinds.len().max(2) as f64
}

fn is_random(text: &str) -> bool {
    changes(text) >= 0.3 && !camel_name(text)
}

/// A long random token with hyphens, dots or underscores in it. OCR often loses or misreads the prefix that names a
/// token's type, and this is what is left. UUIDs and resource IDs have only one letter case.
fn is_scrambled(text: &str) -> bool {
    text.chars().filter(|&c| is_alnum(c)).count() >= 20
        && text.chars().any(is_digit)
        && text.chars().any(char::is_uppercase)
        && text.chars().any(char::is_lowercase)
        && changes(text) >= 0.45
}

fn luhn(digits: &str) -> bool {
    let sum: u32 = (digits.chars().rev().enumerate())
        .map(|(i, c)| match digit_value(c) * (1 + i as u32 % 2) {
            two_digits @ 10.. => two_digits - 9,
            digit => digit,
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Byte ranges of payment card numbers.
///
/// A bare run of digits must pass the Luhn check, or one number in ten that starts like a card would match. Digits
/// printed in a card's own groups (4-4-4-4, or 4-6-5 for American Express) do not have to: one digit misread by OCR
/// breaks the check, and little else is written that way.
fn card_spans(text: &str) -> Vec<(usize, usize)> {
    find_groups(&CARD, text).filter_map(|group| card_at(text, group.start, group.end)).collect()
}

/// The longest card number that starts at `start`, if there is one.
fn card_at(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let digits: Vec<(usize, char)> = slice(text, start, end).char_indices().filter(|&(_, c)| is_digit(c)).collect();
    (13..=digits.len()).rev().find_map(|count| {
        let (last, c) = digits[count - 1];
        let end = start + last + c.len_utf8();
        let number: String = digits[..count].iter().map(|&(_, c)| c).collect();
        let is_card = !slice(text, end, text.len()).starts_with(is_word)
            && is_match(&ISSUER, &number)
            && (luhn(&number) || is_match(&CARD_GROUPS, slice(text, start, end)));
        is_card.then_some((start, end))
    })
}

/// Regex rules over the joined line, so a match OCR split into several words hits them all.
fn pattern_hits(row: &Row) -> Vec<(usize, usize, &'static str)> {
    let mut hits = Vec::new();
    let upper = row.text.to_ascii_uppercase().replace('|', "I");
    let digits = fix_digits(&row.text);
    for Pattern { reason, regex, reads, check } in PATTERNS.iter() {
        let text = match reads {
            Reads::Raw => &row.text,
            Reads::Upper => &upper,
            Reads::Digits => &digits,
        };
        for found in find_all(regex, text) {
            if !check(slice(text, found.start, found.end)) {
                continue;
            }
            let (first, last) = row.words_in(found.start, found.end);
            hits.push((first, last, *reason));
            if *reason == "ARN" {
                // ARNs never contain spaces, so words after one in the same cell are an ARN that OCR split (seen
                // live: an MFA device name's tail stayed readable). A separate box, so it can be turned off on its
                // own.
                let end = run_end(row.words, last, row.words[last].h);
                if end > last {
                    hits.push((last + 1, end, "rest of a split ARN"));
                }
            }
        }
    }
    for (start, end) in card_spans(&digits) {
        let (first, last) = row.words_in(start, end);
        hits.push((first, last, "payment card number"));
    }
    let secrets = row.words.iter().enumerate().filter(|(_, word)| holds_secret(&word.text));
    hits.extend(secrets.map(|(i, _)| (i, i, "secret key or token")));
    hits
}

/// The whole word, or the value in KEY=value, must be key-like. Hyphenated resource IDs (i-0abc..., vol-...) are not
/// secrets and are everywhere in console screenshots, so they stay readable.
fn holds_secret(word: &str) -> bool {
    let in_token = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '+' | '=');
    let trim = |part: &'_ str| -> String { part.trim_matches(|c| !in_token(c)).to_owned() };
    let is_token = |token: &str| token.len() >= 16 && token.chars().all(in_token) && looks_like_secret(token);
    if is_token(&trim(word)) {
        return true;
    }
    if word.contains("://") {
        return false;
    }
    split(&ASSIGN, word).into_iter().map(trim).any(|token| is_token(&token) || is_scrambled(&token))
}

/// Comparison form for user terms: lowercase, digits fixed, only letters, digits, @ and dot.
pub fn norm(text: &str) -> String {
    let kept = |c: &char| matches!(c, 'a'..='z' | '0'..='9' | '@' | '.');
    fix_digits(text).to_lowercase().chars().filter(kept).collect()
}

/// Terms in their comparison form, without the empty and repeated ones.
fn norm_terms(terms: &[String]) -> BTreeSet<String> {
    terms.iter().map(|term| norm(term)).filter(|term| !term.is_empty()).collect()
}

/// Windows of 1-5 consecutive words that contain a user term or nearly equal it. Both sides are in comparison form.
fn term_hits(words: &[String], terms: &BTreeSet<String>) -> Vec<(usize, usize)> {
    let mut candidates = Vec::new();
    for term in terms {
        for i in 0..words.len() {
            let mut window = String::new();
            for (j, word) in words.iter().enumerate().skip(i).take(5) {
                window.push_str(word);
                let score = term_score(&window, term, i == j);
                if score >= 0.85 {
                    candidates.push((-score, j - i, i, j));
                }
            }
        }
    }
    // Best and tightest windows first, so a neighbouring word is not dragged into the box.
    candidates.sort_by(|a, b| order(a.0, b.0).then((a.1, a.2).cmp(&(b.1, b.2))));
    let mut taken = vec![false; words.len()];
    let mut hits = Vec::new();
    for (_, _, i, j) in candidates {
        if !taken[i..=j].contains(&true) {
            taken[i..=j].fill(true);
            hits.push((i, j));
        }
    }
    hits
}

fn term_score(window: &str, term: &str, one_word: bool) -> f64 {
    let contained = if term.len() < 4 { one_word && window == term } else { window.contains(term) };
    if contained {
        1.0
    } else if term.len() < 4 {
        0.0 // short terms: whole words only
    } else {
        similarity(window, term, 0.85)
    }
}

fn order(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}

fn gap(a: &Word, b: &Word) -> f64 {
    b.x - (a.x + a.w)
}

/// Last index of the run of words from `start`; a gap over 3 text heights is a column break.
fn run_end(words: &[Word], start: usize, height: f64) -> usize {
    let mut end = start;
    while end + 1 < words.len() && gap(&words[end], &words[end + 1]) <= 3.0 * height {
        end += 1;
    }
    end
}

/// First index of the run of words that ends at `end` (the mirror of run_end).
fn run_start(words: &[Word], end: usize, height: f64) -> usize {
    let mut start = end;
    while start > 0 && gap(&words[start - 1], &words[start]) <= 3.0 * height {
        start -= 1;
    }
    start
}

/// Height of the tallest word.
fn tallest(words: &[Word]) -> f64 {
    words.iter().map(|word| word.h).fold(0.0, f64::max)
}

/// A label heads a field ("Account ID", "AWS account ID:"). The same words inside a sentence ("...code from an MFA
/// device. Each user can...") are prose, and what follows is not a value.
fn is_field_label(words: &[Word], first: usize, last: usize, height: f64) -> bool {
    let starts_field = first - run_start(words, first, height) <= 2;
    let ends_sentence = words[last].text.ends_with(['.', ',', ';', '?', '!']);
    starts_field && !ends_sentence
}

/// No letter, digit or underscore touches the match.
fn is_whole(text: &str, found: &Range<usize>) -> bool {
    !slice(text, 0, found.start).ends_with(is_word) && !slice(text, found.end, text.len()).starts_with(is_word)
}

/// Values beside a field label: right of it on the same OCR line, else on the line below.
fn label_hits(rows: &[Row]) -> Vec<Hit<'static>> {
    let mut hits = Vec::new();
    for (line, row) in rows.iter().enumerate() {
        for (reason, regex) in LABEL_RULES.iter() {
            for found in find_all(regex, &row.text).filter(|found| is_whole(&row.text, found)) {
                let (first, last) = row.words_in(found.start, found.end);
                let height = tallest(&row.words[first..=last]);
                if !is_field_label(row.words, first, last, height) {
                    continue;
                }
                let next = last + 1;
                if starts_value(row.rest_of(last, found.end)) {
                    // KEY=value: the value starts inside the label's own last word. Seen with terminal text, where
                    // OCR reads the underscores of AWS_SECRET_ACCESS_KEY=... as spaces.
                    hits.push((line, last, run_end(row.words, last, height), reason.as_str()));
                } else if next < row.words.len() && gap(&row.words[last], &row.words[next]) <= 3.0 * height {
                    hits.push((line, next, run_end(row.words, next, height), reason.as_str()));
                } else {
                    let label = rect_of(&row.words[first..=last]);
                    hits.extend(values_below(rows, label, height).map(|(line, a, b)| (line, a, b, reason.as_str())));
                }
            }
        }
    }
    hits
}

/// An = or : with a word after it, whatever punctuation is around them.
fn starts_value(text: &str) -> bool {
    let punctuation = slice(text, 0, text.find(is_word).unwrap_or(0));
    punctuation.contains(['=', ':'])
}

/// The runs of words under a label, on the nearest line below it that has any.
fn values_below(rows: &[Row], label: Rect, height: f64) -> impl Iterator<Item = (usize, usize, usize)> {
    let (left, top, right, _) = label;
    let is_under = move |word: &Word| word.x < right && word.x + word.w > left;
    let nearest = (rows.iter().enumerate())
        .map(|(line, row)| (rect_of(row.words).1, line)) // an empty line is infinitely far down
        .filter(|&(y, _)| top + 0.5 * height <= y && y <= top + 2.5 * height)
        .filter(|&(_, line)| rows[line].words.iter().any(is_under))
        .min_by(|a, b| order(a.0, b.0).then(a.1.cmp(&b.1)));
    let runs = nearest.map(|(_, line)| {
        let words = rows[line].words;
        let covered = split_runs(words, height).into_iter().filter(move |&(a, b)| words[a..=b].iter().any(is_under));
        covered.map(move |(a, b)| (line, a, b))
    });
    runs.into_iter().flatten()
}

/// Bounding box of some words.
fn rect_of(words: &[Word]) -> Rect {
    let least = |edge: fn(&Word) -> f64| words.iter().map(edge).fold(f64::INFINITY, f64::min);
    let most = |edge: fn(&Word) -> f64| words.iter().map(edge).fold(f64::NEG_INFINITY, f64::max);
    (least(|word| word.x), least(|word| word.y), most(|word| word.x + word.w), most(|word| word.y + word.h))
}

/// First and last word of each run in a line.
fn split_runs(words: &[Word], height: f64) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut first = 0;
    while first < words.len() {
        let last = run_end(words, first, height);
        runs.push((first, last));
        first = last + 1;
    }
    runs
}

/// Every run of words in the frame, top to bottom.
fn all_runs(rows: &[Row]) -> Vec<Run> {
    let mut runs = Vec::new();
    for (line, Row { words, .. }) in rows.iter().enumerate() {
        for (first, last) in split_runs(words, tallest(words)) {
            runs.push(Run { line, first, last, rect: rect_of(&words[first..=last]) });
        }
    }
    runs.sort_by(|a, b| order(a.rect.1, b.rect.1));
    runs
}

/// One padded, clamped box per run of hit words; overlapping hits on a line become one box.
fn boxes_for(lines: &[Line], mut hits: Vec<Hit>, size: (i32, i32)) -> Vec<Found> {
    hits.sort_unstable();
    let mut merged: Vec<(usize, usize, usize, BTreeSet<&str>)> = Vec::new();
    for (line, first, last, reason) in hits {
        match merged.last_mut() {
            Some(open) if open.0 == line && first <= open.2 => {
                open.2 = open.2.max(last);
                open.3.insert(reason);
            }
            _ => merged.push((line, first, last, BTreeSet::from([reason]))),
        }
    }
    let boxed = |(line, first, last, reasons): (usize, usize, usize, BTreeSet<&str>)| {
        (padded(rect_of(&lines[line][first..=last]), size), join_reasons(&reasons))
    };
    merged.into_iter().map(boxed).collect()
}

fn join_reasons(reasons: &BTreeSet<&str>) -> String {
    reasons.iter().copied().collect::<Vec<_>>().join(", ")
}

fn padded((x0, y0, x1, y1): Rect, size: (i32, i32)) -> PxBox {
    let pad = f64::from(PAD);
    (
        ((x0 - pad).floor() as i32).max(0),
        ((y0 - pad).floor() as i32).max(0),
        ((x1 + pad).ceil() as i32).min(size.0 - 1),
        ((y1 + pad).ceil() as i32).min(size.1 - 1),
    )
}

/// Find sensitive text in OCR output.
///
/// `size` is the width and height of the image, used to clamp the padded boxes, and `terms` are the user's own from
/// terms.txt. Returns boxes with inclusive pixel corners.
pub fn detect(lines: &[Line], size: (i32, i32), terms: &[String]) -> Vec<Found> {
    let rows: Vec<Row> = lines.iter().map(|words| Row::new(words)).collect();
    let mut hits = label_hits(&rows);
    // A value found through its label is secret wherever else it appears in the frame: the account name under
    // "Account name" also sits in the top-right account menu, unlabelled.
    let mut labelled: BTreeSet<String> =
        hits.iter().map(|&(line, first, last, _)| norm(rows[line].text_of(first, last))).collect();
    labelled.retain(|value| value.len() >= 4); // short values match too much
    let terms = norm_terms(terms);

    let runs = all_runs(&rows);
    hits.extend(tokens::token_hits(&rows, &runs));
    let mut boxes = Vec::new();
    for block in tokens::pem_blocks(&rows, &runs) {
        hits.extend(block.iter().map(|run| (run.line, run.first, run.last, "private key")));
        // One box over the block as well, for lines of the key that the engine did not read at all.
        let whole = block.iter().map(|run| run.rect).reduce(union).expect("a block has at least its marker line");
        boxes.push((padded(whole, size), "private key".to_owned()));
    }
    for (line, row) in rows.iter().enumerate() {
        hits.extend(pattern_hits(row).into_iter().map(|(first, last, reason)| (line, first, last, reason)));
        let words: Vec<String> = row.words.iter().map(|word| norm(&word.text)).collect();
        for (values, reason) in [(&terms, "user term"), (&labelled, "same value as a labelled field")] {
            hits.extend(term_hits(&words, values).into_iter().map(|(first, last)| (line, first, last, reason)));
        }
    }
    boxes.extend(boxes_for(lines, hits, size));
    boxes
}

fn union(a: Rect, b: Rect) -> Rect {
    (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3))
}

/// Intersection area as a fraction of the smaller box.
pub fn overlap(a: PxBox, b: PxBox) -> f64 {
    let area = |(x0, y0, x1, y1): PxBox| i64::from(x1 - x0) * i64::from(y1 - y0);
    let shared = (a.0.max(b.0), a.1.max(b.1), a.2.min(b.2), a.3.min(b.3));
    if shared.2 <= shared.0 || shared.3 <= shared.1 {
        return 0.0;
    }
    area(shared) as f64 / area(a).min(area(b)).max(1) as f64
}

/// Fold together boxes that mostly overlap, which is the same text found at two OCR scales.
pub fn merge_boxes(boxes: Vec<Found>) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    for (rect, reason) in boxes {
        let Some((other, other_reason)) = out.iter_mut().find(|(other, _)| overlap(rect, *other) >= 0.5) else {
            out.push((rect, reason));
            continue;
        };
        *other = (rect.0.min(other.0), rect.1.min(other.1), rect.2.max(other.2), rect.3.max(other.3));
        let reasons = join_reasons(&other_reason.split(", ").chain(reason.split(", ")).collect());
        *other_reason = reasons;
    }
    out
}
