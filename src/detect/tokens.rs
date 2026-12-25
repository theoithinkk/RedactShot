//! Secrets that announce themselves: tokens with a fixed prefix, and private key blocks with BEGIN and END lines.

use super::text::{find_all, ignore_case, is_digit, is_match, is_space, length, regex};
use super::{Hit, Row, Run, gap, is_random, rect_of, run_start, tallest};
use crate::Word;
use fancy_regex::Regex;
use std::sync::LazyLock;

struct Token {
    reason: &'static str,
    /// Only the prefix is a regex; token_hits() follows the rest, because OCR splits long tokens into words and
    /// drops underscores ("github pat 11AB..."), and terminals wrap them.
    prefix: Regex,
    /// Usual length after the prefix, or 0 if it varies.
    length: usize,
}

static TOKENS: LazyLock<Vec<Token>> = LazyLock::new(|| {
    let rule = |reason, prefix, length| Token { reason, prefix: regex(prefix), length };
    let any_case = |reason, prefix, length| Token { reason, prefix: ignore_case(prefix), length };
    vec![
        // Installation tokens (ghs_) are either 36 characters or, since 2026, an ID and a JWT; the JWT rule finds
        // those.
        rule(
            "GitHub token",
            r"(?<![A-Za-z0-9])gh[pousr](?:\s?[_-]\s?|\s(?=[A-Za-z0-9]{20})|(?=[A-Za-z0-9]{28}))",
            36,
        ),
        rule(
            "GitHub token",
            r"(?<![A-Za-z0-9])g[iIl1|]thub(?:[_-]\s?pat[_\s-]?|\s?pat(?:_|\s?(?=[A-Za-z0-9]{20})))",
            82,
        ),
        rule("Slack token", r"(?<![A-Za-z0-9])(?:xox[a-z]|xapp|xwfp)\s?[-\u{2010}-\u{2015}]\s?", 0),
        // Its middle, when OCR lost the prefix.
        rule("Slack token", r"(?<!\d)\d{6,13}-\d{10,13}-(?=[A-Za-z0-9]{10})", 0),
        rule("Slack webhook URL", r"hooks\s?\.\s?s[lI1i]ack\s?\.\s?co(?:m|rn)\s?/\s?", 50),
        rule("Google API key", r"(?<![A-Za-z0-9])A[Iil1|]za", 35),
        rule("Google API key", r"(?<![A-Za-z0-9])AQ\s?\.?\s?Ab", 0),
        rule("Google client secret", r"(?<![A-Za-z0-9])G[O0]CS[P?]X\s?[-\u{2010}-\u{2015}]\s?", 28),
        rule("Google access token", r"(?<![A-Za-z0-9])ya29\s?[.,]\s?", 0),
        any_case("Azure access key", r#"accountkey["']?\s?[=:]\s?["']?"#, 88),
        any_case("Azure access key", r#"sharedaccesskey["']?\s?[=:]\s?["']?"#, 44),
        any_case("Azure SAS signature", r"[?&;]\s?sig\s?=\s?|(?<!\w)sig=(?=[\w%+/]{30})", 52),
        // The tilde separates this from a UUID, so it has to be there unless OCR kept the Q.
        rule("Azure client secret", r"(?<![\w~.-])[\w~.-]{3}[0-9SB](?:[QO0]\s?~|Q\s?[-\u{02dc}])", 34),
        rule("JSON web token", r"(?<![A-Za-z0-9])ey[JjIl1]", 0),
    ]
});

/// Tokens with a known prefix: the rest of the token on its line, then the lines it wraps onto.
pub fn token_hits(rows: &[Row], runs: &[Run]) -> Vec<Hit<'static>> {
    let mut hits = Vec::new();
    for (line, row) in rows.iter().enumerate() {
        for token in TOKENS.iter() {
            for found in find_all(&token.prefix, &row.text) {
                let (first, last) = row.words_in(found.start, found.end);
                let Some((last, rest)) = start_of_token(row, last, found.end) else { continue };
                let (last, got) = follow(row.words, last, rest, token.length);
                hits.push((line, first, last, token.reason));
                if token.length == 0 || (got as f64) < 0.9 * token.length as f64 {
                    let wrapped = wrapped(rows, runs, line, first, last);
                    hits.extend(wrapped.into_iter().map(|(line, a, b)| (line, a, b, token.reason)));
                }
            }
        }
    }
    hits
}

/// The word that a token's first characters after the prefix end in, and how many there are. None if what follows
/// the prefix is not a token: the prefix alone is prose ("tokens start with ghp_"), and so is a placeholder
/// (ghp_xxxxxxxx).
fn start_of_token(row: &Row, mut last: usize, prefix_end: usize) -> Option<(usize, usize)> {
    let mut rest = row.rest_of(last, prefix_end).to_owned();
    if length(&rest) < 8 {
        // OCR split right after the prefix.
        for word in row.words.iter().skip(last + 1).take(2) {
            if length(&rest) < 12 {
                last += 1;
                rest.push_str(&word.text);
            }
        }
        if length(&rest) < 12 || !is_random(&rest) {
            return None;
        }
    }
    (rest.chars().any(is_digit) || is_random(&rest)).then(|| (last, length(&rest)))
}

/// Last word of a token OCR split into several, given how many characters its first words hold.
///
/// With a known length, take what is needed to fill it, whatever it looks like. Without one, take the words that
/// look random, stepping over a single piece that does not ("... Kj8 done x9Qr2LmZ41pT ...").
fn follow(words: &[Word], mut last: usize, mut got: usize, full: usize) -> (usize, usize) {
    let is_random_word = |i: usize, least: usize| {
        words.get(i).is_some_and(|word| length(&word.text) >= least && is_random(&word.text))
    };
    let is_close = |i: usize, height: f64| gap(&words[i], &words[i + 1]) <= height;
    while last + 1 < words.len() && is_close(last, words[last].h) {
        let more = match (is_random_word(last + 1, 1), full) {
            (true, 0) => true,
            (true, _) => got < full,
            (false, 0) => is_random_word(last + 2, 12) && is_close(last + 1, words[last].h),
            (false, _) => (got as f64) < 0.85 * full as f64,
        };
        if !more {
            break;
        }
        last += 1;
        got += length(&words[last].text);
    }
    (last, got)
}

/// The following lines, if a token runs to the end of its line and they look like the rest of it.
///
/// A continuation starts where the token, its cell or its line starts, and is one unbroken random-looking word. Text
/// that merely follows a complete token fails that, and so does a last fragment of plain letters ("done"), which
/// stays readable.
fn wrapped(rows: &[Row], runs: &[Run], line: usize, first: usize, last: usize) -> Vec<(usize, usize, usize)> {
    let words = rows[line].words;
    let height = tallest(words);
    let mut hits = Vec::new();
    if last + 1 < words.len() && gap(&words[last], &words[last + 1]) <= 3.0 * height {
        return hits;
    }
    let starts = [0, run_start(words, first, height), first].map(|i| words[i].x);
    let (_, mut top, edge, _) = rect_of(&words[first..=last]);
    for run in runs {
        let (x0, y0, ..) = run.rect;
        if y0 <= top + 0.5 * height || !starts.iter().any(|x| (x0 - x).abs() <= height) {
            continue;
        }
        let words = rows[run.line].words;
        let word = &words[run.first].text;
        if y0 > top + 2.5 * height || !is_random(word) || (length(word) < 8 && run.first != run.last) {
            break;
        }
        let (end, _) = follow(words, run.first, length(word), 0);
        hits.push((run.line, run.first, end));
        if rect_of(&words[run.first..=end]).2 < edge - 4.0 * height {
            break; // well short of the edge: the last line
        }
        top = y0;
    }
    hits
}

const PEM_END_PATTERN: &str = r"END(?:\s?[A-Z0-9]+){0,3}?\s?PR[A-Z1l|]{1,3}ATE";

/// Upper case only, so prose about a "begin private key" line stays readable. Certificates and public keys do not
/// match.
static PEM_BEGIN: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"BEG[I1l|]N(?:\s?[A-Z0-9]+){0,3}?\s?PR[A-Z1l|]{1,3}ATE",
        r"|^(?!.*(?<!\w)END(?!\w)).*PR[A-Z1l|]{1,3}ATE\s?KEY(?:\s?BLOCK)?\s?[-\u{2010}-\u{2015}]"
    ))
});
static PEM_END: LazyLock<Regex> = LazyLock::new(|| regex(PEM_END_PATTERN));
static ANY_END: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r"{PEM_END_PATTERN}|[-\u{{2010}}-\u{{2015}}]\s?END(?!\w)")));

/// Private key blocks as lists of runs, from the BEGIN to the END line, whatever the lines between look like.
///
/// If the other marker is outside the crop, cover the lines that follow without a blank line, up to the last one that
/// looks like key material. The same upwards from an END line whose BEGIN is cut off.
pub fn pem_blocks<'a>(rows: &[Row], runs: &'a [Run]) -> Vec<Vec<&'a Run>> {
    let texts: Vec<&str> = runs.iter().map(|run| rows[run.line].text_of(run.first, run.last)).collect();
    let mut done = vec![false; runs.len()];
    let mut blocks = Vec::new();
    for (down, marker, other) in [(true, &PEM_BEGIN, &ANY_END), (false, &PEM_END, &PEM_BEGIN)] {
        for at in 0..runs.len() {
            if done[at] || !is_match(marker, texts[at]) {
                continue;
            }
            let block = pem_block(runs, &texts, at, down, marker, other);
            block.iter().for_each(|&i| done[i] = true);
            blocks.push(block.into_iter().map(|i| &runs[i]).collect());
        }
    }
    blocks
}

/// One block, as run indices, from the marker line at `at` down or up to the other marker.
fn pem_block(runs: &[Run], texts: &[&str], at: usize, down: bool, marker: &Regex, other: &Regex) -> Vec<usize> {
    let mut block = vec![at];
    let mut sure = 1; // the first `sure` lines are key material
    let (mut left, mut top, mut right, mut bottom) = runs[at].rect;
    let height = bottom - top;
    let (mut near, mut tail) = (true, false);
    let beyond: Box<dyn Iterator<Item = usize>> =
        if down { Box::new(at + 1..runs.len()) } else { Box::new((0..at).rev()) };
    if is_match(other, texts[at]) {
        return block;
    }
    for i in beyond {
        let (x0, y0, x1, y1) = runs[i].rect;
        let away = if down { y0 - top } else { top - y0 };
        if x0 >= right || x1 <= left || away <= 0.3 * height {
            continue;
        }
        if is_match(marker, texts[i]) || down && texts[i].contains("BEGIN") {
            break; // another block starts before this one ended
        }
        near = near && (if down { y0 - bottom } else { top - y1 }) <= 3.0 * height;
        block.push(i);
        if is_match(other, texts[i]) {
            return block;
        }
        let long = length(texts[i]) >= 16;
        let is_key = if long {
            // An unbroken line is one too, such as a line of nothing but "A".
            texts[i].split(is_space).any(|word| length(word) >= 40) || is_random(texts[i])
        } else {
            tail // a key's short last line
        };
        if near && is_key {
            sure = block.len();
        }
        tail = near && long && sure == block.len();
        (left, right, top, bottom) = (left.min(x0), right.max(x1), y0, y1);
    }
    block.truncate(sure);
    block
}
