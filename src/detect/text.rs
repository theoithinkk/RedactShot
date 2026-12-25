//! What counts as a digit, a letter or a word, and the regex and similarity helpers built on it.
//!
//! OCR can return any Unicode, so these rules are spelled out instead of left to each library's idea of `\w`.

use fancy_regex::{Error, Regex, RegexBuilder};
use std::ops::Range;
use unicode_general_category::{GeneralCategory, get_general_category};

const SPACE: &str = r"[\s\x1c-\x1f]";
const WORD: &str = r"[\p{L}\p{N}_]"; // combining marks are not part of a word
const NOT_WORD: &str = r"[^\p{L}\p{N}_]";

/// Steps one search may take. Nothing on a real screen comes near it, and it takes less than a second.
const BACKTRACK_LIMIT: usize = 10_000_000;

/// Digits that are not decimal digits, such as the small 2 in "m2" and circled numbers.
const OTHER_DIGITS: [(char, char); 20] = [
    ('\u{b2}', '\u{b3}'),
    ('\u{b9}', '\u{b9}'),
    ('\u{1369}', '\u{1371}'),
    ('\u{19da}', '\u{19da}'),
    ('\u{2070}', '\u{2070}'),
    ('\u{2074}', '\u{2079}'),
    ('\u{2080}', '\u{2089}'),
    ('\u{2460}', '\u{2468}'),
    ('\u{2474}', '\u{247c}'),
    ('\u{2488}', '\u{2490}'),
    ('\u{24ea}', '\u{24ea}'),
    ('\u{24f5}', '\u{24fd}'),
    ('\u{24ff}', '\u{24ff}'),
    ('\u{2776}', '\u{277e}'),
    ('\u{2780}', '\u{2788}'),
    ('\u{278a}', '\u{2792}'),
    ('\u{10a40}', '\u{10a43}'),
    ('\u{10e60}', '\u{10e68}'),
    ('\u{11052}', '\u{1105a}'),
    ('\u{1f100}', '\u{1f10a}'),
];

/// Compile a rule. The rules are constants, so a bad one is a programming error the tests catch.
pub fn regex(pattern: &str) -> Regex {
    let pattern = pattern.replace(r"\w", WORD).replace(r"\W", NOT_WORD).replace(r"\s", SPACE);
    RegexBuilder::new(&pattern).backtrack_limit(BACKTRACK_LIMIT).build().expect("a detection rule does not compile")
}

/// Compile a lowercase rule that matches either case, including the dotted and dotless i of a Turkish system.
pub fn ignore_case(pattern: &str) -> Regex {
    regex(&format!("(?i){}", pattern.replace('i', "[iıİ]")))
}

/// A search that ran out of steps found nothing, but that does not mean there is nothing. Stop the scan, so the
/// user is told it failed instead of being shown a clean screenshot.
fn finished<T>(result: Result<T, Error>) -> T {
    result.unwrap_or_else(|_| panic!("a detection rule gave up"))
}

pub fn is_match(regex: &Regex, text: &str) -> bool {
    finished(regex.is_match(text))
}

/// Byte ranges of every match.
pub fn find_all<'a>(regex: &'a Regex, text: &'a str) -> impl Iterator<Item = Range<usize>> + 'a {
    regex.find_iter(text).map(|found| finished(found).range())
}

/// Byte ranges of the first group of every match.
pub fn find_groups<'a>(regex: &'a Regex, text: &'a str) -> impl Iterator<Item = Range<usize>> + 'a {
    regex.captures_iter(text).filter_map(|found| finished(found).get(1).map(|group| group.range()))
}

/// The text between matches.
pub fn split<'a>(regex: &'a Regex, text: &'a str) -> Vec<&'a str> {
    let mut start = 0;
    let mut parts = Vec::new();
    for found in find_all(regex, text) {
        parts.push(slice(text, start, found.start));
        start = found.end;
    }
    parts.push(slice(text, start, text.len()));
    parts
}

/// Part of a text, or nothing if the range is empty or backwards. Indexing with [] would panic there, and
/// that panic message quotes the text.
pub fn slice(text: &str, start: usize, end: usize) -> &str {
    text.get(start..end).unwrap_or("")
}

/// Length in characters.
pub fn length(text: &str) -> usize {
    text.chars().count()
}

pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn is_decimal(c: char) -> bool {
    c.is_ascii_digit() || !c.is_ascii() && get_general_category(c) == GeneralCategory::DecimalNumber
}

pub fn is_digit(c: char) -> bool {
    is_decimal(c) || !c.is_ascii() && OTHER_DIGITS.iter().any(|&(first, last)| (first..=last).contains(&c))
}

/// The value of a decimal digit in any script: each script has its ten digits in a row, zero first.
pub fn digit_value(c: char) -> u32 {
    if let Some(value) = c.to_digit(10) {
        return value;
    }
    let before = (0..c as u32).rev().take_while(|&code| char::from_u32(code).is_some_and(is_decimal)).count();
    before as u32 % 10
}

/// A letter or a number of any kind.
pub fn is_alnum(c: char) -> bool {
    use GeneralCategory::*;
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    matches!(
        get_general_category(c),
        UppercaseLetter
            | LowercaseLetter
            | TitlecaseLetter
            | ModifierLetter
            | OtherLetter
            | DecimalNumber
            | LetterNumber
            | OtherNumber
    )
}

pub fn is_word(c: char) -> bool {
    c == '_' || is_alnum(c)
}

/// How alike two ASCII strings are, from 0 to 1: twice the characters they share in matching blocks, over their
/// total length (the Ratcliff/Obershelp measure). Returns 0 as soon as the result cannot reach `least`.
pub fn similarity(a: &str, b: &str, least: f64) -> f64 {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let total = (a.len() + b.len()) as f64;
    let ratio = |shared: usize| 2.0 * shared as f64 / total;
    // Two upper bounds that are much cheaper than the real thing: by length, then by letters in common.
    if ratio(a.len().min(b.len())) < least || ratio(letters_in_common(a, b)) < least {
        return 0.0;
    }
    ratio(matching_characters(a, b))
}

fn letters_in_common(a: &[u8], b: &[u8]) -> usize {
    let mut counts = [0usize; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let mut shared = 0;
    for &c in a {
        if counts[c as usize] > 0 {
            counts[c as usize] -= 1;
            shared += 1;
        }
    }
    shared
}

/// Total size of the matching blocks: the longest common block, then the same on either side of it.
fn matching_characters(a: &[u8], b: &[u8]) -> usize {
    let mut places = vec![Vec::new(); 256];
    for (j, &c) in b.iter().enumerate() {
        places[c as usize].push(j);
    }
    // In a long string, a character on more than 1% of the places does not start a block; it only extends one.
    if b.len() >= 200 {
        places.iter_mut().filter(|at| at.len() > b.len() / 100 + 1).for_each(Vec::clear);
    }
    let mut todo = vec![(0..a.len(), 0..b.len())];
    let mut total = 0;
    while let Some((in_a, in_b)) = todo.pop() {
        let (i, j, size) = longest_block(a, b, &places, in_a.clone(), in_b.clone());
        if size > 0 {
            total += size;
            todo.push((in_a.start..i, in_b.start..j));
            todo.push((i + size..in_a.end, j + size..in_b.end));
        }
    }
    total
}

/// The first longest block both ranges share, as (start in a, start in b, size).
fn longest_block(
    a: &[u8],
    b: &[u8],
    places: &[Vec<usize>],
    in_a: Range<usize>,
    in_b: Range<usize>,
) -> (usize, usize, usize) {
    let (mut i, mut j, mut size) = (in_a.start, in_b.start, 0);
    // ending[j + 1] is the length of the common block that ends at b[j] and at the current character of a.
    let (mut ending, mut previous) = (vec![0; b.len() + 1], vec![0; b.len() + 1]);
    for at in in_a.clone() {
        std::mem::swap(&mut ending, &mut previous);
        ending.fill(0);
        for &place in places[a[at] as usize].iter().filter(|place| in_b.contains(place)) {
            let run = previous[place] + 1;
            ending[place + 1] = run;
            if run > size {
                (i, j, size) = (at + 1 - run, place + 1 - run, run);
            }
        }
    }
    while i > in_a.start && j > in_b.start && a[i - 1] == b[j - 1] {
        (i, j, size) = (i - 1, j - 1, size + 1);
    }
    while i + size < in_a.end && j + size < in_b.end && a[i + size] == b[j + size] {
        size += 1;
    }
    (i, j, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rule that runs out of steps must stop the scan, not report that there was nothing to hide.
    #[test]
    #[should_panic(expected = "a detection rule gave up")]
    fn an_unfinished_search_is_not_a_clean_result() {
        let endless = regex(r"^(?:(a|b|ab)*\1)*(?=c)");
        is_match(&endless, &"ab".repeat(40));
    }
}
