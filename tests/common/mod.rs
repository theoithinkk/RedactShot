//! Fake OCR lines and fake secrets for the tests.
#![allow(dead_code)] // each test program uses its own part of this

use redactshot::detect::detect;
use redactshot::{Line, Word};

pub const SIZE: (i32, i32) = (3000, 1000);

pub const DIGITS: &str = "0123456789";
pub const HEX: &str = "0123456789abcdef";
pub const UPPER36: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
pub const BASE62: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
pub const BASE62_DASH: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
pub const BASE64: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";

// Every prefix below is assembled from pieces, because repository secret scanners match on the literal text and would
// block a push that contains one.
pub const JWT: [&str; 3] = [
    concat!("ey", "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
    concat!("ey", "JzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkphbmUgRG9lIn0"),
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
];
pub const PEM_BEGIN: &str = concat!("-----BEGIN RSA ", "PRIVATE", " KEY-----");
pub const PEM_END: &str = concat!("-----END RSA ", "PRIVATE", " KEY-----");

/// A small seeded generator (SplitMix64), so a failing test fails the same way every time.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number from 0 to n - 1.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Random characters from an ASCII alphabet.
    pub fn pick(&mut self, alphabet: &str, count: usize) -> String {
        (0..count).map(|_| char::from(alphabet.as_bytes()[self.below(alphabet.len())])).collect()
    }
}

/// A fake OCR line: the words of `text` laid out left to right in a monospace grid of 8 x 14 pixels.
pub fn line(text: &str) -> Line {
    line_at(text, 10, 10)
}

pub fn line_at(text: &str, x: i32, y: i32) -> Line {
    let mut x = f64::from(x);
    let place = |word: &str| {
        let w = 8.0 * word.chars().count() as f64;
        let word = Word { text: word.to_owned(), x, y: f64::from(y), w, h: 14.0 };
        x += w + 8.0;
        word
    };
    text.split_whitespace().map(place).collect()
}

/// Rows of text, 20 pixels apart.
pub fn page<T: AsRef<str>>(rows: &[T]) -> Vec<Line> {
    rows.iter().enumerate().map(|(i, row)| line_at(row.as_ref(), 10, 10 + 20 * i as i32)).collect()
}

/// Every word whose box lies fully inside a detected redaction box.
pub fn covered_words(lines: &[Line], terms: &[&str]) -> Vec<String> {
    let terms: Vec<String> = terms.iter().map(|&term| term.to_owned()).collect();
    let boxes = detect(lines, SIZE, &terms);
    let covered = |word: &&Word| {
        boxes.iter().any(|&((x0, y0, x1, y1), _)| {
            f64::from(x0) <= word.x
                && word.x + word.w <= f64::from(x1)
                && f64::from(y0) <= word.y
                && word.y + word.h <= f64::from(y1)
        })
    };
    lines.iter().flatten().filter(covered).map(|word| word.text.clone()).collect()
}

/// Fake tokens in their real formats, with a name for each kind.
pub fn fake_tokens(rng: &mut Rng) -> Vec<(&'static str, String)> {
    let mut pick = |alphabet, count| rng.pick(alphabet, count);
    vec![
        ("GitHub token", ["ghp", "_", &pick(BASE62, 36)].concat()),
        ("GitHub fine-grained token", ["github", "_pat_", &pick(BASE62, 22), "_", &pick(BASE62, 59)].concat()),
        ("Slack token", ["xox", "b-", &pick(DIGITS, 12), "-", &pick(DIGITS, 13), "-", &pick(BASE62, 24)].concat()),
        ("Slack app token", ["xapp", "-1-A", &pick(UPPER36, 10), "-", &pick(DIGITS, 13), "-", &pick(HEX, 64)].concat()),
        (
            "Slack webhook URL",
            [
                "https://hooks.slack",
                ".com/services/T",
                &pick(UPPER36, 10),
                "/B",
                &pick(UPPER36, 10),
                "/",
                &pick(BASE62, 24),
            ]
            .concat(),
        ),
        ("Google API key", ["AI", "zaSy", &pick(BASE62_DASH, 33)].concat()),
        ("Google auth key", ["AQ", ".Ab", &pick(BASE62_DASH, 48)].concat()),
        ("Google client secret", ["GOC", "SPX-", &pick(BASE62_DASH, 28)].concat()),
        ("Google access token", ["ya", "29.a0", &pick(BASE62_DASH, 100)].concat()),
        ("Azure access key", ["Account", "Key=", &pick(BASE64, 86), "=="].concat()),
        ("Azure shared key", ["SharedAccess", "Key=", &pick(BASE64, 43), "="].concat()),
        ("Azure SAS signature", ["&s", "ig=", &pick(BASE62, 40), "%2F", &pick(BASE62, 3), "%3D"].concat()),
        (
            "Azure client secret",
            [&pick(BASE62, 3), "8", "Q~", &pick(&format!("{BASE62_DASH}.~"), 34)].concat(),
        ),
        ("JSON web token", JWT.join(".")),
    ]
}

/// A fake private key: BEGIN, `lines` full lines, a short last one, END.
pub fn fake_pem(rng: &mut Rng, lines: usize) -> Vec<String> {
    let mut pem = vec![PEM_BEGIN.to_owned()];
    pem.extend((0..lines).map(|_| rng.pick(BASE64, 64)));
    pem.push(rng.pick(BASE64, 10) + "==");
    pem.push(PEM_END.to_owned());
    pem
}
