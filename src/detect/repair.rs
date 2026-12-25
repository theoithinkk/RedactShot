//! Repairing OCR output before the rules see it, and the redacted text made from it.

use super::text::length;
use super::{gap, order, rect_of, tallest};
use crate::{Line, PxBox, Word};

/// Lines a and b as one line if they are pieces of the same row, else None.
fn join_row(a: &[Word], b: &[Word]) -> Option<Line> {
    if (a[0].y - b[0].y).abs() > 2.0 * a[0].h.max(b[0].h) {
        return None; // nowhere near; this quick test keeps a full-screen crop fast
    }
    let height = tallest(a).max(tallest(b));
    let middle = |words| {
        let (_, top, _, bottom) = rect_of(words);
        top + bottom
    };
    if (middle(a) - middle(b)).abs() > height {
        return None; // sums of top and bottom, so this is half a height
    }
    let from_b = b.iter().map(|word| (word, false));
    let mut row: Vec<(&Word, bool)> = a.iter().map(|word| (word, true)).chain(from_b).collect();
    row.sort_by(|p, q| order(p.0.x, q.0.x));
    let seams = row.windows(2).filter(|pair| pair[0].1 != pair[1].1).map(|pair| gap(pair[0].0, pair[1].0));
    let closest = seams.fold(f64::INFINITY, f64::min);
    // Not on top of each other, and close enough that this is not the next column.
    (closest > -0.3 * height && closest <= height).then(|| row.into_iter().map(|(word, _)| word.clone()).collect())
}

/// Undo the engine's false breaks: one row returned as several lines, one word as several words.
///
/// In a dense table it can return "3251-7158" and "1414-" as separate lines, and no rule matches half an account ID.
pub fn join_rows(lines: Vec<Line>) -> Vec<Line> {
    let mut rows: Vec<Line> = Vec::new();
    for mut words in lines.into_iter().filter(|words| !words.is_empty()) {
        let mut at = rows.len();
        for i in (0..rows.len()).rev() {
            if let Some(joined) = join_row(&rows[i], &words) {
                (words, at) = (joined, i);
                rows.remove(i);
            }
        }
        rows.insert(at, words); // where its first piece was, to keep the engine's reading order
    }
    rows.into_iter().map(glue_words).collect()
}

/// Join words with no real space between them.
fn glue_words(words: Line) -> Line {
    let characters = words.iter().map(|word| length(&word.text)).sum::<usize>().max(1);
    let char_w = words.iter().map(|word| word.w).sum::<f64>() / characters as f64;
    let mut glued: Line = Vec::with_capacity(words.len());
    for word in words {
        match glued.last_mut() {
            // Real spaces measured 0.34 of a character or wider in every font tested.
            Some(last) if gap(last, &word) < 0.3 * char_w => {
                let bottom = (last.y + last.h).max(word.y + word.h);
                last.w = (last.x + last.w).max(word.x + word.w) - last.x;
                last.y = last.y.min(word.y);
                last.h = bottom - last.y;
                last.text.push_str(&word.text);
            }
            _ => glued.push(word),
        }
    }
    glued
}

/// Add words that other OCR runs read where this run read nothing.
pub fn fill_gaps(lines: &[Line], others: &[&[Line]], size: (i32, i32)) -> Vec<Line> {
    let mut out = lines.to_vec();
    let mut taken: Vec<PxBox> = lines.iter().flatten().map(|word| pixels(word, size)).collect();
    for words in others.iter().copied().flatten() {
        let is_new = |word: &&Word| {
            let middle = middle_pixels(word, size);
            !taken.iter().any(|&other| share_pixels(middle, other))
        };
        let new: Line = words.iter().filter(is_new).cloned().collect();
        let Some(top) = new.first().map(|word| word.y) else { continue };
        taken.extend(new.iter().map(|word| pixels(word, size)));
        let below = out.iter().position(|line| line[0].y > top).unwrap_or(out.len());
        out.insert(below, new);
    }
    join_rows(out)
}

/// The pixels a word covers, inside the image, as inclusive corners.
fn pixels(word: &Word, size: (i32, i32)) -> PxBox {
    let (x1, y1) = ((word.x + word.w) as i32, (word.y + word.h) as i32);
    ((word.x as i32).max(0), (word.y as i32).max(0), x1.min(size.0 - 1), y1.min(size.1 - 1))
}

/// The same for the middle half of the word's height: rows sit close together.
fn middle_pixels(word: &Word, size: (i32, i32)) -> PxBox {
    let half = Word { y: word.y + word.h / 4.0, h: 0.0, ..word.clone() };
    let bottom = (word.y + 3.0 * word.h / 4.0) as i32;
    let (x0, y0, x1, _) = pixels(&half, size);
    (x0, y0, x1, bottom.min(size.1 - 1))
}

fn share_pixels(a: PxBox, b: PxBox) -> bool {
    a.0.max(b.0) <= a.2.min(b.2) && a.1.max(b.1) <= a.3.min(b.3)
}

/// The OCR text, one line per OCR line, with every word under a redaction box replaced.
///
/// A run of hidden words becomes one "[redacted]", so the text does not leak their count or length.
pub fn ocr_text(lines: &[Line], rects: &[PxBox]) -> String {
    const HIDDEN: &str = "[redacted]";
    let is_hidden = |word: &Word| {
        let (x, y) = (word.x + word.w / 2.0, word.y + word.h / 2.0);
        let mut rects = rects.iter().map(|&(x0, y0, x1, y1)| [x0, y0, x1, y1].map(f64::from));
        rects.any(|[x0, y0, x1, y1]| x0 <= x && x <= x1 && y0 <= y && y <= y1)
    };
    let redacted = |words: &Line| {
        let mut parts: Vec<&str> = Vec::new();
        for word in words {
            if !is_hidden(word) {
                parts.push(&word.text);
            } else if parts.last() != Some(&HIDDEN) {
                parts.push(HIDDEN);
            }
        }
        parts.join(" ")
    };
    lines.iter().map(redacted).collect::<Vec<_>>().join("\n")
}
