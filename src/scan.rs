//! One scan: OCR in every pass, QR codes, detection.
use crate::detect::{UNREADABLE, add_qr_lines, detect, detect_qr, merge_boxes};
use crate::image::{Grey, Image};
use crate::{Found, Line, Word, config::log_error, export::Error, ocr, qr};
use std::time::Instant;

pub const OCR_FAILED: &str = "OCR FAILED: no text was auto-redacted. Draw boxes over anything sensitive.";
pub const QR_FAILED: &str = "QR codes were not checked: the decoder failed. Cover any code yourself.";
pub const QR_UNREADABLE: &str =
    "A QR code could not be read, so it is covered. Turn its box off only if you know what it holds.";

#[derive(Default)]
pub struct Scan {
    pub boxes: Vec<Found>,
    pub seconds: f64,
    /// For the Text view: the OCR run that read the most characters, with its gaps filled from the others,
    /// plus one line per QR code.
    pub lines: Vec<Line>,
    /// For the banner, worst first.
    pub warnings: Vec<&'static str>,
}

pub fn scan(img: &Image, terms: &[String]) -> Scan {
    scan_with(img, terms, |img, grey| Ok(ocr::read_text(img, grey)?), qr::read_codes)
}

/// OCR and QR decoding fail separately, so one of them still protects what it can when the other breaks.
/// They are parameters so the tests can break them.
pub fn scan_with(
    img: &Image,
    terms: &[String],
    read_text: impl FnOnce(&Image, &Grey) -> Result<Vec<Vec<Line>>, Error>,
    read_codes: impl FnOnce(&Image, &Grey) -> Result<Vec<Word>, Error>,
) -> Scan {
    let (start, grey, mut warnings) = (Instant::now(), img.grey(), Vec::new());
    let runs = read_text(img, &grey).unwrap_or_else(|error| {
        log_error(&format!("OCR failed: {error}"));
        warnings.push(OCR_FAILED);
        Vec::new()
    });
    let mut boxes: Vec<Found> = Vec::new();
    for run in &runs {
        let found = detect(run, img.size(), terms);
        boxes.extend(found.into_iter().map(|(rect, reason)| (ocr::cover_word(&grey, rect), reason)));
    }
    let characters = |run: &Vec<Line>| run.iter().flatten().map(|word| word.text.chars().count()).sum::<usize>();
    let best = runs.into_iter().rev().max_by_key(characters).unwrap_or_default(); // reversed: the first of equals
    let codes = read_codes(img, &grey).unwrap_or_else(|_| {
        log_error("QR decoding failed"); // not the error itself, which could quote the content
        warnings.push(QR_FAILED);
        Vec::new()
    });
    if codes.iter().any(|code| code.text == UNREADABLE) {
        warnings.push(QR_UNREADABLE);
    }
    boxes.extend(detect_qr(&codes, img.size(), terms));
    Scan {
        boxes: merge_boxes(boxes),
        seconds: start.elapsed().as_secs_f64(),
        lines: add_qr_lines(best, &codes),
        warnings,
    }
}
