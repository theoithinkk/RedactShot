//! RedactShot: a region screenshot tool that covers credentials before the image leaves memory.

pub mod config;
pub mod detect;
pub mod export;
pub mod image;
pub mod ocr;
pub mod qr;
pub mod scan;
pub mod ui;

/// A word as OCR returned it, with its box in pixels of the captured crop.
#[derive(Clone, Debug, PartialEq)]
pub struct Word {
    pub text: String,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

pub type Line = Vec<Word>;

/// (x0, y0, x1, y1) in pixels. Redaction boxes include x1 and y1; capture boxes do not.
pub type PxBox = (i32, i32, i32, i32);

/// A redaction box and why it is there.
pub type Found = (PxBox, String);
