//! QR codes, read with zxing-cpp on the device. A payload is untrusted: it is only ever shown as text,
//! never opened, and never logged.
use crate::detect::{UNREADABLE, clean_payload, overlap};
use crate::image::{Filter, Grey, Image};
use crate::{PxBox, Word, export::Error};
use zxingcpp::{Barcode, BarcodeFormat, BarcodeReader, ImageFormat, ImageView, Position, TextMode};

/// Bounding box of a located code, and whether to believe it. Without decoded data to confirm it, a location
/// is only believed if it is an upright square of at least 30 pixels with a mix of dark and light nearly
/// everywhere. Table text gives other shapes, and three checkboxes in a square have nothing between them.
fn code_rect(position: Position, grey: &Grey) -> (PxBox, bool) {
    let corners = [position.top_left, position.top_right, position.bottom_right, position.bottom_left];
    let (xs, ys) = (corners.map(|c| c.x), corners.map(|c| c.y));
    let least = |v: [i32; 4]| v.into_iter().min().unwrap_or(0);
    let most = |v: [i32; 4]| v.into_iter().max().unwrap_or(0);
    let rect = (least(xs), least(ys), most(xs), most(ys));
    let sides = [0, 1, 2, 3].map(|i| {
        let (a, b) = (corners[i], corners[(i + 1) % 4]);
        f64::from(a.x - b.x).hypot(f64::from(a.y - b.y))
    });
    let (shortest, longest) = (sides.into_iter().fold(f64::MAX, f64::min), sides.into_iter().fold(0.0, f64::max));
    let widest = f64::from((rect.2 - rect.0).max(rect.3 - rect.1));
    if shortest < 30.0 || longest > 1.15 * shortest || widest > 1.2 * longest {
        return (rect, false);
    }
    let mut crop = grey.crop(rect);
    let (low, high) = crop.extrema();
    let middle = u16::from(low) + u16::from(high);
    for v in &mut crop.data {
        *v = if u16::from(*v) * 2 > middle { 255 } else { 0 };
    }
    let thirds = crop.resize(3, 3, Filter::Box);
    (rect, thirds.data.iter().filter(|&&share| 50 < share && share < 205).count() >= 7) // damage may fill a part or two
}

/// The payload. The binding cuts its text at a NUL character, which could hide the rest from the rules, so
/// such a payload is taken from the raw bytes instead.
fn payload(code: &Barcode) -> String {
    let bytes = code.bytes();
    let text = if bytes.contains(&0) { String::from_utf8_lossy(&bytes).into_owned() } else { code.text() };
    clean_payload(&text)
}

/// Every QR code in the image as a word with its cleaned payload; the text is UNREADABLE for a code that
/// was located but not decoded.
pub fn read_codes(img: &Image, grey: &Grey) -> Result<Vec<Word>, Error> {
    let view = ImageView::from_slice(&img.data, img.w, img.h, ImageFormat::RGB)?;
    let reader = BarcodeReader::new().formats(BarcodeFormat::QRCode).text_mode(TextMode::Plain).return_errors(true);
    let word = |text: String, (x0, y0, x1, y1): PxBox| Word {
        text,
        x: f64::from(x0),
        y: f64::from(y0),
        w: f64::from(x1 - x0),
        h: f64::from(y1 - y0),
    };
    let (mut codes, mut unread): (Vec<(String, PxBox)>, Vec<PxBox>) = (Vec::new(), Vec::new());
    for code in reader.from(view)? {
        let (rect, plausible) = code_rect(code.position(), grey);
        if code.is_valid() {
            codes.push((payload(&code), rect));
        } else if plausible {
            unread.push(rect);
        }
    }
    unread.sort_by_key(|rect| rect.0 - rect.2); // widest first: one failed code is reported several times
    for rect in unread {
        if codes.iter().all(|&(_, other)| overlap(rect, other) < 0.5) {
            codes.push((UNREADABLE.to_owned(), rect));
        }
    }
    Ok(codes.into_iter().map(|(text, rect)| word(text, rect)).collect())
}
