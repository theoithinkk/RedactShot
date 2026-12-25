//! Windows.Media.Ocr, which runs on the device. A cloud OCR API would mean uploading an unredacted
//! root-console screenshot to a third party, which is the leak this tool exists to prevent.
use crate::image::{Filter, Grey, Image};
use crate::{Line, PxBox, Word, detect, export::match_color};
use std::thread;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::OcrEngine;
use windows::Storage::Streams::Buffer;
use windows::Win32::System::WinRT::IBufferByteAccess;
use windows::core::{Interface, Result, h};

/// Upscale factor and resampling filter. The filter changes what the engine trips over as much as the
/// scale does, so mixing the two filters gives more independent readings at no extra cost.
pub const PASSES: [(f64, Filter); 4] =
    [(1.5, Filter::Lanczos), (2.0, Filter::Bilinear), (3.0, Filter::Lanczos), (3.5, Filter::Bilinear)];
/// Crops with a side under SMALL pixels get MARGIN pixels of background around them.
const SMALL: i32 = 100;
const MARGIN: i32 = 12;

fn engine() -> Result<OcrEngine> {
    // The profile languages may have no OCR pack installed.
    OcrEngine::TryCreateFromUserProfileLanguages()
        .or_else(|_| OcrEngine::TryCreateFromLanguage(&Language::CreateLanguage(h!("en-US"))?))
}

/// The passes to run, with factors capped so the image stays within the engine's size limit.
///
/// Small UI text reads far better enlarged, and each pass makes different mistakes (a line read at 3x can
/// be skipped entirely at 2x), so every pass runs and detections are combined.
pub fn passes((w, h): (i32, i32), max_dim: u32) -> Vec<(f64, Filter)> {
    let cap = f64::from(max_dim) / f64::from(w.max(h));
    let mut passes = PASSES.map(|(scale, filter)| (scale.min(cap), filter)).to_vec();
    passes.sort_by(|a, b| a.0.total_cmp(&b.0).then((a.1 == Filter::Bilinear).cmp(&(b.1 == Filter::Bilinear))));
    passes.dedup();
    passes
}

/// A bitmap for the engine, written straight into its buffer: enlarged full-screen shots are large.
fn software_bitmap(img: &Image) -> Result<SoftwareBitmap> {
    let bytes = img.w as u32 * img.h as u32 * 4;
    let buffer = Buffer::Create(bytes)?;
    buffer.SetLength(bytes)?;
    // SAFETY: the buffer is `bytes` long, and nothing else has access to it yet.
    let target = unsafe {
        std::slice::from_raw_parts_mut(buffer.cast::<IBufferByteAccess>()?.Buffer()?, bytes as usize)
    };
    for (to, from) in target.chunks_exact_mut(4).zip(img.data.chunks_exact(3)) {
        to.copy_from_slice(&[from[2], from[1], from[0], 255]);
    }
    SoftwareBitmap::CreateCopyFromBuffer(&buffer, BitmapPixelFormat::Bgra8, img.w, img.h)
}

/// Slashed zeros (monospace and console fonts) come out of OCR as these; always a zero on screen.
/// A global swap, so a real Danish or Norwegian letter O-slash also becomes 0; restrict it to
/// digit runs if that ever matters.
fn fix_slashed_zeros(text: &str) -> String {
    text.replace(['\u{d8}', '\u{f8}', '\u{2205}', '\u{2300}'], "0")
}

/// OCR one image at one scale; returns lines of words in image pixels.
pub fn recognize(img: &Image, scale: f64, filter: Filter) -> Result<Vec<Line>> {
    let margin = if img.w.min(img.h) < SMALL { MARGIN } else { 0 };
    let mut padded = None;
    if margin > 0 {
        // The engine reads little or nothing in an image a line or two high (a crop drawn tightly
        // around one key). Larger crops gain nothing from a margin.
        let mut larger = Image::new(img.w + 2 * margin, img.h + 2 * margin, img.most_common_color());
        larger.paste(img, margin, margin);
        padded = Some(larger);
    }
    let img = padded.as_ref().unwrap_or(img);
    let scaled = |side: i32| ((f64::from(side) * scale).round_ties_even() as i32).max(1);
    let (w, h) = (scaled(img.w), scaled(img.h));
    let bitmap = software_bitmap(&img.resize(w, h, filter))?;
    let result = engine()?.RecognizeAsync(&bitmap)?.join()?;
    let (sx, sy) = (f64::from(img.w) / f64::from(w), f64::from(img.h) / f64::from(h));
    let mut lines = Vec::new();
    for line in result.Lines()? {
        let mut words = Vec::new();
        for word in line.Words()? {
            let r = word.BoundingRect()?;
            words.push(Word {
                text: fix_slashed_zeros(&word.Text()?.to_string_lossy()),
                x: f64::from(r.X) * sx - f64::from(margin),
                y: f64::from(r.Y) * sy - f64::from(margin),
                w: f64::from(r.Width) * sx,
                h: f64::from(r.Height) * sy,
            });
        }
        lines.push(words);
    }
    Ok(lines)
}

/// Every pass, repaired, with text the engine skipped in all of them read again.
pub fn read_text(img: &Image, grey: &Grey) -> Result<Vec<Vec<Line>>> {
    let passes = passes(img.size(), OcrEngine::MaxImageDimension()?);
    // At the same time, which is about a third faster. An engine refuses to run two images at once,
    // so each pass gets its own.
    let runs: Vec<Vec<Line>> = thread::scope(|scope| {
        let threads: Vec<_> =
            passes.iter().map(|&(scale, filter)| scope.spawn(move || recognize(img, scale, filter))).collect();
        threads.into_iter().map(|t| t.join().expect("an OCR pass panicked")).collect::<Result<_>>()
    })?;
    let runs: Vec<Vec<Line>> = runs.into_iter().map(detect::join_rows).collect();
    let runs: Vec<Vec<Line>> = (0..runs.len())
        .map(|i| {
            let others: Vec<&[Line]> =
                runs.iter().enumerate().filter(|&(j, _)| j != i).map(|(_, run)| run.as_slice()).collect();
            detect::fill_gaps(&runs[i], &others, img.size())
        })
        .collect();
    let skipped = skipped_text(grey, &runs);
    if skipped.is_empty() {
        return Ok(runs);
    }
    let more = reread(img, grey, &skipped)?;
    if more.is_empty() {
        return Ok(runs);
    }
    Ok(runs.iter().map(|run| detect::fill_gaps(run, &[&more], img.size())).collect())
}

/// Boxes around rows of text-like ink that no OCR run read anything in.
///
/// The engine drops words it does not believe in, and a long random token is exactly that: a ghp_ token
/// was skipped in every pass more often than it was read. Rows of ink are found from horizontal contrast,
/// which letters have in every pixel row and ruled lines do not.
pub fn skipped_text(grey: &Grey, runs: &[Vec<Line>]) -> Vec<PxBox> {
    const CELL: usize = 4; // pixels; rows are searched one cell at a time, which keeps a full screen fast
    let width = grey.w as usize;
    let mut ink = Grey { data: vec![0; grey.data.len()], ..*grey };
    for (to, from) in ink.data.chunks_exact_mut(width).zip(grey.data.chunks_exact(width)) {
        for x in 1..width {
            to[x] = u8::from(from[x].abs_diff(from[x - 1]) > 24);
        }
    }
    for word in runs.iter().flatten().flatten() {
        ink.fill(
            ((word.x - 2.0) as i32, (word.y - 2.0) as i32, (word.x + word.w + 2.0) as i32, (word.y + word.h + 2.0) as i32),
            0,
        );
    }
    // (first cell, last cell + 1, first pixel row, last pixel row); above holds those in the row before.
    let (mut bands, mut above): (Vec<(usize, usize, i32, i32)>, Vec<usize>) = (Vec::new(), Vec::new());
    for (y, row) in ink.data.chunks_exact(width).enumerate() {
        let cells: Vec<bool> = row.chunks(CELL).map(|cell| cell.contains(&1)).collect();
        let mut current = Vec::new();
        for (x0, x1) in ink_spans(&cells) {
            let y = y as i32;
            if let Some(&at) = above.iter().find(|&&at| bands[at].0 < x1 && bands[at].1 > x0) {
                let band = &mut bands[at];
                *band = (band.0.min(x0), band.1.max(x1), band.2, y);
                current.push(at);
            } else {
                current.push(bands.len());
                bands.push((x0, x1, y, y));
            }
        }
        above = current;
    }
    let mut boxes = Vec::new();
    for (x0, x1, y0, y1) in bands {
        let height = y1 - y0 + 1; // about the height of a lowercase x, so tall letters need more on both sides
        if (4..=24).contains(&height) {
            let (x0, x1) = ((x0 * CELL) as i32, (x1 * CELL) as i32);
            boxes.push((
                (x0 - 4).max(0),
                (y0 - height / 2 - 2).max(0),
                grey.w.min(x1 + 4),
                grey.h.min(y1 + height / 2 + 3),
            ));
        }
    }
    boxes
}

/// Runs of at least 20 cells (80 pixels) with ink in them and gaps of at most 2 cells between those.
fn ink_spans(cells: &[bool]) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize, usize)> = Vec::new(); // start, end, cells with ink
    for x in (0..cells.len()).filter(|&x| cells[x]) {
        match spans.last_mut() {
            Some((_, end, count)) if x - *end <= 2 => (*end, *count) = (x + 1, *count + 1),
            _ => spans.push((x, x + 1, 1)),
        }
    }
    spans.into_iter().filter(|span| span.2 >= 20).map(|(start, end, _)| (start, end)).collect()
}

/// Split a row of text into pieces of a dozen letters or so, cutting in the emptiest column nearby.
fn cut_pieces(grey: &Grey, (mut x0, y0, x1, y1): PxBox) -> Vec<PxBox> {
    let (height, mut pieces) = (y1 - y0, Vec::new());
    while x1 - x0 > 8 * height {
        let columns = x0 + 5 * height..x0 + 7 * height;
        let cut = columns.min_by_key(|&x| grey.column_contrast(x, y0, y1)).unwrap_or(x1);
        pieces.push((x0, y0, cut, y1));
        x0 = cut;
    }
    pieces.push((x0, y0, x1, y1));
    pieces
}

/// OCR rows of text again in short pieces, which the engine is much more willing to read.
/// All pieces go into one image, one per line, so this costs a single extra pass.
fn reread(img: &Image, grey: &Grey, boxes: &[PxBox]) -> Result<Vec<Line>> {
    const GAP: i32 = 16;
    let pieces: Vec<(usize, PxBox)> = boxes
        .iter()
        .enumerate()
        .flat_map(|(i, &rect)| cut_pieces(grey, rect).into_iter().map(move |piece| (i, piece)))
        .take(300) // far more than any page of text needed; a photo can look like thousands of rows
        .collect();
    let width = pieces.iter().map(|(_, p)| p.2 - p.0).max().unwrap_or(0) + 2 * GAP;
    let height = pieces.iter().map(|(_, p)| p.3 - p.1 + GAP).sum::<i32>() + GAP;
    let mut sheet = Image::new(width, height, match_color(img, boxes[0]));
    let (mut places, mut y) = (Vec::new(), GAP);
    for (i, piece) in pieces {
        sheet.paste(&img.crop(piece), GAP, y);
        places.push((i, piece, y));
        y += piece.3 - piece.1 + GAP;
    }
    let scale = (f64::from(OcrEngine::MaxImageDimension()?) / f64::from(width.max(height))).min(2.0);
    let mut rows: Vec<(usize, Line)> = Vec::new(); // in the order the engine returned them
    for word in recognize(&sheet, scale, Filter::Lanczos)?.into_iter().flatten() {
        let off_by = |p: &(usize, PxBox, i32)| {
            (f64::from(p.2) + f64::from(p.1.3 - p.1.1) / 2.0 - word.y - word.h / 2.0).abs()
        };
        let Some(&(i, piece, top)) = places.iter().min_by(|a, b| off_by(a).total_cmp(&off_by(b))) else { break };
        let moved = Word {
            x: word.x - f64::from(GAP) + f64::from(piece.0),
            y: word.y - f64::from(top) + f64::from(piece.1),
            ..word
        };
        match rows.iter_mut().find(|row| row.0 == i) {
            Some(row) => row.1.push(moved),
            None => rows.push((i, vec![moved])),
        }
    }
    Ok(rows
        .into_iter()
        .map(|(_, mut words)| {
            words.sort_by(|a, b| a.x.total_cmp(&b.x));
            words
        })
        .collect())
}

/// Widen a detected box to the right end of the printed word it sits on.
///
/// The engine sometimes reads only the start of a value: "arn:aws:iam." with the account ID after it
/// left out in every pass. The pixels still show the word going on, so follow them to the next gap.
/// Only to the right: in small fonts a box growing left can jump the space and cover the label.
pub fn cover_word(grey: &Grey, rect: PxBox) -> PxBox {
    use detect::PAD;
    let (x0, y0, x1, y1) = rect;
    // One row past the letters, so a tall stroke does not look like a blank column.
    let (top, bottom) = ((y0 + PAD - 1).max(0), grey.h.min(y1 - PAD + 2));
    let height = (bottom - top - 2).clamp(1, 60);
    let start = x1 - PAD;
    let (mut last, mut ended) = (start, false);
    for x in (start + 1).max(0)..grey.w.min(start + 30 * height) {
        if grey.column_contrast(x, top, bottom) > 24 {
            last = x; // a column with ink in it
        } else if f64::from(x - last) > 0.3 * f64::from(height) {
            ended = true; // wider than a gap between letters
            break;
        }
    }
    if !ended && start + 30 * height < grey.w {
        return rect; // no gap anywhere: a busy background or a ruled line, not a word
    }
    (x0, y0, (grey.w - 1).min(x1.max(last + PAD)), y1)
}
