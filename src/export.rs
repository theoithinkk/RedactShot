//! Drawing the boxes, and the two ways out: a PNG file and the clipboard.
use crate::{PxBox, image::Image};
use std::path::{Path, PathBuf};
use std::{fs, io::BufWriter, thread, time::Duration};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::{CF_DIB, CF_UNICODETEXT};
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::core::w;

pub type Error = Box<dyn std::error::Error>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fill {
    /// Each box takes the colour around it.
    Match,
    Color([u8; 3]),
}

/// Median colour of a thin ring just outside a box, so a fill blends into the page.
/// Only pixels outside the box are read, so the colour says nothing about what was under it.
pub fn match_color(img: &Image, (x0, y0, x1, y1): PxBox) -> [u8; 3] {
    const RING: i32 = 3;
    let (w, h) = img.size();
    let strips = [
        (x0, (y0 - RING).max(0), x1 + 1, y0),
        (x0, y1 + 1, x1 + 1, h.min(y1 + 1 + RING)),
        ((x0 - RING).max(0), y0, x0, y1 + 1),
        (x1 + 1, y0, w.min(x1 + 1 + RING), y1 + 1),
    ];
    let ring: Vec<u8> = strips.iter().flat_map(|&strip| img.crop(strip).data).collect();
    if ring.is_empty() {
        return [0, 0, 0];
    }
    [0, 1, 2].map(|channel| {
        let mut values: Vec<u8> = ring.iter().skip(channel).step_by(3).copied().collect();
        let middle = values.len() / 2;
        *values.select_nth_unstable(middle).1
    })
}

/// Burn solid boxes into a copy. Always one flat colour, never blur or pixelation: mosaicked text can be
/// recovered (the Depix tool does exactly that), a solid fill cannot.
pub fn render(img: &Image, rects: &[PxBox], fill: Fill) -> Image {
    // Sample every colour before drawing, so one fill never bleeds into a neighbour's sample.
    let colors: Vec<[u8; 3]> = rects
        .iter()
        .map(|&rect| match fill {
            Fill::Match => match_color(img, rect),
            Fill::Color(color) => color,
        })
        .collect();
    let mut out = img.clone();
    for (&rect, color) in rects.iter().zip(colors) {
        out.fill(rect, color);
    }
    out
}

pub fn default_name() -> String {
    // SAFETY: no arguments, it only returns the time.
    let t = unsafe { GetLocalTime() };
    format!("redactshot_{:04}{:02}{:02}_{:02}{:02}{:02}.png", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

/// Plain PNG: no text, EXIF or ICC chunks, so the file carries no metadata.
pub fn write_png(img: &Image, path: &Path) -> Result<(), Error> {
    let mut encoder = png::Encoder::new(BufWriter::new(fs::File::create(path)?), img.w as u32, img.h as u32);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&img.data)?;
    writer.finish()?;
    Ok(())
}

pub fn save_png(img: &Image, folder: &Path) -> Result<PathBuf, Error> {
    fs::create_dir_all(folder)?;
    let name = default_name();
    let mut path = folder.join(&name);
    let mut n = 2;
    while path.exists() {
        // Two saves in the same second must not overwrite each other.
        path = folder.join(name.replace(".png", &format!("-{n}.png")));
        n += 1;
    }
    write_png(img, &path)?;
    Ok(path)
}

/// Put the image on the clipboard as CF_DIB and opt it out of clipboard history and cloud sync, so a
/// missed redaction does not linger in Win+V or reach other devices.
pub fn copy_to_clipboard(img: &Image) -> Result<(), Error> {
    let stride = (img.w as usize * 3).next_multiple_of(4);
    let size = stride * img.h as usize;
    let mut dib = Vec::with_capacity(40 + size);
    // BITMAPINFOHEADER: 24 bits, uncompressed, 96 dpi, bottom row first.
    for value in [40, img.w, img.h, 1 | 24 << 16, 0, size as i32, 3780, 3780, 0, 0] {
        dib.extend(value.to_le_bytes());
    }
    for row in img.data.chunks_exact(img.w as usize * 3).rev() {
        dib.extend(row.chunks_exact(3).flat_map(|p| [p[2], p[1], p[0]]));
        dib.resize(dib.len().next_multiple_of(4), 0); // the header is 40 bytes, so rows stay aligned
    }
    set_clipboard(CF_DIB.0 as u32, &dib)
}

/// Same as copy_to_clipboard, for text: kept out of clipboard history and cloud sync.
pub fn copy_text_to_clipboard(text: &str) -> Result<(), Error> {
    let bytes: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    set_clipboard(CF_UNICODETEXT.0 as u32, &bytes)
}

struct Clipboard;

impl Clipboard {
    fn open() -> Result<Self, Error> {
        for _ in 0..20 {
            // SAFETY: closed again when the value is dropped.
            if unsafe { OpenClipboard(None) }.is_ok() {
                return Ok(Self);
            }
            thread::sleep(Duration::from_millis(50)); // another program is holding the clipboard open
        }
        Err("the clipboard is busy".into())
    }

    fn set(&self, format: u32, data: &[u8]) -> windows::core::Result<()> {
        // SAFETY: the block is as large as the data copied into it, and it is freed only if the clipboard
        // did not take ownership of it.
        unsafe {
            let block: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, data.len())?;
            let target = GlobalLock(block);
            if target.is_null() {
                let error = windows::core::Error::from_thread();
                let _ = GlobalFree(Some(block));
                return Err(error);
            }
            std::ptr::copy_nonoverlapping(data.as_ptr(), target.cast(), data.len());
            let _ = GlobalUnlock(block);
            SetClipboardData(format, Some(HANDLE(block.0))).map(|_| ()).inspect_err(|_| {
                let _ = GlobalFree(Some(block));
            })
        }
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        // SAFETY: only exists while this thread has the clipboard open.
        let _ = unsafe { CloseClipboard() };
    }
}

fn set_clipboard(format: u32, data: &[u8]) -> Result<(), Error> {
    let clipboard = Clipboard::open()?;
    // SAFETY: the clipboard is open, and the names are constant strings.
    let opt_out = unsafe {
        EmptyClipboard()?;
        [
            RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory")),
            RegisterClipboardFormatW(w!("CanUploadToCloudClipboard")),
        ]
    };
    clipboard.set(format, data)?;
    for name in opt_out {
        clipboard.set(name, &0u32.to_le_bytes())?;
    }
    Ok(())
}
