//! Draws text into test images with GDI, so the tests need no image library.
use redactshot::{PxBox, image::Image};
use windows::Win32::Foundation::{COLORREF, SIZE};
use windows::Win32::Graphics::Gdi::*;
use windows::core::HSTRING;

#[derive(Clone, Copy)]
pub struct Font {
    pub face: &'static str,
    pub px: i32,
    pub bold: bool,
}

pub const fn font(face: &'static str, px: i32) -> Font {
    Font { face, px, bold: false }
}

/// White text on black, as (width, height, one byte of coverage per pixel).
fn render_text(text: &str, font: Font) -> (i32, i32, Vec<u8>) {
    let utf16: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: every handle is released below, and the pixels are read before the bitmap goes.
    unsafe {
        let dc = CreateCompatibleDC(None);
        let weight = if font.bold { 700 } else { 400 };
        let handle = CreateFontW(
            -font.px, 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            ANTIALIASED_QUALITY, 0, &HSTRING::from(font.face),
        );
        let old_font = SelectObject(dc, handle.into());
        let mut size = SIZE::default();
        let _ = GetTextExtentPoint32W(dc, &utf16, &mut size);
        let (w, h) = (size.cx.max(1), size.cy.max(1));
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let bitmap = CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0).expect("bitmap");
        let old_bitmap = SelectObject(dc, bitmap.into());
        SetTextColor(dc, COLORREF(0xFF_FFFF));
        SetBkMode(dc, TRANSPARENT);
        let _ = TextOutW(dc, 0, 0, &utf16);
        let _ = GdiFlush();
        let pixels = std::slice::from_raw_parts(bits.cast::<u8>(), (w * h * 4) as usize);
        let mask = pixels.chunks_exact(4).map(|p| p[1]).collect();
        SelectObject(dc, old_bitmap);
        SelectObject(dc, old_font);
        let _ = DeleteObject(bitmap.into());
        let _ = DeleteObject(handle.into());
        let _ = DeleteDC(dc);
        (w, h, mask)
    }
}

pub fn text_width(text: &str, font: Font) -> i32 {
    if text.is_empty() { 0 } else { render_text(text, font).0 }
}

/// Draw text and return the box around its ink, x1 and y1 excluded.
pub fn text(img: &mut Image, x: i32, y: i32, text: &str, font: Font, color: [u8; 3]) -> PxBox {
    if text.is_empty() {
        return (x, y, x, y);
    }
    let (w, h, mask) = render_text(text, font);
    let mut ink = (i32::MAX, i32::MAX, 0, 0);
    for (i, &alpha) in mask.iter().enumerate().filter(|(_, a)| **a > 0) {
        let (px, py) = (x + i as i32 % w, y + i as i32 / w);
        if px < 0 || py < 0 || px >= img.w || py >= img.h {
            continue;
        }
        if alpha > 40 {
            ink = (ink.0.min(px), ink.1.min(py), ink.2.max(px + 1), ink.3.max(py + 1));
        }
        let at = ((py * img.w + px) * 3) as usize;
        for c in 0..3 {
            let (from, to) = (img.data[at + c] as i32, color[c] as i32);
            img.data[at + c] = (from + (to - from) * alpha as i32 / 255) as u8;
        }
    }
    let _ = h;
    ink
}

pub fn outline(img: &mut Image, (x0, y0, x1, y1): PxBox, width: i32, color: [u8; 3]) {
    img.fill((x0, y0, x1, y0 + width - 1), color);
    img.fill((x0, y1 - width + 1, x1, y1), color);
    img.fill((x0, y0, x0 + width - 1, y1), color);
    img.fill((x1 - width + 1, y0, x1, y1), color);
}
