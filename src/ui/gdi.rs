//! Small wrappers over GDI. Whatever creates a GDI object also frees it.
use super::Color;
use crate::{PxBox, image::Image};
use windows::Win32::Foundation::{COLORREF, HWND, RECT, SIZE};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::core::{Error, PCWSTR, Result};

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

pub fn colorref([r, g, b]: Color) -> COLORREF {
    COLORREF(u32::from_le_bytes([r, g, b, 0]))
}

pub fn rect((left, top, right, bottom): PxBox) -> RECT {
    RECT { left, top, right, bottom }
}

/// A bitmap in memory, selected into a device context of its own so it can be drawn from and to.
pub struct Bitmap {
    pub dc: HDC,
    handle: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u8,
    w: i32,
    h: i32,
}

impl Bitmap {
    pub fn new(w: i32, h: i32) -> Result<Self> {
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // negative: top row first
                biPlanes: 1,
                biBitCount: 24,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: every handle is checked, and freed in drop or on the way out.
        unsafe {
            let dc = CreateCompatibleDC(None);
            if dc.is_invalid() {
                return Err(Error::from_thread());
            }
            let mut bits = std::ptr::null_mut();
            match CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0) {
                Ok(handle) => {
                    let previous = SelectObject(dc, handle.into());
                    Ok(Self { dc, handle, previous, bits: bits.cast(), w, h })
                }
                Err(error) => {
                    let _ = DeleteDC(dc);
                    Err(error)
                }
            }
        }
    }

    /// The image with every channel passed through a function, which is how the overlay is dimmed.
    pub fn from_image(img: &Image, map: impl Fn(u8) -> u8) -> Result<Self> {
        let mut bitmap = Self::new(img.w, img.h)?;
        for (row, pixels) in bitmap.rows().zip(img.data.chunks_exact(img.w as usize * 3)) {
            for (to, from) in row.chunks_exact_mut(3).zip(pixels.chunks_exact(3)) {
                (to[0], to[1], to[2]) = (map(from[2]), map(from[1]), map(from[0])); // Windows stores blue first
            }
        }
        Ok(bitmap)
    }

    pub fn to_image(&mut self) -> Image {
        let (w, h) = (self.w, self.h);
        let mut data = Vec::with_capacity(w as usize * h as usize * 3);
        for row in self.rows() {
            data.extend(row[..w as usize * 3].chunks_exact(3).flat_map(|p| [p[2], p[1], p[0]]));
        }
        Image { w, h, data }
    }

    fn rows(&mut self) -> impl Iterator<Item = &mut [u8]> {
        let stride = (self.w as usize * 3).next_multiple_of(4); // rows of a bitmap start on 4 bytes
        // SAFETY: the section is stride * h bytes and lives as long as self. The flush finishes pending drawing.
        let bytes = unsafe {
            let _ = GdiFlush();
            std::slice::from_raw_parts_mut(self.bits, stride * self.h as usize)
        };
        bytes.chunks_exact_mut(stride)
    }

    /// Copy the part that falls inside a rectangle of the target, with the bitmap's corner at (x, y).
    pub fn draw(&self, dc: HDC, (x, y): (i32, i32), part: &RECT) {
        let (left, top) = (part.left.max(x), part.top.max(y));
        let (w, h) = (part.right.min(x + self.w) - left, part.bottom.min(y + self.h) - top);
        if w > 0 && h > 0 {
            // SAFETY: both device contexts are alive.
            let _ = unsafe { BitBlt(dc, left, top, w, h, Some(self.dc), left - x, top - y, SRCCOPY) };
        }
    }
}

impl Drop for Bitmap {
    fn drop(&mut self) {
        // SAFETY: both handles are ours, and the bitmap is deselected before it is deleted.
        unsafe {
            SelectObject(self.dc, self.previous);
            let _ = DeleteObject(self.handle.into());
            let _ = DeleteDC(self.dc);
        }
    }
}

pub struct Font {
    pub handle: HFONT,
    pub line_height: i32,
}

impl Font {
    /// A font in points at the system DPI.
    pub fn new(face: &str, points: i32) -> Self {
        let mut name = [0; 32];
        name.iter_mut().zip(face.encode_utf16()).for_each(|(to, from)| *to = from);
        // SAFETY: the description outlives the call. The font is deselected before the DC is released.
        unsafe {
            let handle = CreateFontIndirectW(&LOGFONTW {
                lfHeight: -((points * GetDpiForSystem() as i32 + 36) / 72),
                lfWeight: FW_NORMAL.0 as i32,
                lfCharSet: DEFAULT_CHARSET,
                lfFaceName: name,
                ..Default::default()
            });
            let mut metrics = TEXTMETRICW::default();
            with_font(handle, |dc| {
                let _ = GetTextMetricsW(dc, &mut metrics);
            });
            Self { handle, line_height: metrics.tmHeight }
        }
    }

    pub fn width(&self, text: &str) -> i32 {
        let (text, mut size): (Vec<u16>, _) = (text.encode_utf16().collect(), SIZE::default());
        with_font(self.handle, |dc| {
            // SAFETY: the DC is valid inside this closure.
            let _ = unsafe { GetTextExtentPoint32W(dc, &text, &mut size) };
        });
        size.cx
    }
}

impl Drop for Font {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is never left selected.
        let _ = unsafe { DeleteObject(self.handle.into()) };
    }
}

/// Run something with a screen DC that has a font selected, to measure text.
fn with_font(font: HFONT, measure: impl FnOnce(HDC)) {
    // SAFETY: the DC is released on the same thread, with its old font back in place.
    unsafe {
        let dc = GetDC(None);
        let previous = SelectObject(dc, font.into());
        measure(dc);
        SelectObject(dc, previous);
        ReleaseDC(None, dc);
    }
}

pub fn fill(dc: HDC, area: &RECT, color: Color) {
    // SAFETY: a stock brush, which must not be freed.
    unsafe {
        SetDCBrushColor(dc, colorref(color));
        FillRect(dc, area, HBRUSH(GetStockObject(DC_BRUSH).0));
    }
}

/// The four edges of a rectangle, drawn inwards.
pub fn edges(area: &RECT, width: i32) -> [RECT; 4] {
    let RECT { left, top, right, bottom } = *area;
    [
        RECT { bottom: top + width, ..*area },
        RECT { top: bottom - width, ..*area },
        RECT { right: left + width, ..*area },
        RECT { left: right - width, ..*area },
    ]
}

pub fn outline(dc: HDC, area: &RECT, width: i32, color: Color) {
    edges(area, width).iter().for_each(|edge| fill(dc, edge, color));
}

pub fn dashed_outline(dc: HDC, area: &RECT, color: Color) {
    let brush = LOGBRUSH { lbStyle: BS_SOLID, lbColor: colorref(color), lbHatch: 0 };
    // SAFETY: the pen is ours, and it is deselected before it is deleted.
    unsafe {
        let pen = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE | PS_ENDCAP_FLAT, 1, &brush, Some(&[4, 3]));
        let (old_pen, old_brush) = (SelectObject(dc, pen.into()), SelectObject(dc, GetStockObject(NULL_BRUSH)));
        let _ = Rectangle(dc, area.left, area.top, area.right, area.bottom);
        SelectObject(dc, old_brush);
        SelectObject(dc, old_pen);
        let _ = DeleteObject(pen.into());
    }
}

/// Draw one line of text with its top left corner at (x, y), cut off at the edges of a rectangle.
pub fn text(dc: HDC, font: &Font, color: Color, (x, y): (i32, i32), clip: &RECT, text: &str) {
    let text = wide(text);
    // SAFETY: the DC is valid, the text outlives the call, and the old font is put back.
    unsafe {
        let previous = SelectObject(dc, font.handle.into());
        SetTextColor(dc, colorref(color));
        SetBkMode(dc, TRANSPARENT);
        let _ = ExtTextOutW(
            dc, x, y, ETO_CLIPPED, Some(clip), PCWSTR(text.as_ptr()), text.len() as u32 - 1, None,
        );
        SelectObject(dc, previous);
    }
}

/// Handle WM_PAINT. Each part that changed is drawn off screen and copied over in one go, so nothing
/// flickers. The parts are separate rectangles rather than the box around them all: four thin edges of a
/// selection stay cheap on a desktop of several monitors.
pub fn paint(hwnd: HWND, draw: impl Fn(HDC, &RECT)) {
    let mut paint = PAINTSTRUCT::default();
    // SAFETY: BeginPaint and EndPaint are paired, and every object made here is freed here.
    unsafe {
        let mut parts = update_parts(hwnd);
        let dc = BeginPaint(hwnd, &mut paint);
        if parts.is_empty() {
            parts.push(paint.rcPaint);
        }
        for part in &parts {
            let (w, h) = (part.right - part.left, part.bottom - part.top);
            if w <= 0 || h <= 0 {
                continue;
            }
            let (buffer, bitmap) = (CreateCompatibleDC(Some(dc)), CreateCompatibleBitmap(dc, w, h));
            let previous = SelectObject(buffer, bitmap.into());
            let _ = SetViewportOrgEx(buffer, -part.left, -part.top, None);
            draw(buffer, part);
            let _ = BitBlt(dc, part.left, part.top, w, h, Some(buffer), part.left, part.top, SRCCOPY);
            SelectObject(buffer, previous);
            let _ = DeleteObject(bitmap.into());
            let _ = DeleteDC(buffer);
        }
        let _ = EndPaint(hwnd, &paint);
    }
}

/// The rectangles waiting to be painted.
fn update_parts(hwnd: HWND) -> Vec<RECT> {
    // SAFETY: the buffer is as large as Windows asked for and aligned for its header, and the region is freed.
    unsafe {
        let region = CreateRectRgn(0, 0, 0, 0);
        GetUpdateRgn(hwnd, region, false);
        let size = GetRegionData(region, 0, None);
        let mut data = vec![0u32; (size as usize).div_ceil(4)];
        let got = GetRegionData(region, size, Some(data.as_mut_ptr().cast()));
        let _ = DeleteObject(region.into());
        if got == 0 || data.is_empty() {
            return Vec::new();
        }
        let header = &*data.as_ptr().cast::<RGNDATAHEADER>();
        let first = data.as_ptr().byte_add(header.dwSize as usize).cast::<RECT>();
        std::slice::from_raw_parts(first, header.nCount as usize).to_vec()
    }
}

/// Mark part of a window for painting, or all of it.
pub fn invalidate(hwnd: HWND, area: Option<&RECT>) {
    // SAFETY: the rectangle is only read during the call.
    let _ = unsafe { InvalidateRect(Some(hwnd), area.map(|area| area as *const RECT), false) };
}

/// Size of a plain text button with this label.
pub fn button_size(font: &Font, label: &str) -> (i32, i32) {
    (font.width(label) + 28, font.line_height + 14)
}

#[derive(Clone, Copy)]
pub struct ButtonLook {
    pub primary: bool,
    pub enabled: bool,
    pub hover: bool,
}

pub fn button(dc: HDC, font: &Font, area: &RECT, label: &str, look: ButtonLook) {
    let background = match (look.primary, look.hover && look.enabled) {
        (true, false) => super::ACCENT,
        (true, true) => super::ACCENT_HOVER,
        (false, false) => super::BG,
        (false, true) => super::HOVER,
    };
    let color = match look {
        ButtonLook { enabled: false, .. } => super::DIM,
        ButtonLook { primary: true, .. } => super::WHITE,
        _ => super::FG,
    };
    fill(dc, area, background);
    text(dc, font, color, (area.left + 14, area.top + 7), area, label);
}
