//! The full-screen, dimmed, frozen copy of the desktop.
//!
//! Drag a region or click a window; F takes the monitor under the cursor, R the last region again. Esc,
//! right-click or a click on no window cancels.
use super::capture::{Desktop, box_at, clamp_box, shift_box};
use super::gdi::{self, Bitmap, Font, rect};
use super::window::{Handler, create, destroy, point};
use super::{BG, Color, FG};
use crate::{PxBox, image::Image};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::HDC;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{Result, w};

const OUTLINE: Color = [0x00, 0xa8, 0xff];

/// The crop and its shot box, or None if the capture was cancelled.
pub type Selection = Option<(Image, PxBox)>;
type OnDone = Box<dyn FnOnce(Selection)>;

pub struct Overlay {
    hwnd: Cell<HWND>,
    desktop: Rc<dyn Desktop>,
    /// Screen position of the shot.
    origin: (i32, i32),
    size: (i32, i32),
    /// Shot boxes of the windows, topmost first.
    windows: Vec<PxBox>,
    last: Option<PxBox>,
    font: Font,
    hint: Hint,
    /// The full grab and its dimmed copy. Let go as soon as there is a selection.
    pixels: RefCell<Option<(Image, Bitmap)>>,
    start: Cell<Option<(i32, i32)>>,
    outline: Cell<Option<PxBox>>,
    on_done: Cell<Option<OnDone>>,
}

struct Hint {
    text: String,
    plate: RECT,
}

impl Overlay {
    pub fn open(
        desktop: Rc<dyn Desktop>,
        shot: Image,
        origin: (i32, i32),
        windows: Vec<PxBox>,
        last: Option<PxBox>,
        on_done: OnDone,
    ) -> Result<Rc<Self>> {
        let (x, y) = pointer(origin);
        let (size, font) = (shot.size(), Font::new("Segoe UI", 10));
        let monitor = monitor_at(&*desktop, origin, size, x, y).unwrap_or((0, 0, size.0, size.1));
        let dimmed = Bitmap::from_image(&shot, |v| (v as u32 * 3 / 5) as u8)?;
        let overlay = Rc::new(Self {
            hwnd: Cell::default(),
            desktop,
            origin,
            size,
            hint: Hint::new(&font, monitor, last.is_some()),
            outline: Cell::new(box_at(&windows, x, y)),
            windows,
            last,
            font,
            pixels: RefCell::new(Some((shot, dimmed))),
            start: Cell::new(None),
            on_done: Cell::new(Some(on_done)),
        });
        let style = (WS_POPUP, WS_EX_TOPMOST | WS_EX_TOOLWINDOW);
        let place = (origin.0, origin.1, size.0, size.1);
        let hwnd = create(&overlay, w!("RedactShotCapture"), "RedactShot Capture", style, place, None)?;
        overlay.hwnd.set(hwnd);
        overlay.desktop.show(hwnd);
        Ok(overlay)
    }

    pub fn hwnd(&self) -> HWND {
        self.hwnd.get()
    }

    /// What a click would capture, or the region being dragged.
    pub fn outline(&self) -> Option<PxBox> {
        self.outline.get()
    }

    pub fn holds_pixels(&self) -> bool {
        self.pixels.borrow().is_some()
    }

    pub fn finish(&self, selection: Option<PxBox>) {
        let (pixels, on_done) = (self.pixels.take(), self.on_done.take());
        destroy(self.hwnd.get());
        // The full-screen grab is freed before the review window opens.
        let crop = selection.and_then(|b| pixels.map(|(shot, _)| (shot.crop(b), b)));
        if let Some(on_done) = on_done {
            on_done(crop);
        }
    }

    fn set_outline(&self, outline: Option<PxBox>) {
        let old = self.outline.replace(outline);
        if old != outline {
            for area in [old, outline].into_iter().flatten().map(outline_rect) {
                gdi::edges(&area, 2).iter().for_each(|edge| gdi::invalidate(self.hwnd.get(), Some(edge)));
            }
        }
    }

    fn moved(&self, x: i32, y: i32) {
        match self.start.get() {
            None => self.set_outline(box_at(&self.windows, x, y)),
            // Until it is clearly a drag, the window under the cursor stays outlined.
            Some(start) if !is_click(start, (x, y)) => self.set_outline(Some(drag_box(start, (x, y)))),
            Some(_) => {}
        }
    }

    fn released(&self, x: i32, y: i32) {
        // Taken before the capture is released, which reports back through WM_CAPTURECHANGED.
        if let Some(start) = self.start.take() {
            // SAFETY: no arguments.
            let _ = unsafe { ReleaseCapture() };
            self.finish(if is_click(start, (x, y)) {
                box_at(&self.windows, start.0, start.1)
            } else {
                clamp_box(drag_box(start, (x, y)), self.size)
            });
        }
    }

    fn key(&self, key: VIRTUAL_KEY) {
        match key {
            VK_ESCAPE => self.finish(None),
            VK_F => {
                let (x, y) = pointer(self.origin);
                self.finish(monitor_at(&*self.desktop, self.origin, self.size, x, y));
            }
            VK_R if self.last.is_some() => self.finish(self.last),
            _ => {}
        }
    }

    fn draw(&self, dc: HDC, area: &RECT) {
        if let Some((_, dimmed)) = &*self.pixels.borrow() {
            dimmed.draw(dc, (0, 0), area);
        }
        if let Some(outline) = self.outline.get() {
            gdi::outline(dc, &outline_rect(outline), 2, OUTLINE);
        }
        // Drawn on the overlay only: crops come from the shot.
        let plate = self.hint.plate;
        gdi::fill(dc, &plate, BG);
        gdi::text(dc, &self.font, FG, (plate.left + 13, plate.top + 5), &plate, &self.hint.text);
    }
}

impl Handler for Overlay {
    fn message(&self, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
        let (x, y) = point(lparam);
        match msg {
            WM_PAINT => gdi::paint(hwnd, |dc, area| self.draw(dc, area)),
            WM_PRINTCLIENT => self.draw(HDC(wparam.0 as *mut _), &rect((0, 0, self.size.0, self.size.1))),
            WM_ERASEBKGND => return Some(LRESULT(1)), // painted in one go, so nothing flickers
            // SAFETY: a system cursor, which is shared and never freed.
            WM_SETCURSOR => unsafe {
                SetCursor(LoadCursorW(None, IDC_CROSS).ok());
                return Some(LRESULT(1));
            },
            WM_MOUSEMOVE => self.moved(x, y),
            WM_LBUTTONDOWN => {
                self.start.set(Some((x, y)));
                // SAFETY: a window of this thread.
                unsafe { SetCapture(hwnd) };
            }
            WM_LBUTTONUP => self.released(x, y),
            // Another window took the mouse in the middle of a drag: drop the drag and stay usable.
            WM_CAPTURECHANGED => {
                if self.start.take().is_some() {
                    self.set_outline(None);
                }
            }
            WM_RBUTTONDOWN | WM_CLOSE => self.finish(None),
            WM_KEYDOWN => self.key(VIRTUAL_KEY(wparam.0 as u16)),
            // Closed by something other than finish: report a cancelled capture, or the app would wait forever.
            WM_DESTROY => {
                self.pixels.take();
                if let Some(on_done) = self.on_done.take() {
                    on_done(None);
                }
            }
            _ => return None,
        }
        Some(LRESULT(0))
    }
}

impl Hint {
    /// The keys, at the top of the monitor in use.
    fn new(font: &Font, (x0, y0, x1, _): PxBox, last: bool) -> Self {
        let last = if last { "    R: last region" } else { "" };
        let text = format!("Drag: region    Click: window    F: full screen{last}    Esc: cancel");
        let (w, h) = (font.width(&text) + 26, font.line_height + 10);
        let (left, top) = ((x0 + x1) / 2 - w / 2, y0 + 24 - h / 2);
        Self { text, plate: rect((left, top, left + w, top + h)) }
    }
}

/// The outline is two pixels wide, centred on the edge of the box.
fn outline_rect((x0, y0, x1, y1): PxBox) -> RECT {
    rect((x0 - 1, y0 - 1, x1 + 1, y1 + 1))
}

fn drag_box((x0, y0): (i32, i32), (x1, y1): (i32, i32)) -> PxBox {
    (x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1))
}

fn is_click(start: (i32, i32), end: (i32, i32)) -> bool {
    (end.0 - start.0).abs().max((end.1 - start.1).abs()) < 5
}

/// The mouse position in shot pixels.
fn pointer(origin: (i32, i32)) -> (i32, i32) {
    let mut at = POINT::default();
    // SAFETY: the point outlives the call. If it fails, the corner of the primary monitor is used.
    let _ = unsafe { GetCursorPos(&mut at) };
    (at.x - origin.0, at.y - origin.1)
}

/// Shot box of the monitor at a point of the shot.
fn monitor_at(desktop: &dyn Desktop, origin: (i32, i32), size: (i32, i32), x: i32, y: i32) -> Option<PxBox> {
    let (x, y) = (x + origin.0, y + origin.1);
    let monitor = desktop.monitor((x, y, x + 1, y + 1), true)?;
    clamp_box(shift_box(monitor, -origin.0, -origin.1), size)
}
