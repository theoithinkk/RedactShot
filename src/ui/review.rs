//! The review window: the crop with its redactions exactly as they will be exported.
//!
//! Export stays disabled until the scan has finished, so nothing unredacted can leave early.
use super::capture::Desktop;
use super::gdi::{self, Bitmap, ButtonLook, Font, rect};
use super::text::TextWindow;
use super::window::{self, Handler, create, dark_title_bar, destroy, point};
use super::{ACCENT, BG, Color, DANGER, DIM, WHITE, prompts};
use crate::config::{Settings, error_log, log_error};
use crate::export::{Error, Fill, copy_to_clipboard, default_name, match_color, render, save_png, write_png};
use crate::image::{Filter, Image};
use crate::scan::Scan;
use crate::{Line, PxBox, detect::ocr_text};
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{ClientToScreen, HDC, IntersectClipRect, RestoreDC, SaveDC};
use windows::Win32::UI::Controls::WM_MOUSELEAVE;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{Result, w};

const HINT: &str = "Click a box to toggle it, drag to add one";
const BLACK: Fill = Fill::Color([0; 3]);

pub struct RedactionBox {
    /// In crop pixels, x1 and y1 included.
    pub rect: PxBox,
    pub reason: String,
    pub on: bool,
    /// What it is filled with, looked up once per change and not on every repaint.
    color: Color,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Button {
    Copy,
    Save,
    SaveAs,
    Text,
    ClearAll,
    /// The little square that shows the fill colour.
    Swatch,
    Fill,
}

impl Button {
    /// From right to left.
    const ALL: [Self; 7] =
        [Self::Copy, Self::Save, Self::SaveAs, Self::Text, Self::ClearAll, Self::Swatch, Self::Fill];

    fn needs_scan(self) -> bool {
        !matches!(self, Self::Fill | Self::Swatch)
    }
}

/// Where everything is, in client pixels.
#[derive(Default)]
struct Layout {
    banner: RECT,
    canvas: RECT,
    status: RECT,
    buttons: [RECT; Button::ALL.len()],
}

struct State {
    /// The unredacted pixels, dropped when the window closes.
    crop: Option<Arc<Image>>,
    preview: Option<Bitmap>,
    preview_size: (i32, i32),
    scale: f64,
    boxes: Vec<RedactionBox>,
    lines: Vec<Line>,
    banner: Vec<&'static str>,
    ready: bool,
    fill: Fill,
    /// The eyedropper is active.
    picking: bool,
    hint: String,
    status: String,
    layout: Layout,
    /// Where the mouse went down on the image, and where a drag has got to, in canvas pixels.
    start: Option<(i32, i32)>,
    draft: Option<(i32, i32)>,
    hover: Option<Button>,
    pressed: Option<Button>,
    /// The user dragged the window to a size, so it stops following its content.
    sized_by_user: bool,
}

pub struct ReviewWindow {
    this: Weak<Self>,
    hwnd: Cell<HWND>,
    desktop: Rc<dyn Desktop>,
    settings: Rc<RefCell<Settings>>,
    font: Font,
    state: RefCell<State>,
    text: RefCell<Option<Rc<TextWindow>>>,
    /// The last mouse position. Windows repeats it when a window changes size, and a status text that widens
    /// the window moves the image: without this, the two could go back and forth.
    mouse: Cell<Option<(i32, i32)>>,
    on_close: Cell<Option<Box<dyn FnOnce()>>>,
}

impl ReviewWindow {
    pub fn open(
        desktop: Rc<dyn Desktop>,
        crop: Arc<Image>,
        settings: Rc<RefCell<Settings>>,
        on_close: Box<dyn FnOnce()>,
    ) -> Result<Rc<Self>> {
        let ((screen_w, screen_h), (w, h)) = (desktop.size(), (crop.w as f64, crop.h as f64));
        let scale = (0.85 * screen_w as f64 / w).min((0.85 * screen_h as f64 - 100.0) / h).min(1.0);
        let (preview_size, preview) = if scale < 1.0 {
            let size = ((w * scale).round_ties_even().max(1.0) as i32, (h * scale).round_ties_even().max(1.0) as i32);
            (size, Bitmap::from_image(&crop.resize(size.0, size.1, Filter::Lanczos), |v| v)?)
        } else {
            (crop.size(), Bitmap::from_image(&crop, |v| v)?)
        };
        let fill = settings.borrow().fill();
        let state = State {
            crop: Some(crop),
            preview: Some(preview),
            preview_size,
            scale,
            boxes: Vec::new(),
            lines: Vec::new(),
            banner: Vec::new(),
            ready: false,
            fill,
            picking: false,
            hint: "Scanning...".to_owned(),
            status: "Scanning...".to_owned(),
            layout: Layout::default(),
            start: None,
            draft: None,
            hover: None,
            pressed: None,
            sized_by_user: false,
        };
        let review = Rc::new_cyclic(|this| Self {
            this: this.clone(),
            hwnd: Cell::default(),
            desktop,
            settings,
            font: Font::new("Segoe UI", 10),
            state: RefCell::new(state),
            text: RefCell::new(None),
            mouse: Cell::new(None),
            on_close: Cell::new(Some(on_close)),
        });
        let style = (WS_OVERLAPPEDWINDOW, WS_EX_TOPMOST);
        let hwnd = create(&review, w!("RedactShotReview"), "RedactShot", style, (0, 0, 1, 1), None)?;
        review.hwnd.set(hwnd);
        dark_title_bar(hwnd);
        let size = review.wanted_size();
        window::set_place(hwnd, Some(review.desktop.place(size)), size);
        review.desktop.show(hwnd);
        Ok(review)
    }

    pub fn scan_done(&self, scan: Scan) {
        {
            let mut state = self.state.borrow_mut();
            if state.crop.is_none() {
                return; // closed in the meantime
            }
            state.boxes.extend(scan.boxes.into_iter().map(|(rect, reason)| RedactionBox::new(rect, reason)));
            state.lines = scan.lines;
            state.banner = scan.warnings;
            state.ready = true;
            state.hint = HINT.to_owned();
            if scan.seconds > 0.0 {
                state.hint += &format!("  -  scanned in {:.1} s", scan.seconds);
            }
        }
        self.redraw();
    }

    // ---- what the tests look at
    pub fn hwnd(&self) -> HWND {
        self.hwnd.get()
    }

    pub fn ready(&self) -> bool {
        self.state.borrow().ready
    }

    /// Each box and whether it is on.
    pub fn boxes(&self) -> Vec<(PxBox, bool)> {
        self.state.borrow().boxes.iter().map(|b| (b.rect, b.on)).collect()
    }

    pub fn banner(&self) -> Vec<&'static str> {
        self.state.borrow().banner.clone()
    }

    pub fn status(&self) -> String {
        self.state.borrow().status.clone()
    }

    pub fn text_window(&self) -> Option<Rc<TextWindow>> {
        self.text.borrow().clone()
    }

    pub fn button(&self, button: Button) -> RECT {
        self.state.borrow().layout.buttons[button as usize]
    }

    /// The image, in client pixels.
    pub fn canvas(&self) -> RECT {
        self.state.borrow().layout.canvas
    }

    // ---- layout and drawing
    /// Take over a change to the boxes, the fill or the state, and show it.
    fn redraw(&self) {
        {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let Some(crop) = &state.crop else { return };
            for b in &mut state.boxes {
                b.color = match state.fill {
                    Fill::Match if b.on => match_color(crop, b.rect),
                    Fill::Match => BG,
                    Fill::Color(color) => color,
                };
            }
            state.status = state.default_status();
        }
        self.fit();
        gdi::invalidate(self.hwnd.get(), None);
        if let Some(view) = self.text_window() {
            view.set_text(&self.visible_text());
        }
    }

    fn set_status(&self, status: String) {
        if self.state.borrow().status == status {
            return;
        }
        self.state.borrow_mut().status = status;
        self.fit();
        let bar = self.state.borrow().layout.bar();
        gdi::invalidate(self.hwnd.get(), Some(&bar));
    }

    /// Size the window to its content, until the user has sized it.
    fn fit(&self) {
        let hwnd = self.hwnd.get();
        // SAFETY: no pointers.
        let fixed = unsafe { IsZoomed(hwnd).as_bool() || IsIconic(hwnd).as_bool() };
        if !fixed && !self.state.borrow().sized_by_user {
            let size = self.wanted_size();
            if size != window::client_size(hwnd) {
                window::set_place(hwnd, None, size);
            }
        }
        self.lay_out();
    }

    fn button_width(&self, state: &State, button: Button) -> i32 {
        if button == Button::Swatch { 12 } else { gdi::button_size(&self.font, state.label(button)).0 }
    }

    fn banner_height(&self, state: &State) -> i32 {
        if state.banner.is_empty() { 0 } else { state.banner.len() as i32 * self.font.line_height + 16 }
    }

    fn wanted_size(&self) -> (i32, i32) {
        let state = self.state.borrow();
        let buttons: i32 = Button::ALL.iter().map(|&b| self.button_width(&state, b) + 6).sum();
        let bar = self.font.width(&state.status) + 6 + buttons;
        let banner = state.banner.iter().map(|line| self.font.width(line) + 28).max().unwrap_or(0);
        let height = self.banner_height(&state) + 12 + state.preview_size.1 + 10 + self.font.line_height + 14 + 10;
        ((state.preview_size.0.max(bar) + 24).max(banner), height)
    }

    fn lay_out(&self) {
        let (width, _) = window::client_size(self.hwnd.get());
        let mut state = self.state.borrow_mut();
        let (w, h) = state.preview_size;
        let banner = rect((0, 0, width, self.banner_height(&state)));
        let (left, top) = ((width - w) / 2, banner.bottom + 12);
        let canvas = rect((left, top, left + w, top + h));
        let (bar_top, bar_height) = (canvas.bottom + 10, self.font.line_height + 14);
        let (mut right, mut buttons) = (width - 12, [RECT::default(); Button::ALL.len()]);
        for button in Button::ALL {
            let w = self.button_width(&state, button);
            let h = if button == Button::Swatch { 12 } else { bar_height };
            let top = bar_top + (bar_height - h) / 2;
            buttons[button as usize] = rect((right - w, top, right, top + h));
            right -= w + 6;
        }
        let status = rect((12, bar_top, right.max(12), bar_top + bar_height));
        state.layout = Layout { banner, canvas, status, buttons };
    }

    fn draw(&self, dc: HDC, area: &RECT) {
        gdi::fill(dc, area, BG);
        let state = self.state.borrow();
        let Layout { banner, canvas, status, buttons } = &state.layout;
        if !state.banner.is_empty() {
            gdi::fill(dc, banner, DANGER);
            for (i, line) in state.banner.iter().enumerate() {
                let x = (banner.right - self.font.width(line)) / 2;
                gdi::text(dc, &self.font, WHITE, (x, 8 + i as i32 * self.font.line_height), banner, line);
            }
        }
        // SAFETY: the clipping is undone by RestoreDC.
        unsafe {
            let saved = SaveDC(dc);
            IntersectClipRect(dc, canvas.left, canvas.top, canvas.right, canvas.bottom);
            state.draw_image(dc, area);
            let _ = RestoreDC(dc, saved);
        }
        gdi::text(dc, &self.font, DIM, (15, status.top + 7), status, &state.status);
        for button in Button::ALL {
            let place = &buttons[button as usize];
            if button == Button::Swatch {
                let color = if let Fill::Color(color) = state.fill { color } else { [0x80; 3] };
                gdi::fill(dc, place, color);
                gdi::outline(dc, place, 1, DIM);
            } else {
                let look = ButtonLook {
                    primary: button == Button::Copy,
                    enabled: state.enabled(button),
                    hover: state.hover == Some(button),
                };
                gdi::button(dc, &self.font, place, state.label(button), look);
            }
        }
    }

    // ---- mouse
    fn press(&self, at: (i32, i32)) {
        let mut state = self.state.borrow_mut();
        if let Some(button) = state.button_at(at) {
            state.pressed = Some(button);
        } else if window::contains(&state.layout.canvas, at) {
            let at = state.on_canvas(at);
            if state.picking {
                // Eyedropper: one click picks the fill colour.
                state.picking = false;
                let (x, y) = state.to_crop(at);
                let Some(color) = state.crop.as_ref().map(|crop| crop.pixel(x, y)) else { return };
                drop(state);
                return self.set_fill(Fill::Color(color));
            }
            (state.start, state.draft) = (Some(at), None);
        } else {
            return;
        }
        drop(state);
        // SAFETY: a window of this thread.
        unsafe { SetCapture(self.hwnd.get()) };
    }

    fn moved(&self, at: (i32, i32)) {
        let hwnd = self.hwnd.get();
        window::track_leave(hwnd);
        let mut state = self.state.borrow_mut();
        let on_canvas = state.on_canvas(at);
        if let Some(start) = state.start {
            let far = (on_canvas.0 - start.0).abs() + (on_canvas.1 - start.1).abs() > 4;
            if far || state.draft.is_some() {
                let old = state.draft.replace(on_canvas);
                for end in old.into_iter().chain([on_canvas]) {
                    for edge in gdi::edges(&state.draft_rect(start, end), 1) {
                        gdi::invalidate(hwnd, Some(&edge));
                    }
                }
            }
            return;
        }
        let over = state.button_at(at);
        let hover = if state.pressed.is_some() && state.pressed != over { None } else { over };
        self.set_hover(&mut state, hover);
        if state.pressed.is_none() && window::contains(&state.layout.canvas, at) {
            let status = state.explain(on_canvas);
            drop(state);
            self.set_status(status);
        }
    }

    fn set_hover(&self, state: &mut State, hover: Option<Button>) {
        let old = std::mem::replace(&mut state.hover, hover);
        if old != hover {
            for button in [old, hover].into_iter().flatten() {
                gdi::invalidate(self.hwnd.get(), Some(&state.layout.buttons[button as usize]));
            }
        }
    }

    fn release(&self, at: (i32, i32)) {
        let mut state = self.state.borrow_mut();
        // Taken before the capture is released, which reports back through WM_CAPTURECHANGED.
        let (pressed, start, draft) = (state.pressed.take(), state.start.take(), state.draft.take());
        let clicked = pressed.filter(|&b| state.button_at(at) == Some(b) && state.enabled(b));
        let at = state.on_canvas(at);
        if let Some(start) = start {
            if draft.is_some() {
                let ((x0, y0), (x1, y1)) = (state.to_crop(start), state.to_crop(at));
                let rect = (x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1));
                state.boxes.push(RedactionBox::new(rect, "drawn by you".to_owned()));
            } else {
                let hits = state.boxes_at(at);
                let on = !hits.iter().any(|&i| state.boxes[i].on); // overlapping boxes toggle together
                hits.into_iter().for_each(|i| state.boxes[i].on = on);
            }
        }
        drop(state);
        // SAFETY: no arguments.
        let _ = unsafe { ReleaseCapture() };
        if start.is_some() {
            self.redraw();
            let status = self.state.borrow().explain(at);
            self.set_status(status);
        }
        if let Some(button) = clicked {
            self.click(button);
        }
    }

    fn click(&self, button: Button) {
        match button {
            Button::Copy => self.copy(),
            Button::Save => self.save(),
            Button::SaveAs => self.save_as(),
            Button::Text => self.show_text(),
            Button::ClearAll => self.toggle_all(),
            Button::Swatch | Button::Fill => self.fill_menu(),
        }
    }

    /// Clear every redaction, or bring them all back if none are on.
    fn toggle_all(&self) {
        {
            let mut state = self.state.borrow_mut();
            let on = !state.boxes.iter().any(|b| b.on);
            state.boxes.iter_mut().for_each(|b| b.on = on);
        }
        self.redraw();
    }

    // ---- text view
    fn visible_text(&self) -> String {
        let state = self.state.borrow();
        let text = ocr_text(&state.lines, &state.rects());
        if text.is_empty() { "No text found.".to_owned() } else { text }
    }

    /// Open the OCR text of the whole shot, with the same words hidden as in the image.
    fn show_text(&self) {
        if let Some(view) = self.text_window() {
            return self.desktop.show(view.hwnd());
        }
        let this = self.this.clone();
        let on_close = move || {
            if let Some(review) = this.upgrade() {
                review.text.take();
            }
        };
        match TextWindow::open(&*self.desktop, self.hwnd.get(), &self.visible_text(), Box::new(on_close)) {
            Ok(view) => *self.text.borrow_mut() = Some(view),
            Err(error) => log_error(&format!("could not open the Text view: {error}")),
        }
    }

    fn close_text(&self) {
        // Taken first: closing it reports back and takes it again.
        let view = self.text.take();
        if let Some(view) = view {
            destroy(view.hwnd());
        }
    }

    // ---- fill colour
    fn menu_labels(&self) -> Vec<String> {
        let fill = self.state.borrow().fill;
        let picked = fill != BLACK && fill != Fill::Match;
        [
            (fill == BLACK, "Black"),
            (fill == Fill::Match, "Match background"),
            (picked, "Pick from image"),
            (false, "Custom colour..."),
        ]
        .map(|(on, label)| format!("{}{label}", if on { "\u{2713}  " } else { "     " }))
        .into()
    }

    fn fill_menu(&self) {
        let (hwnd, button) = (self.hwnd.get(), self.button(Button::Fill));
        let mut corner = POINT { x: button.left, y: button.top - 4 };
        // SAFETY: the point outlives the call.
        let _ = unsafe { ClientToScreen(hwnd, &mut corner) };
        match prompts::menu(hwnd, self.menu_labels().len(), (corner.x, corner.y)) {
            Some(0) => self.set_fill(BLACK),
            Some(1) => self.set_fill(Fill::Match),
            Some(2) => self.start_picking(),
            Some(3) => {
                let initial = match self.state.borrow().fill {
                    Fill::Color(color) => color,
                    Fill::Match => [0xa0; 3],
                };
                if let Some(color) = prompts::pick_color(hwnd, initial) {
                    self.set_fill(Fill::Color(color));
                }
            }
            _ => {}
        }
    }

    /// The next click on the image picks the fill colour.
    pub fn start_picking(&self) {
        let status = {
            let mut state = self.state.borrow_mut();
            state.picking = true;
            state.default_status()
        };
        self.set_status(status);
    }

    pub fn fill(&self) -> Fill {
        self.state.borrow().fill
    }

    pub fn set_fill(&self, fill: Fill) {
        self.state.borrow_mut().fill = fill;
        self.settings.borrow_mut().set_fill(fill);
        self.save_settings();
        self.redraw();
    }

    fn save_settings(&self) {
        if let Err(error) = self.settings.borrow().save() {
            log_error(&format!("could not save settings: {error}"));
        }
    }

    // ---- export
    fn export(&self, action: impl FnOnce(&Image) -> std::result::Result<(), Error>) {
        let image = {
            let state = self.state.borrow();
            let Some(crop) = state.crop.as_ref().filter(|_| state.ready) else { return };
            render(crop, &state.rects(), state.fill)
        };
        match action(&image) {
            Ok(()) => self.close(),
            Err(error) => self.export_failed(&*error),
        }
    }

    fn export_failed(&self, error: &dyn std::error::Error) {
        log_error(&format!("export failed: {error}"));
        self.set_status(format!("Export failed. Details: {}", error_log().display()));
    }

    fn copy(&self) {
        self.export(copy_to_clipboard);
    }

    fn save(&self) {
        let folder = self.settings.borrow().save_dir();
        self.export(|img| save_png(img, &folder).map(|_| ()));
    }

    fn save_as(&self) {
        if !self.ready() {
            return;
        }
        let folder = self.settings.borrow().save_dir();
        let picked = std::fs::create_dir_all(&folder)
            .map_err(Error::from)
            .and_then(|()| Ok(prompts::save_path(self.hwnd.get(), &folder, &default_name())?));
        match picked {
            Ok(Some(path)) => {
                if let Some(folder) = path.parent() {
                    self.settings.borrow_mut().set_save_dir(folder);
                    self.save_settings();
                }
                self.export(|img| write_png(img, &path));
            }
            Ok(None) => {}
            Err(error) => self.export_failed(&*error),
        }
    }

    // ---- keys and closing
    fn key(&self, key: VIRTUAL_KEY) {
        let ctrl = window::key_down(VK_CONTROL);
        match key {
            VK_RETURN => self.copy(),
            VK_C if ctrl => self.copy(),
            VK_S if ctrl => self.save(),
            VK_ESCAPE => {
                let picking = std::mem::take(&mut self.state.borrow_mut().picking);
                // Esc leaves the eyedropper first, then closes.
                if picking { self.redraw() } else { self.close() }
            }
            _ => {}
        }
    }

    pub fn close(&self) {
        self.close_text();
        destroy(self.hwnd.get());
    }

    /// Drop the unredacted pixels and text, however the window was closed.
    fn closed(&self) {
        self.close_text();
        {
            let mut state = self.state.borrow_mut();
            (state.crop, state.preview, state.ready) = (None, None, false);
            (state.boxes, state.lines) = (Vec::new(), Vec::new());
        }
        if let Some(on_close) = self.on_close.take() {
            on_close();
        }
    }
}

impl RedactionBox {
    fn new(rect: PxBox, reason: String) -> Self {
        Self { rect, reason, on: true, color: BG }
    }
}

impl Layout {
    /// The strip with the status text and the buttons.
    fn bar(&self) -> RECT {
        RECT { right: self.banner.right, ..self.status }
    }
}

impl State {
    /// The boxes that are on.
    fn rects(&self) -> Vec<PxBox> {
        self.boxes.iter().filter(|b| b.on).map(|b| b.rect).collect()
    }

    fn label(&self, button: Button) -> &'static str {
        match button {
            Button::Copy => "Copy",
            Button::Save => "Save",
            Button::SaveAs => "Save as...",
            Button::Text => "Text",
            Button::ClearAll if !self.boxes.is_empty() && !self.boxes.iter().any(|b| b.on) => "Restore all",
            Button::ClearAll => "Clear all",
            Button::Swatch => "",
            Button::Fill => "Fill",
        }
    }

    fn enabled(&self, button: Button) -> bool {
        self.ready || !button.needs_scan()
    }

    fn button_at(&self, at: (i32, i32)) -> Option<Button> {
        Button::ALL.into_iter().find(|&b| window::contains(&self.layout.buttons[b as usize], at))
    }

    fn default_status(&self) -> String {
        if self.picking {
            return "Click the image to pick a fill colour. Esc cancels.".to_owned();
        }
        if !self.ready {
            return self.hint.clone();
        }
        let on = self.rects().len();
        let off = match self.boxes.len() - on {
            0 => String::new(),
            off => format!(", {off} off"),
        };
        format!("{on} redacted{off}  -  {}", self.hint)
    }

    /// Why the boxes under a point are there, or the usual status text.
    fn explain(&self, at: (i32, i32)) -> String {
        let reasons: Vec<String> = self
            .boxes_at(at)
            .into_iter()
            .map(|i| &self.boxes[i])
            .map(|b| format!("{}: {}", if b.on { "Redacted" } else { "Visible" }, b.reason))
            .collect();
        if reasons.is_empty() { self.default_status() } else { reasons.join("; ") }
    }

    fn on_canvas(&self, (x, y): (i32, i32)) -> (i32, i32) {
        (x - self.layout.canvas.left, y - self.layout.canvas.top)
    }

    /// The crop pixel at a point of the preview, or the nearest one.
    fn to_crop(&self, (x, y): (i32, i32)) -> (i32, i32) {
        let (w, h) = self.crop.as_ref().map_or((1, 1), |crop| crop.size());
        let map = |v: i32, size: i32| ((v as f64 / self.scale).round_ties_even() as i32).clamp(0, size - 1);
        (map(x, w), map(y, h))
    }

    fn boxes_at(&self, at: (i32, i32)) -> Vec<usize> {
        let (x, y) = self.to_crop(at);
        let hit = |(x0, y0, x1, y1): PxBox| (x0..=x1).contains(&x) && (y0..=y1).contains(&y);
        (0..self.boxes.len()).filter(|&i| hit(self.boxes[i].rect)).collect()
    }

    /// The outline of a box that is being dragged, in client pixels.
    fn draft_rect(&self, a: (i32, i32), b: (i32, i32)) -> RECT {
        let RECT { left, top, .. } = self.layout.canvas;
        rect((left + a.0.min(b.0), top + a.1.min(b.1), left + a.0.max(b.0) + 1, top + a.1.max(b.1) + 1))
    }

    /// The crop with its boxes. The fill is what gets exported; the thin outline is preview only.
    fn draw_image(&self, dc: HDC, area: &RECT) {
        let RECT { left, top, .. } = self.layout.canvas;
        if let Some(preview) = &self.preview {
            preview.draw(dc, (left, top), area);
        }
        let scaled = |v: i32| (v as f64 * self.scale).round() as i32;
        for b in &self.boxes {
            let (x0, y0) = (left + scaled(b.rect.0), top + scaled(b.rect.1));
            let (x1, y1) = (left + scaled(b.rect.2 + 1), top + scaled(b.rect.3 + 1));
            let outline = rect((x0, y0, x1 + 1, y1 + 1));
            if b.on {
                gdi::fill(dc, &rect((x0, y0, x1, y1)), b.color);
                gdi::outline(dc, &outline, 1, ACCENT);
            } else {
                gdi::dashed_outline(dc, &outline, DANGER);
            }
        }
        if let (Some(start), Some(end)) = (self.start, self.draft) {
            gdi::outline(dc, &self.draft_rect(start, end), 1, ACCENT);
        }
    }
}

impl Handler for ReviewWindow {
    fn message(&self, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_PAINT => gdi::paint(hwnd, |dc, area| self.draw(dc, area)),
            WM_PRINTCLIENT => {
                let (w, h) = window::client_size(hwnd);
                self.draw(HDC(wparam.0 as *mut _), &rect((0, 0, w, h)));
            }
            WM_ERASEBKGND => return Some(LRESULT(1)), // painted in one go, so nothing flickers
            WM_SIZING => {
                self.state.borrow_mut().sized_by_user = true;
                return None;
            }
            WM_SIZE => self.lay_out(),
            WM_DPICHANGED => {} // the layout stays as it was opened
            WM_SETCURSOR if lparam.0 as u16 == HTCLIENT as u16 => {
                let (at, state) = (window::pointer(hwnd), self.state.borrow());
                window::set_cursor(match state.button_at(at) {
                    Some(button) if state.enabled(button) => IDC_HAND,
                    None if window::contains(&state.layout.canvas, at) => IDC_CROSS,
                    _ => IDC_ARROW,
                });
                return Some(LRESULT(1));
            }
            WM_LBUTTONDOWN => self.press(point(lparam)),
            WM_MOUSEMOVE => {
                let at = Some(point(lparam));
                if self.mouse.replace(at) != at {
                    self.moved(point(lparam));
                }
            }
            WM_LBUTTONUP => self.release(point(lparam)),
            WM_MOUSELEAVE => {
                self.mouse.set(None);
                self.set_hover(&mut self.state.borrow_mut(), None);
            }
            // Another window took the mouse in the middle of a drag: forget the drag.
            WM_CAPTURECHANGED => {
                let mut state = self.state.borrow_mut();
                state.pressed = None;
                if state.start.take().is_some() {
                    state.draft = None;
                    gdi::invalidate(hwnd, None);
                }
            }
            WM_KEYDOWN => self.key(VIRTUAL_KEY(wparam.0 as u16)),
            WM_MEASUREITEM => prompts::measure_item(lparam, &self.font, &self.menu_labels()),
            WM_DRAWITEM => prompts::draw_item(lparam, &self.font, &self.menu_labels()),
            WM_CLOSE => self.close(),
            WM_DESTROY => self.closed(),
            _ => return None,
        }
        Some(LRESULT(0))
    }
}
