//! The Text view: what OCR read, with the same words hidden as in the image.
//!
//! The text sits in a read-only edit control, and every way to copy out of it is redirected to our own
//! clipboard writer. The control's own copy would put the text in Win+V history and cloud sync.
use super::capture::Desktop;
use super::gdi::{self, ButtonLook, Font, rect, wide};
use super::window::{self, Handler, create, dark_title_bar, destroy, point};
use super::{BG, DIM, FG};
use crate::config::{error_log, log_error};
use crate::export::copy_text_to_clipboard;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{DC_BRUSH, GetStockObject, HDC, SetBkColor, SetDCBrushColor, SetTextColor};
use windows::Win32::UI::Controls::{EM_GETSEL, EM_LINESCROLL, EM_SETMARGINS, EM_SETSEL, WM_MOUSELEAVE};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, Result, w};

const COPY_ALL: &str = "Copy all";
const PADDING: i32 = 13;

pub struct TextWindow {
    hwnd: Cell<HWND>,
    edit: Cell<HWND>,
    /// The edit control's own procedure, which ours passes on to.
    edit_procedure: Cell<WNDPROC>,
    font: Font,
    text_font: Font,
    status: RefCell<String>,
    hover: Cell<bool>,
    pressed: Cell<bool>,
    /// Wheel movement that does not add up to a line yet; touchpads send it in small steps.
    wheel: Cell<i32>,
    on_close: Cell<Option<Box<dyn FnOnce()>>>,
}

impl TextWindow {
    /// The owner is the review window. Both are topmost, and an owned window stays above its owner.
    pub fn open(desktop: &dyn Desktop, owner: HWND, text: &str, on_close: Box<dyn FnOnce()>) -> Result<Rc<Self>> {
        let view = Rc::new(Self {
            hwnd: Cell::default(),
            edit: Cell::default(),
            edit_procedure: Cell::new(None),
            font: Font::new("Segoe UI", 10),
            text_font: Font::new("Consolas", 10),
            status: RefCell::new("Select text and press Ctrl+C, or copy it all".to_owned()),
            hover: Cell::new(false),
            pressed: Cell::new(false),
            wheel: Cell::new(0),
            on_close: Cell::new(Some(on_close)),
        });
        let mut near = RECT::default();
        // SAFETY: the rectangle outlives the call.
        let _ = unsafe { GetWindowRect(owner, &mut near) };
        let style = (WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, WS_EX_TOPMOST);
        let hwnd = create(&view, w!("RedactShotText"), "RedactShot - Text", style, (0, 0, 1, 1), Some(owner))?;
        view.hwnd.set(hwnd);
        if let Err(error) = view.create_edit() {
            destroy(hwnd);
            return Err(error);
        }
        dark_title_bar(hwnd);
        view.set_text(text);
        let bar = gdi::button_size(&view.font, COPY_ALL).1 + 20;
        let size = (
            80 * view.text_font.width("0") + 2 * PADDING,
            24 * view.text_font.line_height + 2 * PADDING + bar,
        );
        window::set_place(hwnd, Some((near.left + 40, near.top + 40)), size);
        desktop.show(hwnd);
        Ok(view)
    }

    fn create_edit(&self) -> Result<()> {
        let style = WS_CHILD | WS_VISIBLE | WINDOW_STYLE((ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32);
        // SAFETY: the control is a child, so it is gone before this structure is, and with it the pointer.
        unsafe {
            let edit = CreateWindowExW(
                WINDOW_EX_STYLE(0), w!("EDIT"), None, style, 0, 0, 1, 1, Some(self.hwnd.get()), None, None, None,
            )?;
            self.edit.set(edit);
            SetWindowLongPtrW(edit, GWLP_USERDATA, self as *const Self as isize);
            let own = SetWindowLongPtrW(edit, GWLP_WNDPROC, edit_procedure as *const () as isize);
            // The same layout, as the declaration of WNDPROC says.
            self.edit_procedure.set(std::mem::transmute::<isize, WNDPROC>(own));
            let font = WPARAM(self.text_font.handle.0 as usize);
            SendMessageW(edit, WM_SETFONT, Some(font), None);
            SendMessageW(edit, EM_SETMARGINS, Some(WPARAM((EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize)), None);
        }
        Ok(())
    }

    pub fn hwnd(&self) -> HWND {
        self.hwnd.get()
    }

    pub fn edit(&self) -> HWND {
        self.edit.get()
    }

    pub fn status(&self) -> String {
        self.status.borrow().clone()
    }

    pub fn set_text(&self, text: &str) {
        let text = wide(&text.replace('\n', "\r\n")); // what an edit control needs to break a line
        // SAFETY: the text outlives the call.
        let _ = unsafe { SetWindowTextW(self.edit.get(), PCWSTR(text.as_ptr())) };
    }

    /// Copy the text, or only the selected part. Nothing happens if nothing is selected.
    pub fn copy(&self, selection: bool) {
        let text = self.text(selection);
        if selection && text.is_empty() {
            return;
        }
        let status = match copy_text_to_clipboard(&text) {
            Ok(()) => "Copied".to_owned(),
            Err(error) => {
                log_error(&format!("text copy failed: {error}"));
                format!("Copy failed. Details: {}", error_log().display())
            }
        };
        self.status.replace(status);
        gdi::invalidate(self.hwnd.get(), None);
    }

    /// What the control holds, or the selected part, with the line ends the rest of the app uses.
    pub fn text(&self, selection: bool) -> String {
        let edit = self.edit.get();
        // SAFETY: the buffer is as long as the text plus its terminator, and the two numbers outlive the call.
        let (text, start, end) = unsafe {
            let mut text = vec![0; GetWindowTextLengthW(edit) as usize + 1];
            let length = GetWindowTextW(edit, &mut text) as usize;
            text.truncate(length);
            let (mut start, mut end) = (0u32, length as u32);
            if selection {
                let ends = (WPARAM(&raw mut start as usize), LPARAM(&raw mut end as isize));
                SendMessageW(edit, EM_GETSEL, Some(ends.0), Some(ends.1));
            }
            (text, start as usize, end as usize)
        };
        String::from_utf16_lossy(text.get(start..end).unwrap_or_default()).replace("\r\n", "\n")
    }

    /// The Copy all button.
    pub fn button(&self) -> RECT {
        let ((w, h), (bw, bh)) = (window::client_size(self.hwnd.get()), gdi::button_size(&self.font, COPY_ALL));
        rect((w - 12 - bw, h - 10 - bh, w - 12, h - 10))
    }

    fn resized(&self, (w, h): (i32, i32)) {
        let bar = self.font.line_height + 34;
        let (w, h) = (w - 2 * PADDING + 4, h - bar - 2 * PADDING);
        // SAFETY: no pointers.
        let _ = unsafe { MoveWindow(self.edit.get(), PADDING, PADDING, w.max(1), h.max(1), true) };
    }

    fn draw(&self, dc: HDC, area: &RECT) {
        gdi::fill(dc, area, BG);
        let button = self.button();
        let clip = RECT { left: 12, right: button.left, ..button };
        gdi::text(dc, &self.font, DIM, (15, button.top + 7), &clip, &self.status.borrow());
        let look = ButtonLook { primary: true, enabled: true, hover: self.hover.get() };
        gdi::button(dc, &self.font, &button, COPY_ALL, look);
    }

    fn set_hover(&self, hover: bool) {
        if self.hover.replace(hover) != hover {
            gdi::invalidate(self.hwnd.get(), Some(&self.button()));
        }
    }

    /// Keys and copy commands of the edit control. True if it must not see them.
    fn edit_message(&self, msg: u32, wparam: WPARAM) -> bool {
        let (ctrl, shift) = (window::key_down(VK_CONTROL), window::key_down(VK_SHIFT));
        match msg {
            WM_COPY | WM_CUT => self.copy(true),
            WM_KEYDOWN => match VIRTUAL_KEY(wparam.0 as u16) {
                // Posted, because closing here would destroy the control inside its own procedure.
                // SAFETY: the message carries no pointers.
                VK_ESCAPE => unsafe {
                    let _ = PostMessageW(Some(self.hwnd.get()), WM_CLOSE, WPARAM(0), LPARAM(0));
                },
                VK_C | VK_X | VK_INSERT if ctrl => self.copy(true),
                VK_DELETE if shift => self.copy(true),
                // SAFETY: no pointers.
                VK_A | VK_OEM_2 if ctrl => unsafe {
                    SendMessageW(self.edit.get(), EM_SETSEL, Some(WPARAM(0)), Some(LPARAM(-1)));
                },
                _ => return false,
            },
            // Ctrl+C arrives a second time as a character, and the control would copy on it.
            WM_CHAR => {}
            // The control's own menu has a Copy of its own.
            WM_CONTEXTMENU => {}
            // The control only follows the wheel when it has a scroll bar.
            WM_MOUSEWHEEL => {
                let moved = self.wheel.get() + 3 * (wparam.0 >> 16) as i16 as i32;
                self.wheel.set(moved % WHEEL_DELTA as i32);
                let lines = LPARAM(-(moved / WHEEL_DELTA as i32) as isize);
                // SAFETY: no pointers.
                unsafe { SendMessageW(self.edit.get(), EM_LINESCROLL, None, Some(lines)) };
            }
            _ => return false,
        }
        true
    }
}

unsafe extern "system" fn edit_procedure(edit: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: the pointer was set together with this procedure, to the structure that outlives the control.
    unsafe {
        let view = &*(GetWindowLongPtrW(edit, GWLP_USERDATA) as *const TextWindow);
        match catch_unwind(AssertUnwindSafe(|| view.edit_message(msg, wparam))) {
            Ok(false) => {}
            // After a panic the message is dropped as well: it may have been a copy.
            Ok(true) | Err(_) => return LRESULT(0),
        }
        let result = CallWindowProcW(view.edit_procedure.get(), edit, msg, wparam, lparam);
        if msg == WM_SETFOCUS {
            let _ = HideCaret(Some(edit)); // nothing can be typed here
        }
        result
    }
}

impl Handler for TextWindow {
    fn message(&self, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_PAINT => gdi::paint(hwnd, |dc, area| self.draw(dc, area)),
            WM_PRINTCLIENT => {
                let (w, h) = window::client_size(hwnd);
                self.draw(HDC(wparam.0 as *mut _), &rect((0, 0, w, h)));
            }
            WM_ERASEBKGND => return Some(LRESULT(1)),
            WM_SIZE => self.resized(point(lparam)),
            // SAFETY: the DC of the control, for the length of this message, and a stock brush.
            WM_CTLCOLORSTATIC => unsafe {
                let dc = HDC(wparam.0 as *mut _);
                SetTextColor(dc, gdi::colorref(FG));
                SetBkColor(dc, gdi::colorref(BG));
                SetDCBrushColor(dc, gdi::colorref(BG));
                return Some(LRESULT(GetStockObject(DC_BRUSH).0 as isize));
            },
            // SAFETY: a child of this window.
            WM_SETFOCUS => {
                let _ = unsafe { SetFocus(Some(self.edit.get())) };
            }
            WM_SETCURSOR if wparam.0 == hwnd.0 as usize && lparam.0 as u16 == HTCLIENT as u16 => {
                let over = window::contains(&self.button(), window::pointer(hwnd));
                window::set_cursor(if over { IDC_HAND } else { IDC_ARROW });
                return Some(LRESULT(1));
            }
            WM_MOUSEMOVE => {
                window::track_leave(hwnd);
                self.set_hover(window::contains(&self.button(), point(lparam)));
            }
            WM_MOUSELEAVE => self.set_hover(false),
            WM_LBUTTONDOWN => self.pressed.set(window::contains(&self.button(), point(lparam))),
            WM_LBUTTONUP => {
                if self.pressed.take() && window::contains(&self.button(), point(lparam)) {
                    self.copy(false);
                }
            }
            WM_DESTROY => {
                if let Some(on_close) = self.on_close.take() {
                    on_close();
                }
            }
            _ => return None,
        }
        Some(LRESULT(0))
    }
}
