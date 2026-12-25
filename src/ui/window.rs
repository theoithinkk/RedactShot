//! The one window procedure that every RedactShot window shares.
use super::gdi::wide;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, PCWSTR, Result};

/// The state behind a window. The window holds one reference to it from creation to WM_NCDESTROY.
///
/// Many Win32 calls send messages straight back into this procedure (SetWindowPos, DestroyWindow, menus,
/// dialogs), so a handler must not hold a RefCell borrow across one of them.
pub trait Handler: Sized + 'static {
    /// None hands the message to Windows.
    fn message(&self, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT>;

    /// A panic was caught while handling a message. Closing the window also lets its owner know, so the app
    /// goes back to idle instead of waiting for a window that no longer works.
    fn failed(&self, hwnd: HWND) {
        destroy(hwnd);
    }
}

/// Create a window, hidden. Size and position are of the whole window, frame included.
pub fn create<T: Handler>(
    handler: &Rc<T>,
    class: PCWSTR,
    title: &str,
    (style, ex_style): (WINDOW_STYLE, WINDOW_EX_STYLE),
    (x, y, w, h): (i32, i32, i32, i32),
    parent: Option<HWND>,
) -> Result<HWND> {
    // SAFETY: the strings and the class outlive the calls. The handler pointer stays valid because the
    // procedure takes a reference of its own on WM_NCCREATE.
    unsafe {
        let instance = GetModuleHandleW(None)?.into();
        // Fails when the class is already there, which is fine; if it really is missing, the next call says so.
        RegisterClassW(&WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(procedure::<T>),
            hInstance: instance,
            hIcon: LoadIconW(None, IDI_APPLICATION)?,
            lpszClassName: class,
            ..Default::default()
        });
        let title = wide(title);
        let state = Some(Rc::as_ptr(handler).cast());
        CreateWindowExW(ex_style, class, PCWSTR(title.as_ptr()), style, x, y, w, h, parent, None, Some(instance), state)
    }
}

unsafe extern "system" fn procedure<T: Handler>(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: the user data is either empty or the Rc<T> that was counted on WM_NCCREATE and not yet released.
    unsafe {
        if msg == WM_NCCREATE {
            let state = (*(lparam.0 as *const CREATESTRUCTW)).lpCreateParams as *const T;
            Rc::increment_strong_count(state);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize);
        }
        let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const T;
        if state.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        if msg == WM_NCDESTROY {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Rc::from_raw(state));
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        // Held for the length of the call, because a handler may destroy its own window.
        Rc::increment_strong_count(state);
        let handler = Rc::from_raw(state);
        // A panic must not cross into Windows. The panic hook has already logged where it was.
        match catch_unwind(AssertUnwindSafe(|| handler.message(hwnd, msg, wparam, lparam))) {
            Ok(Some(result)) => result,
            Ok(None) => DefWindowProcW(hwnd, msg, wparam, lparam),
            Err(_) => {
                let _ = catch_unwind(AssertUnwindSafe(|| handler.failed(hwnd)));
                LRESULT(0)
            }
        }
    }
}

pub fn destroy(hwnd: HWND) {
    // SAFETY: an invalid handle only makes the call fail, for example when the window is already gone.
    let _ = unsafe { DestroyWindow(hwnd) };
}

/// Ask Windows for a dark title bar so the window frame matches the dark content.
pub fn dark_title_bar(hwnd: HWND) {
    let on = BOOL(1);
    // SAFETY: the attribute is a BOOL, and it is read during the call. Older versions of Windows refuse it.
    let _ = unsafe {
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const on).cast(), size_of::<BOOL>() as u32)
    };
}

/// The mouse position in a mouse message, in client pixels.
pub fn point(lparam: LPARAM) -> (i32, i32) {
    (lparam.0 as i16 as i32, (lparam.0 >> 16) as i16 as i32)
}

pub fn contains(area: &RECT, (x, y): (i32, i32)) -> bool {
    (area.left..area.right).contains(&x) && (area.top..area.bottom).contains(&y)
}

/// Size of the content of a window.
pub fn client_size(hwnd: HWND) -> (i32, i32) {
    let mut area = RECT::default();
    // SAFETY: the rectangle outlives the call.
    let _ = unsafe { GetClientRect(hwnd, &mut area) };
    (area.right, area.bottom)
}

/// Size of the whole window, frame included, for a content size.
pub fn outer_size(hwnd: HWND, (w, h): (i32, i32)) -> (i32, i32) {
    let mut area = RECT { left: 0, top: 0, right: w, bottom: h };
    // SAFETY: the rectangle outlives the call.
    unsafe {
        let style = WINDOW_STYLE(GetWindowLongW(hwnd, GWL_STYLE) as u32);
        let ex_style = WINDOW_EX_STYLE(GetWindowLongW(hwnd, GWL_EXSTYLE) as u32);
        let _ = AdjustWindowRectExForDpi(&mut area, style, false, ex_style, GetDpiForWindow(hwnd));
    }
    (area.right - area.left, area.bottom - area.top)
}

/// Resize a window to a content size, and move it if a position is given. This sends messages back to it.
pub fn set_place(hwnd: HWND, position: Option<(i32, i32)>, content: (i32, i32)) {
    let ((x, y), (w, h)) = (position.unwrap_or_default(), outer_size(hwnd, content));
    let keep = if position.is_none() { SWP_NOMOVE } else { SET_WINDOW_POS_FLAGS(0) };
    // SAFETY: no pointers.
    let _ = unsafe { SetWindowPos(hwnd, None, x, y, w, h, keep | SWP_NOZORDER | SWP_NOACTIVATE) };
}

/// Ask for a WM_MOUSELEAVE, so a button does not stay lit when the mouse leaves the window.
pub fn track_leave(hwnd: HWND) {
    let mut request = TRACKMOUSEEVENT {
        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    // SAFETY: the structure outlives the call.
    let _ = unsafe { TrackMouseEvent(&mut request) };
}

/// The mouse position in client pixels, for messages that do not carry it.
pub fn pointer(hwnd: HWND) -> (i32, i32) {
    let mut at = POINT::default();
    // SAFETY: the point outlives both calls.
    unsafe {
        let _ = GetCursorPos(&mut at);
        let _ = ScreenToClient(hwnd, &mut at);
    }
    (at.x, at.y)
}

pub fn set_cursor(name: PCWSTR) {
    // SAFETY: a system cursor, which is shared and never freed.
    unsafe { SetCursor(LoadCursorW(None, name).ok()) };
}

pub fn key_down(key: VIRTUAL_KEY) -> bool {
    // SAFETY: no pointers.
    unsafe { GetKeyState(key.0 as i32) < 0 }
}
