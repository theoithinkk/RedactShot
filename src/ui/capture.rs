//! What the app asks of the desktop: the frozen grab, the windows on it and the monitors.
//!
//! Boxes here are (x0, y0, x1, y1) with x1 and y1 exclusive. Screen boxes count from the primary monitor's
//! corner, so they can be negative; shot boxes count from the corner of the frozen grab.
use super::gdi::{Bitmap, rect};
use crate::{PxBox, export::Error, image::Image};
use windows::Win32::Foundation::{HWND, LPARAM, RECT};
use windows::Win32::Graphics::Dwm::{
    DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS, DWMWINDOWATTRIBUTE, DwmGetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, GetDC, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL, MONITORINFO, MonitorFromRect,
    ReleaseDC, SRCCOPY, UpdateWindow,
};
use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::BOOL;

pub fn shift_box(b: PxBox, dx: i32, dy: i32) -> PxBox {
    (b.0 + dx, b.1 + dy, b.2 + dx, b.3 + dy)
}

/// The part of a shot box that is inside the shot, or None if under 5 pixels of it are.
pub fn clamp_box(b: PxBox, (w, h): (i32, i32)) -> Option<PxBox> {
    let (x0, y0, x1, y1) = (b.0.max(0), b.1.max(0), b.2.min(w), b.3.min(h));
    (x1 - x0 >= 5 && y1 - y0 >= 5).then_some((x0, y0, x1, y1))
}

/// The first box that contains a point, which is the topmost window if they are in that order.
pub fn box_at(boxes: &[PxBox], x: i32, y: i32) -> Option<PxBox> {
    boxes.iter().copied().find(|b| (b.0..b.2).contains(&x) && (b.1..b.3).contains(&y))
}

/// The desktop as the app sees it. The tests put a made-up one in its place, so they never record the real
/// screen or take the keyboard.
pub trait Desktop {
    /// The whole virtual screen, and the screen position of its corner.
    fn grab(&self) -> Result<(Image, (i32, i32)), Error>;
    /// Screen boxes of the windows a person would call windows, topmost first.
    fn windows(&self) -> Vec<PxBox>;
    /// Screen box of the monitor that a screen box is on. Off every monitor it is the nearest one, or None.
    fn monitor(&self, on: PxBox, nearest: bool) -> Option<PxBox>;
    /// Size of the primary monitor.
    fn size(&self) -> (i32, i32);
    /// Where a window with this content size opens.
    fn place(&self, size: (i32, i32)) -> (i32, i32);
    /// Show a window and give it the keyboard.
    fn show(&self, hwnd: HWND);
}

/// The real one.
pub struct Screen;

impl Desktop for Screen {
    fn grab(&self) -> Result<(Image, (i32, i32)), Error> {
        // SAFETY: the DC is released on the same thread.
        unsafe {
            let origin = (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN));
            let (w, h) = (GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
            let mut shot = Bitmap::new(w, h)?;
            let screen = GetDC(None);
            let copied = BitBlt(shot.dc, 0, 0, w, h, Some(screen), origin.0, origin.1, SRCCOPY);
            ReleaseDC(None, screen);
            copied?;
            Ok((shot.to_image(), origin))
        }
    }

    fn windows(&self) -> Vec<PxBox> {
        let mut found: Vec<PxBox> = Vec::new();
        // SAFETY: the vector outlives the call, and nothing else uses it until EnumWindows returns.
        let _ = unsafe { EnumWindows(Some(visit), LPARAM(&raw mut found as isize)) };
        found
    }

    fn monitor(&self, on: PxBox, nearest: bool) -> Option<PxBox> {
        let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let flag = if nearest { MONITOR_DEFAULTTONEAREST } else { MONITOR_DEFAULTTONULL };
        // SAFETY: both structures outlive the calls, and the second one has its size set.
        let known = unsafe {
            let monitor = MonitorFromRect(&rect(on), flag);
            !monitor.is_invalid() && GetMonitorInfoW(monitor, &mut info).as_bool()
        };
        let r = info.rcMonitor;
        known.then_some((r.left, r.top, r.right, r.bottom))
    }

    fn size(&self) -> (i32, i32) {
        // SAFETY: no pointers.
        unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) }
    }

    fn place(&self, (w, h): (i32, i32)) -> (i32, i32) {
        let (screen_w, screen_h) = self.size();
        (((screen_w - w) / 2).max(0), ((screen_h - h) / 2).max(0))
    }

    /// Windows only lets the foreground thread hand over focus, so briefly share its input queue.
    fn show(&self, hwnd: HWND) {
        // SAFETY: a window of this thread. The input queues are separated again before returning.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd); // painted before anything slow happens
            let other = GetWindowThreadProcessId(GetForegroundWindow(), None);
            let mine = GetCurrentThreadId();
            let attached = other != 0 && other != mine && AttachThreadInput(other, mine, true).as_bool();
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
            let _ = SetFocus(Some(hwnd));
            if attached {
                let _ = AttachThreadInput(other, mine, false);
            }
        }
    }
}

unsafe extern "system" fn visit(hwnd: HWND, found: LPARAM) -> BOOL {
    // SAFETY: EnumWindows passes on the pointer it was given, to a vector that is still alive.
    if let Some(bounds) = unsafe { window_bounds(hwnd) } {
        unsafe { &mut *(found.0 as *mut Vec<PxBox>) }.push(bounds);
    }
    BOOL(1)
}

unsafe fn window_bounds(hwnd: HWND) -> Option<PxBox> {
    fn attribute<T: Default>(hwnd: HWND, name: DWMWINDOWATTRIBUTE) -> Option<T> {
        let mut value = T::default();
        // SAFETY: the size passed is the size of the value.
        unsafe { DwmGetWindowAttribute(hwnd, name, (&raw mut value).cast(), size_of::<T>() as u32) }.ok()?;
        Some(value)
    }
    // SAFETY: plain queries. A window that has closed in the meantime makes them fail.
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
            return None;
        }
        // Tool windows are the taskbar, tooltips and floating palettes; transparent ones are overlays that let
        // clicks through and often cover the whole screen without showing anything.
        if GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & (WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT).0 != 0 {
            return None;
        }
        let mut name = [0; 64];
        let length = GetClassNameW(hwnd, &mut name) as usize;
        if ["Progman", "WorkerW"].contains(&String::from_utf16_lossy(&name[..length]).as_str()) {
            return None; // the desktop itself
        }
    }
    // Cloaked windows are on another virtual desktop, or are suspended Store apps: "visible" but not shown.
    if attribute::<u32>(hwnd, DWMWA_CLOAKED).unwrap_or(0) != 0 {
        return None;
    }
    // Not GetWindowRect, which includes the invisible resize border around every window.
    let r: RECT = attribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS)?;
    Some((r.left, r.top, r.right, r.bottom))
}
