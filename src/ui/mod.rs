//! Global keys, the capture overlay, the review window and the Text view, in plain Win32.
//!
//! Everything here runs on the UI thread except the keyboard hook and the scan, which each have a thread of
//! their own and only send events back.
pub mod app;
pub mod capture;
pub mod gdi;
pub mod keys;
pub mod overlay;
pub mod prompts;
pub mod review;
pub mod text;
pub mod window;

use crate::config::{app_dir, load_terms, log_error, terms_file};
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MB_ICONWARNING, MB_TOPMOST, MSG, MessageBoxW, TranslateMessage,
};
use windows::core::w;

pub type Color = [u8; 3];
pub const BG: Color = [0x1c, 0x1c, 0x1e];
pub const FG: Color = [0xe5, 0xe5, 0xe7];
pub const DIM: Color = [0x8e, 0x8e, 0x93];
pub const HOVER: Color = [0x2c, 0x2c, 0x2e];
pub const ACCENT: Color = [0x0a, 0x84, 0xff];
pub const ACCENT_HOVER: Color = [0x40, 0x9c, 0xff];
pub const DANGER: Color = [0xff, 0x45, 0x3a];
pub const WHITE: Color = [0xff; 3];

/// Send panics to error.log, by location only. The message can quote the string that was being sliced,
/// and that string can be captured text.
pub fn log_panics() {
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(|at| format!("{}:{}", at.file(), at.line()));
        log_error(&format!("panic at {}", place.unwrap_or_default()));
    }));
}

pub fn run() -> i32 {
    log_panics();
    let take_os_keys = !std::env::args().skip(1).any(|arg| arg == "--keep-os-shortcuts");
    // Per-monitor DPI awareness, before any window exists: screen, window and image coordinates are then all
    // physical pixels, and the selection matches the crop.
    // SAFETY: a plain setting of this process.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    if let Err(error) = std::fs::create_dir_all(app_dir()) {
        log_error(&format!("could not create the settings folder: {error}"));
    }

    let app = match app::App::open(std::rc::Rc::new(capture::Screen), crate::scan::scan) {
        Ok(app) => app,
        Err(error) => {
            log_error(&format!("could not start: {error}"));
            return 1;
        }
    };
    let Some(listener) = keys::Listener::start(app.events(), take_os_keys) else {
        // SAFETY: constant strings and no owner window.
        unsafe {
            MessageBoxW(
                None,
                w!("RedactShot is already running, or another app owns Ctrl+Shift+S."),
                w!("RedactShot"),
                MB_ICONWARNING | MB_TOPMOST,
            )
        };
        return 1;
    };
    app.set_listener(listener);
    // Creates the commented template on first run.
    if let Err(error) = load_terms(&terms_file()) {
        log_error(&format!("could not create the terms file: {error}"));
    }

    let mut message = MSG::default();
    // SAFETY: the standard message loop; the message outlives each call.
    unsafe {
        while GetMessageW(&mut message, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    0
}
