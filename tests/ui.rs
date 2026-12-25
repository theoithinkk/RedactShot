//! Tests for the keys, the overlay, the review window, the Text view and the app that ties them together.
//!
//! No real key presses and no real screen: the hook's decision is called directly, and the windows get made-up
//! shots and open far off screen, without taking the keyboard from whoever is running this.
use redactshot::config::Settings;
use redactshot::export::{Fill, copy_text_to_clipboard, render};
use redactshot::image::Image;
use redactshot::scan::{OCR_FAILED, QR_FAILED, QR_UNREADABLE, Scan};
use redactshot::ui::app::{App, Event};
use redactshot::ui::capture::{Desktop, Screen, box_at, clamp_box, shift_box};
use redactshot::ui::keys::Keys;
use redactshot::ui::overlay::{Overlay, Selection};
use redactshot::ui::review::{Button, ReviewWindow};
use redactshot::ui::window::{Handler, create};
use redactshot::{PxBox, Word, export};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HGLOBAL, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::UpdateWindow;
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows::Win32::System::Threading::{GR_GDIOBJECTS, GR_USEROBJECTS, GetCurrentProcess, GetGuiResources};
use windows::Win32::UI::Controls::EM_SETSEL;
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

const WHITE: [u8; 3] = [255; 3];
const RED: [u8; 3] = [255, 0, 0];
const BLUE: [u8; 3] = [0, 0, 255];
const CF_UNICODETEXT: u32 = 13;

/// Windows, the clipboard and the settings folder are shared by the whole process, so these tests take turns.
/// The settings, terms and log go to a temporary folder: the real ones are never read or written.
fn alone() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    static SETUP: Once = Once::new();
    let turn = TURN.lock().unwrap_or_else(|broken| broken.into_inner());
    SETUP.call_once(|| {
        let _ = std::fs::remove_dir_all(temp());
        std::fs::create_dir_all(temp()).unwrap();
        // SAFETY: every test that reads the environment waits for its turn first.
        unsafe { std::env::set_var("APPDATA", temp()) };
        // As the app does, so sizes and positions are physical pixels here too.
        let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    });
    turn
}

fn temp() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("redactshot-ui")
}

/// A desktop that does not exist, off every real screen.
struct FakeDesktop {
    shot: Image,
    origin: Cell<(i32, i32)>,
    windows: Vec<PxBox>,
    /// What the monitor query answers. None gives back the box it was asked about.
    monitor: Cell<Option<PxBox>>,
    monitor_on: Cell<bool>,
    visible: bool,
}

impl FakeDesktop {
    fn new() -> Self {
        Self {
            shot: Image::new(400, 300, WHITE),
            origin: Cell::new((-3000, -3000)),
            windows: Vec::new(),
            monitor: Cell::new(None),
            monitor_on: Cell::new(true),
            visible: false,
        }
    }
}

impl Desktop for FakeDesktop {
    fn grab(&self) -> Result<(Image, (i32, i32)), export::Error> {
        Ok((self.shot.clone(), self.origin.get()))
    }
    fn windows(&self) -> Vec<PxBox> {
        self.windows.clone()
    }
    fn monitor(&self, on: PxBox, _: bool) -> Option<PxBox> {
        self.monitor_on.get().then(|| self.monitor.get().unwrap_or(on))
    }
    fn size(&self) -> (i32, i32) {
        (1920, 1200)
    }
    fn place(&self, _: (i32, i32)) -> (i32, i32) {
        (-3000, -3000)
    }
    fn show(&self, hwnd: HWND) {
        if self.visible {
            // A window that cannot be activated has no taskbar button either.
            unsafe {
                let style = GetWindowLongW(hwnd, GWL_EXSTYLE) | WS_EX_NOACTIVATE.0 as i32;
                SetWindowLongW(hwnd, GWL_EXSTYLE, style);
                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                let _ = UpdateWindow(hwnd);
            }
        }
    }
}

fn send(hwnd: HWND, msg: u32, wparam: usize, lparam: isize) {
    unsafe { SendMessageW(hwnd, msg, Some(WPARAM(wparam)), Some(LPARAM(lparam))) };
}

fn mouse(hwnd: HWND, msg: u32, (x, y): (i32, i32)) {
    send(hwnd, msg, 0, (y << 16 | (x & 0xffff)) as isize);
}

fn click(hwnd: HWND, at: (i32, i32)) {
    mouse(hwnd, WM_LBUTTONDOWN, at);
    mouse(hwnd, WM_LBUTTONUP, at);
}

fn middle(r: RECT) -> (i32, i32) {
    ((r.left + r.right) / 2, (r.top + r.bottom) / 2)
}

/// Press a key, with Ctrl down if asked. Only this thread's idea of the keyboard changes.
fn key(hwnd: HWND, key: VIRTUAL_KEY, ctrl: bool) {
    let set = |down: bool| {
        let mut keys = [0; 256];
        keys[VK_CONTROL.0 as usize] = if down { 0x80 } else { 0 };
        unsafe { SetKeyboardState(&keys) }.unwrap();
    };
    set(ctrl);
    send(hwnd, WM_KEYDOWN, key.0 as usize, 0);
    set(false);
}

fn is_window(hwnd: HWND) -> bool {
    unsafe { IsWindow(Some(hwnd)) }.as_bool()
}

fn pump() {
    let mut message = MSG::default();
    unsafe {
        while PeekMessageW(&mut message, None, 0, 0, PM_REMOVE).as_bool() {
            DispatchMessageW(&message);
        }
    }
}

fn wait_until(done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out");
        std::thread::sleep(Duration::from_millis(5));
        pump();
    }
}

fn word(text: &str, x: f64, y: f64, w: f64) -> Word {
    Word { text: text.to_owned(), x, y, w, h: 10.0 }
}

fn open_review(crop: Image) -> (Rc<ReviewWindow>, Rc<Cell<bool>>) {
    let closed = Rc::new(Cell::new(false));
    let on_close = {
        let closed = closed.clone();
        Box::new(move || closed.set(true))
    };
    let settings = Rc::new(RefCell::new(Settings::default()));
    settings.borrow_mut().set_save_dir(&temp().join("shots"));
    let review = ReviewWindow::open(Rc::new(FakeDesktop::new()), Arc::new(crop), settings, on_close).unwrap();
    (review, closed)
}

fn on_canvas(review: &ReviewWindow, (x, y): (i32, i32)) -> (i32, i32) {
    (review.canvas().left + x, review.canvas().top + y)
}

fn saved_files() -> usize {
    std::fs::read_dir(temp().join("shots")).map_or(0, |files| files.count())
}

// ---------------------------------------------------------------------------- keys and geometry

#[test]
fn hook_tells_the_keys_apart() {
    let cases: [(&[VIRTUAL_KEY], VIRTUAL_KEY, Option<Event>, bool); 6] = [
        (&[], VK_SNAPSHOT, Some(Event::Trigger), false),
        (&[VK_SHIFT], VK_SNAPSHOT, Some(Event::Repeat), false),
        (&[VK_LWIN], VK_SNAPSHOT, Some(Event::Trigger), true),
        (&[VK_LWIN, VK_SHIFT], VK_S, Some(Event::Trigger), true),
        (&[VK_SHIFT], VK_S, None, false),
        (&[VK_SHIFT], VK_R, None, false),
    ];
    let same = |a: &Option<Event>, b: &Option<Event>| {
        a.as_ref().map(std::mem::discriminant) == b.as_ref().map(std::mem::discriminant)
    };
    let mut keys = Keys::default();
    for (held, key, expected, mask) in cases {
        let pressed = |key| held.contains(&key);
        let first = keys.decide(key, true, pressed);
        assert!(same(&first.event, &expected) && first.swallow == expected.is_some(), "{held:?} {key:?}");
        assert_eq!(first.tap_mask, mask, "{held:?} {key:?}"); // or releasing Win would open Start
        let again = keys.decide(key, true, pressed); // auto-repeat adds no second event
        assert!(again.event.is_none() && again.swallow == first.swallow);
        assert_eq!(keys.decide(key, false, pressed).swallow, first.swallow); // its key-up is swallowed too
        assert!(!keys.decide(key, false, pressed).swallow);
    }
}

#[test]
fn capture_geometry() {
    assert_eq!(shift_box((-1900, 10, -1000, 500), 1920, 0), (20, 10, 920, 500)); // a monitor left of the primary
    assert_eq!(clamp_box((-8, -8, 400, 300), (300, 200)), Some((0, 0, 300, 200)));
    assert_eq!(clamp_box((290, 10, 400, 100), (300, 200)), Some((290, 10, 300, 100)));
    assert_eq!(clamp_box((300, 10, 400, 100), (300, 200)), None);
    assert_eq!(clamp_box((1, 1, 200, 4), (300, 200)), None);
    let windows = [(50, 50, 100, 100), (0, 0, 200, 200)]; // topmost first
    assert_eq!(box_at(&windows, 60, 60), Some(windows[0]));
    assert_eq!(box_at(&windows, 100, 60), Some(windows[1]));
    assert_eq!(box_at(&windows, 250, 60), None);
    assert_eq!(box_at(&[], 1, 1), None);
}

#[test]
fn windows_and_monitors() {
    let _turn = alone();
    let boxes = Screen.windows(); // bounds only; no titles and no pixels
    assert!(boxes.iter().all(|b| b.2 >= b.0 && b.3 >= b.1), "{boxes:?}");
    let primary = Screen.monitor((0, 0, 1, 1), true).unwrap();
    assert!((primary.0, primary.1) == (0, 0) && primary.2 > 0, "{primary:?}");
    let far = (1_000_000, 1_000_000, 1_000_010, 1_000_010);
    assert!(Screen.monitor(far, false).is_none() && Screen.monitor(far, true).is_some());
}

// ---------------------------------------------------------------------------- overlay

#[test]
fn overlay() {
    let _turn = alone();
    let mut shot = Image::new(400, 300, WHITE);
    shot.fill((40, 40, 139, 119), RED);
    shot.fill((100, 80, 299, 249), BLUE);
    let (windows, last) = (vec![(40, 40, 140, 120), (100, 80, 300, 250)], (10, 200, 60, 260));
    let desktop = Rc::new(FakeDesktop::new());
    desktop.monitor.set(Some((-3000, -3000, -2800, -2700))); // the left half of the shot
    let results: Rc<RefCell<Vec<Selection>>> = Rc::default();
    let open = |last| {
        let (done, desktop) = (results.clone(), desktop.clone());
        let on_done = Box::new(move |selection| done.borrow_mut().push(selection));
        Overlay::open(desktop, shot.clone(), (-3000, -3000), windows.clone(), last, on_done).unwrap()
    };
    let check = |expected: Option<PxBox>| {
        let result = results.borrow_mut().pop().expect("the overlay reports once");
        assert!(results.borrow().is_empty());
        assert_eq!(result.as_ref().map(|(_, b)| *b), expected);
        if let Some((crop, b)) = result {
            assert_eq!(crop, shot.crop(b)); // the original pixels, not the dimmed ones
        }
    };

    let view = open(None);
    mouse(view.hwnd(), WM_MOUSEMOVE, (120, 100));
    assert_eq!(view.outline(), Some((40, 40, 140, 120))); // both windows are here; the upper one wins
    mouse(view.hwnd(), WM_MOUSEMOVE, (250, 200));
    assert_eq!(view.outline(), Some((100, 80, 300, 250)));
    mouse(view.hwnd(), WM_MOUSEMOVE, (390, 10));
    assert_eq!(view.outline(), None);
    mouse(view.hwnd(), WM_LBUTTONDOWN, (250, 200));
    mouse(view.hwnd(), WM_MOUSEMOVE, (252, 201)); // a shaky click is a click
    mouse(view.hwnd(), WM_LBUTTONUP, (252, 201));
    check(Some((100, 80, 300, 250)));
    assert!(!view.holds_pixels() && !is_window(view.hwnd())); // the full grab is let go

    let drags = [((300, 200), Some((20, 30, 300, 200))), ((900, 200), Some((20, 30, 400, 200))), ((300, 31), None)];
    for (end, expected) in drags {
        let view = open(None);
        mouse(view.hwnd(), WM_LBUTTONDOWN, (20, 30));
        mouse(view.hwnd(), WM_MOUSEMOVE, end);
        assert_eq!(view.outline(), Some((20, 30, end.0, end.1)));
        mouse(view.hwnd(), WM_LBUTTONUP, end);
        check(expected);
    }
    click(open(None).hwnd(), (390, 10));
    check(None); // no window there
    for (pressed, expected) in [(VK_F, Some((0, 0, 200, 300))), (VK_R, Some(last)), (VK_ESCAPE, None)] {
        key(open(Some(last)).hwnd(), pressed, false);
        check(expected);
    }
    mouse(open(Some(last)).hwnd(), WM_RBUTTONDOWN, (5, 5));
    check(None);
    send(open(None).hwnd(), WM_CLOSE, 0, 0); // Alt+F4
    check(None);
    unsafe { DestroyWindow(open(None).hwnd()) }.unwrap(); // closed by something else: the app must hear of it
    check(None);

    let view = open(None);
    key(view.hwnd(), VK_R, false); // nothing captured yet, so there is nothing to repeat
    assert!(results.borrow().is_empty() && is_window(view.hwnd()));
    // Another window takes the mouse in the middle of a drag: the drag is dropped, the overlay still works.
    mouse(view.hwnd(), WM_LBUTTONDOWN, (20, 30));
    mouse(view.hwnd(), WM_MOUSEMOVE, (300, 200));
    unsafe { ReleaseCapture() }.unwrap();
    assert_eq!(view.outline(), None);
    mouse(view.hwnd(), WM_LBUTTONUP, (300, 200));
    assert!(results.borrow().is_empty() && is_window(view.hwnd()));
    key(view.hwnd(), VK_ESCAPE, false);
    check(None);
}

// ---------------------------------------------------------------------------- app

fn no_scan(_: &Image, _: &[String]) -> Scan {
    Scan::default()
}

#[test]
fn repeat_last_region() {
    let _turn = alone();
    let desktop = Rc::new(FakeDesktop {
        windows: vec![(-3400, 0, -3200, 100), (5000, 0, 5100, 100)],
        origin: Cell::new((-3400, 0)),
        ..FakeDesktop::new()
    });
    let app = App::open(desktop.clone(), no_scan).unwrap();
    let event = |event| {
        app.events().send(event);
        pump();
    };
    let overlay = || unsafe { FindWindowW(w!("RedactShotCapture"), None) }.ok();
    let review_size = || {
        let r = app.review().unwrap().canvas();
        (r.right - r.left, r.bottom - r.top)
    };
    event(Event::Repeat); // nothing yet: the ordinary overlay opens
    let first = overlay().unwrap();
    assert!(app.is_busy() && app.review().is_none());
    event(Event::Trigger);
    assert_eq!(overlay(), Some(first)); // ignored while a capture is open
    mouse(first, WM_LBUTTONDOWN, (50, 60));
    mouse(first, WM_LBUTTONUP, (150, 160));
    assert_eq!(app.last(), Some((-3350, 60, -3250, 160)));
    assert_eq!((overlay(), review_size()), (None, (100, 100)));
    event(Event::Trigger);
    assert_eq!(overlay(), None); // and while a review is open
    app.review().unwrap().close();
    assert!(!app.is_busy() && app.review().is_none());

    event(Event::Repeat);
    assert_eq!((overlay(), review_size()), (None, (100, 100)));
    app.review().unwrap().close();
    desktop.origin.set((-3300, 0)); // part of the region is no longer on screen
    event(Event::Repeat);
    assert_eq!((app.last(), review_size()), (Some((-3300, 60, -3250, 160)), (50, 100)));
    app.review().unwrap().close();
    desktop.monitor_on.set(false); // its monitor is gone
    event(Event::Repeat);
    let second = overlay().unwrap();
    assert!(app.review().is_none());
    desktop.monitor_on.set(true);
    key(second, VK_ESCAPE, false);
    assert!(!app.is_busy());
}

#[test]
fn late_and_broken_scans() {
    let _turn = alone();
    std::panic::set_hook(Box::new(|_| {})); // the panic below is on purpose
    let start = |scan| {
        let app = App::open(Rc::new(FakeDesktop::new()), scan).unwrap();
        app.events().send(Event::Trigger);
        pump();
        let overlay = unsafe { FindWindowW(w!("RedactShotCapture"), None) }.unwrap();
        mouse(overlay, WM_LBUTTONDOWN, (50, 60));
        mouse(overlay, WM_LBUTTONUP, (150, 160));
        app
    };
    // Fails closed: no boxes, and a banner that says nothing was checked.
    let app = start(|_, _| panic!("captured text"));
    wait_until(|| app.review().unwrap().ready());
    let review = app.review().unwrap();
    assert_eq!((review.boxes(), review.banner()), (vec![], vec![OCR_FAILED, QR_FAILED]));
    review.close();

    let app = start(|_, _| {
        std::thread::sleep(Duration::from_millis(150));
        Scan { boxes: vec![((1, 1, 9, 9), "late".into())], ..Scan::default() }
    });
    app.review().unwrap().close();
    app.events().send(Event::Repeat);
    pump();
    app.events().send(Event::Scanned(1, Scan::default())); // from the capture that was closed
    pump();
    assert!(!app.review().unwrap().ready());
    wait_until(|| app.review().unwrap().ready());
    assert_eq!(app.review().unwrap().boxes().len(), 1);
    app.review().unwrap().close();
    assert!(!app.is_busy());
    let _ = std::panic::take_hook();
}

/// A panic must not cross into Windows, and must not leave a dead window that the app waits for.
#[test]
fn a_panic_closes_the_window() {
    struct Broken(Cell<bool>);
    impl Handler for Broken {
        fn message(&self, _: HWND, msg: u32, _: WPARAM, _: LPARAM) -> Option<LRESULT> {
            match msg {
                WM_KEYDOWN => panic!("captured text"),
                WM_DESTROY => self.0.set(true),
                _ => {}
            }
            None
        }
    }
    let _turn = alone();
    redactshot::ui::log_panics();
    let broken = Rc::new(Broken(Cell::new(false)));
    let place = (-3000, -3000, 10, 10);
    let hwnd = create(&broken, w!("RedactShotBroken"), "", (WS_POPUP, WS_EX_TOOLWINDOW), place, None).unwrap();
    send(hwnd, WM_KEYDOWN, 0, 0);
    let _ = std::panic::take_hook();
    assert!(broken.0.get() && !is_window(hwnd) && Rc::strong_count(&broken) == 1);
    let log = std::fs::read_to_string(redactshot::config::error_log()).unwrap();
    assert!(log.contains("panic at tests") && !log.contains("captured text"), "{log}"); // where, not what
}

// ---------------------------------------------------------------------------- review window

#[test]
fn review_banner() {
    let _turn = alone();
    for warnings in [vec![], vec![QR_UNREADABLE], vec![OCR_FAILED, QR_FAILED]] {
        let (review, closed) = open_review(Image::new(300, 200, WHITE));
        let height = review.canvas().top;
        let boxes = vec![((10, 10, 60, 60), "unreadable QR code".to_owned())];
        review.scan_done(Scan { boxes, seconds: 0.1, lines: vec![], warnings: warnings.clone() });
        assert_eq!(review.banner(), warnings);
        assert_eq!(review.canvas().top > height, !warnings.is_empty()); // the image moves down to make room
        assert!(review.ready() && review.boxes()[0].1);
        click(review.hwnd(), on_canvas(&review, (20, 20))); // it turns off like any other box
        assert!(!review.boxes()[0].1);
        assert_eq!(review.status(), "Visible: unreadable QR code");
        review.close();
        assert!(closed.get() && !review.ready() && review.boxes().is_empty());
    }
}

#[test]
fn boxes_and_status() {
    let _turn = alone();
    let (review, _) = open_review(Image::new(300, 200, WHITE));
    let hwnd = review.hwnd();
    let boxes = vec![((10, 10, 60, 60), "email".to_owned()), ((40, 40, 90, 90), "ARN".to_owned())];
    review.scan_done(Scan { boxes, seconds: 0.42, ..Scan::default() });
    let hint = "Click a box to toggle it, drag to add one  -  scanned in 0.4 s";
    assert_eq!(review.status(), format!("2 redacted  -  {hint}"));
    mouse(hwnd, WM_MOUSEMOVE, on_canvas(&review, (50, 50)));
    assert_eq!(review.status(), "Redacted: email; Redacted: ARN");
    click(hwnd, on_canvas(&review, (50, 50))); // overlapping boxes toggle together
    assert_eq!(review.boxes(), [((10, 10, 60, 60), false), ((40, 40, 90, 90), false)]);
    click(hwnd, on_canvas(&review, (15, 15)));
    mouse(hwnd, WM_MOUSEMOVE, on_canvas(&review, (200, 150)));
    assert_eq!(review.status(), format!("1 redacted, 1 off  -  {hint}"));

    mouse(hwnd, WM_LBUTTONDOWN, on_canvas(&review, (250, 150))); // drag up and to the left, past the edge
    mouse(hwnd, WM_MOUSEMOVE, on_canvas(&review, (200, 100)));
    mouse(hwnd, WM_LBUTTONUP, on_canvas(&review, (200, -500)));
    assert_eq!(review.boxes()[2], ((200, 0, 250, 150), true));
    assert_eq!(review.status(), "Redacted: drawn by you");

    let toggle_all = || click(hwnd, middle(review.button(Button::ClearAll)));
    let width = |r: RECT| r.right - r.left;
    let clear_width = width(review.button(Button::ClearAll));
    toggle_all();
    assert!(review.boxes().iter().all(|b| !b.1));
    assert!(width(review.button(Button::ClearAll)) > clear_width); // it says "Restore all" now
    toggle_all();
    assert!(review.boxes().iter().all(|b| b.1));
    assert_eq!(width(review.button(Button::ClearAll)), clear_width);
    mouse(hwnd, WM_LBUTTONDOWN, middle(review.button(Button::ClearAll)));
    mouse(hwnd, WM_LBUTTONUP, on_canvas(&review, (280, 180))); // released elsewhere: not a click
    assert!(review.boxes().iter().all(|b| b.1));
    review.close();
}

#[test]
fn no_export_before_the_scan_is_done() {
    let _turn = alone();
    let _ = std::fs::remove_dir_all(temp().join("shots"));
    let sequence = || unsafe { GetClipboardSequenceNumber() };
    let (review, closed) = open_review(Image::new(300, 200, WHITE));
    let (hwnd, before) = (review.hwnd(), sequence());
    for (pressed, ctrl) in [(VK_RETURN, false), (VK_C, true), (VK_S, true)] {
        key(hwnd, pressed, ctrl);
    }
    for button in [Button::Copy, Button::Save, Button::SaveAs, Button::Text, Button::ClearAll] {
        click(hwnd, middle(review.button(button)));
    }
    assert!(is_window(hwnd) && !closed.get() && review.text_window().is_none());
    assert_eq!((review.status().as_str(), saved_files()), ("Scanning...", 0));
    // Other programs can use the clipboard in the meantime, so only a match proves anything.
    assert_eq!(sequence(), before, "the clipboard changed; run this again if another program did it");

    review.scan_done(Scan { boxes: vec![((10, 10, 60, 60), "email".into())], ..Scan::default() });
    key(hwnd, VK_S, true);
    assert!(closed.get() && !is_window(hwnd));
    assert_eq!(saved_files(), 1);
    let file = std::fs::read_dir(temp().join("shots")).unwrap().next().unwrap().unwrap().path();
    let expected = render(&Image::new(300, 200, WHITE), &[(10, 10, 60, 60)], Fill::Color([0; 3]));
    assert_eq!(read_png(&file), expected);
}

#[test]
fn failed_export_keeps_the_window() {
    let _turn = alone();
    std::fs::write(temp().join("in the way"), "").unwrap();
    let settings = Rc::new(RefCell::new(Settings::default()));
    settings.borrow_mut().set_save_dir(&temp().join("in the way")); // a file, so no folder can be made there
    let desktop = Rc::new(FakeDesktop::new());
    let crop = Arc::new(Image::new(300, 200, WHITE));
    let review = ReviewWindow::open(desktop, crop, settings, Box::new(|| {})).unwrap();
    review.scan_done(Scan::default());
    key(review.hwnd(), VK_S, true);
    assert!(is_window(review.hwnd()) && review.ready());
    assert!(review.status().starts_with("Export failed. Details: "), "{}", review.status());
    assert!(std::fs::read_to_string(redactshot::config::error_log()).unwrap().contains("export failed"));
    review.close();
}

#[test]
fn eyedropper() {
    let _turn = alone();
    let mut crop = Image::new(300, 200, WHITE);
    crop.fill((100, 100, 150, 150), [12, 34, 56]);
    let (review, closed) = open_review(crop);
    review.scan_done(Scan::default());
    let hint = review.status();
    review.start_picking();
    assert_eq!(review.status(), "Click the image to pick a fill colour. Esc cancels.");
    key(review.hwnd(), VK_ESCAPE, false); // leaves the eyedropper and not the window
    assert!(!closed.get() && review.status() == hint);
    review.start_picking();
    click(review.hwnd(), on_canvas(&review, (120, 120)));
    assert_eq!(review.fill(), Fill::Color([12, 34, 56]));
    assert_eq!(Settings::load().fill(), Fill::Color([12, 34, 56])); // remembered
    assert!(review.boxes().is_empty()); // and the click did nothing else
    key(review.hwnd(), VK_ESCAPE, false);
    assert!(closed.get());
}

/// What is on screen is what gets exported, apart from the outlines.
#[test]
fn preview_matches_the_export() {
    let _turn = alone();
    let mut crop = Image::new(301, 199, WHITE);
    for x in 0..301 {
        crop.fill((x, 0, x, 198), [(x % 256) as u8, (x * 7 % 256) as u8, 90]);
    }
    let boxes = [(10, 10, 60, 60), (100, 50, 180, 80), (290, 180, 300, 198)];
    for fill in [Fill::Color([0; 3]), Fill::Match] {
        let (review, _) = open_review(crop.clone());
        review.set_fill(fill);
        let found = boxes.iter().map(|&b| (b, "x".to_owned())).collect();
        review.scan_done(Scan { boxes: found, ..Scan::default() });
        let (shown, export, canvas) = (picture(review.hwnd()), render(&crop, &boxes, fill), review.canvas());
        for y in 0..crop.h {
            for x in 0..crop.w {
                let edge = boxes.iter().any(|&(x0, y0, x1, y1)| {
                    let inside = (x0..=x1 + 1).contains(&x) && (y0..=y1 + 1).contains(&y);
                    inside && ([x0, x1 + 1].contains(&x) || [y0, y1 + 1].contains(&y))
                });
                let expected = if edge { [0x0a, 0x84, 0xff] } else { export.pixel(x, y) };
                assert_eq!(shown.pixel(canvas.left + x, canvas.top + y), expected, "{fill:?} at {x}, {y}");
            }
        }
        review.close();
    }
}

// ---------------------------------------------------------------------------- text view

/// The clipboard text, and whether both opt-outs are on it.
fn clipboard() -> (Option<String>, bool) {
    unsafe {
        let start = Instant::now();
        while OpenClipboard(None).is_err() {
            assert!(start.elapsed() < Duration::from_secs(5), "the clipboard is busy");
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = GetClipboardData(CF_UNICODETEXT).ok().map(|handle| {
            let block = HGLOBAL(handle.0);
            let text = windows::core::PCWSTR(GlobalLock(block).cast()).to_string().unwrap_or_default();
            let _ = GlobalUnlock(block);
            text
        });
        let opted_out = [w!("CanIncludeInClipboardHistory"), w!("CanUploadToCloudClipboard")].iter().all(|name| {
            GetClipboardData(RegisterClipboardFormatW(*name)).is_ok_and(|handle| {
                let block = HGLOBAL(handle.0);
                let value = *GlobalLock(block).cast::<u32>();
                let _ = GlobalUnlock(block);
                value == 0
            })
        });
        let _ = CloseClipboard();
        (text, opted_out)
    }
}

#[test]
fn text_view_copies_stay_out_of_history() {
    let _turn = alone();
    let before = clipboard().0;
    if before.is_none() && unsafe { CountClipboardFormats() } > 0 {
        eprintln!("skipped: the clipboard holds something other than text, which could not be put back");
        return;
    }
    let (review, _) = open_review(Image::new(300, 200, WHITE));
    let lines = vec![
        vec![word("Mail", 10.0, 10.0, 30.0), word("root@example.com", 50.0, 10.0, 100.0)],
        vec![word("second", 10.0, 40.0, 50.0), word("line", 70.0, 40.0, 30.0)],
    ];
    let boxes = vec![((48, 8, 152, 22), "email address".to_owned())];
    review.scan_done(Scan { boxes, lines, ..Scan::default() });
    click(review.hwnd(), middle(review.button(Button::Text)));
    let view = review.text_window().unwrap();
    assert_eq!(view.text(false), "Mail [redacted]\nsecond line");

    let select = |start, end| send(view.edit(), EM_SETSEL, start, end);
    let mark = || copy_text_to_clipboard("not copied").unwrap();
    // Every way out of the control.
    let routes: [(&str, &dyn Fn()); 7] = [
        ("Ctrl+C", &|| key(view.edit(), VK_C, true)),
        ("Ctrl+C as a character", &|| {
            key(view.edit(), VK_C, true);
            send(view.edit(), WM_CHAR, 3, 0)
        }),
        ("Ctrl+Insert", &|| key(view.edit(), VK_INSERT, true)),
        ("Ctrl+X", &|| key(view.edit(), VK_X, true)),
        ("WM_COPY", &|| send(view.edit(), WM_COPY, 0, 0)),
        ("WM_CUT", &|| send(view.edit(), WM_CUT, 0, 0)),
        ("Ctrl+A, Ctrl+C", &|| {
            key(view.edit(), VK_A, true);
            key(view.edit(), VK_C, true)
        }),
    ];
    for (name, copy) in routes {
        mark();
        select(5, 23); // over the line end, which is two characters in the control
        copy();
        let expected = if name.starts_with("Ctrl+A") { "Mail [redacted]\nsecond line" } else { "[redacted]\nsecond" };
        assert_eq!(clipboard(), (Some(expected.to_owned()), true), "{name}");
        assert_eq!(view.status(), "Copied");
    }
    mark();
    select(3, 3); // nothing selected: nothing is copied
    key(view.edit(), VK_C, true);
    send(view.edit(), WM_COPY, 0, 0);
    send(view.edit(), WM_CHAR, 3, 0);
    send(view.edit(), WM_CONTEXTMENU, view.edit().0 as usize, -1); // would block here if a menu opened
    assert_eq!(clipboard().0.as_deref(), Some("not copied"));
    click(view.hwnd(), middle(view.button()));
    assert_eq!(clipboard(), (Some("Mail [redacted]\nsecond line".to_owned()), true));

    click(review.hwnd(), on_canvas(&review, (60, 15))); // turn the box off: the word appears
    assert_eq!(view.text(false), "Mail root@example.com\nsecond line");
    key(view.edit(), VK_ESCAPE, false);
    pump();
    assert!(review.text_window().is_none() && is_window(review.hwnd())); // Esc closed the Text view only

    click(review.hwnd(), middle(review.button(Button::Text)));
    let view = review.text_window().unwrap();
    review.close(); // takes the Text view with it
    assert!(!is_window(view.hwnd()));
    copy_text_to_clipboard(before.as_deref().unwrap_or_default()).unwrap();
}

#[test]
fn text_view_without_text() {
    let _turn = alone();
    let (review, _) = open_review(Image::new(300, 200, WHITE));
    review.scan_done(Scan::default());
    click(review.hwnd(), middle(review.button(Button::Text)));
    assert_eq!(review.text_window().unwrap().text(false), "No text found.");
    review.close();
}

// ---------------------------------------------------------------------------- pictures and leaks

fn read_png(path: &Path) -> Image {
    let file = std::io::BufReader::new(std::fs::File::open(path).unwrap());
    let mut reader = png::Decoder::new(file).read_info().unwrap();
    let mut data = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut data).unwrap();
    data.truncate(info.buffer_size());
    if info.color_type == png::ColorType::Rgba {
        data = data.chunks_exact(4).flat_map(|p| [p[0], p[1], p[2]]).collect();
    }
    Image { w: info.width as i32, h: info.height as i32, data }
}

/// The content of a window, drawn by the window itself. It does not have to be visible.
fn picture(hwnd: HWND) -> Image {
    let (w, h) = redactshot::ui::window::client_size(hwnd);
    let mut bitmap = redactshot::ui::gdi::Bitmap::new(w, h).unwrap();
    send(hwnd, WM_PRINTCLIENT, bitmap.dc.0 as usize, PRF_CLIENT as isize);
    bitmap.to_image()
}

/// The whole window as Windows shows it, with its title bar.
fn screenshot(hwnd: HWND) -> Image {
    let mut r = RECT::default();
    unsafe { GetWindowRect(hwnd, &mut r) }.unwrap();
    let mut bitmap = redactshot::ui::gdi::Bitmap::new(r.right - r.left, r.bottom - r.top).unwrap();
    assert!(unsafe { PrintWindow(hwnd, bitmap.dc, PRINT_WINDOW_FLAGS(0)) }.as_bool());
    bitmap.to_image()
}

/// Draws every window from the fake pages in docs, to compare with the pictures there:
/// `$env:REDACTSHOT_PICTURES = "some folder"; cargo test --test ui -- --ignored pictures`
#[test]
#[ignore]
fn pictures() {
    let _turn = alone();
    let folder = PathBuf::from(std::env::var_os("REDACTSHOT_PICTURES").expect("a folder to write to"));
    let write = |name: &str, img: &Image| export::write_png(img, &folder.join(name)).unwrap();
    let page = read_png(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/before.png")));
    let settings = Rc::new(RefCell::new(Settings::default()));
    let desktop = Rc::new(FakeDesktop { visible: true, ..FakeDesktop::new() });
    let review = |page: &Image| {
        ReviewWindow::open(desktop.clone(), Arc::new(page.clone()), settings.clone(), Box::new(|| {})).unwrap()
    };
    let settle = || wait_until({
        let start = Instant::now();
        move || start.elapsed() > Duration::from_millis(300)
    });

    let view = review(&page);
    settle();
    write("scanning.png", &screenshot(view.hwnd()));
    let scan = redactshot::scan::scan(&page, &["example-lab".to_owned()]);
    let (boxes, lines) = (scan.boxes.clone(), scan.lines.clone());
    view.scan_done(scan);
    settle();
    write("review.png", &screenshot(view.hwnd()));
    click(view.hwnd(), middle(view.button(Button::Text)));
    settle();
    write("text.png", &screenshot(view.text_window().unwrap().hwnd()));
    if let Some(&(b, _)) = view.boxes().first() {
        click(view.hwnd(), on_canvas(&view, (b.0 + 5, b.1 + 5)));
    }
    mouse(view.hwnd(), WM_MOUSEMOVE, middle(view.button(Button::Copy)));
    write("box-off-hover.png", &picture(view.hwnd()));
    view.set_fill(Fill::Match);
    write("match.png", &picture(view.hwnd()));
    view.close();

    let view = review(&page.crop((0, 0, 500, 300)));
    view.scan_done(Scan { boxes, lines, seconds: 0.4, warnings: vec![OCR_FAILED, QR_FAILED] });
    settle();
    write("banner.png", &screenshot(view.hwnd()));
    view.close();

    let wide = page.resize(3300, 1580, redactshot::image::Filter::Bilinear);
    let view = review(&wide);
    let scan = Scan { boxes: vec![((150, 360, 540, 410), "email address".into())], ..Scan::default() };
    view.scan_done(scan);
    write("scaled.png", &picture(view.hwnd()));
    view.close();

    let windows = vec![(30, 117, 853, 298)];
    let overlay = {
        let (last, on_done) = (Some((0, 0, 9, 9)), Box::new(|_| {}));
        Overlay::open(desktop.clone(), page.clone(), (-3000, -3000), windows, last, on_done)
    };
    let overlay = overlay.unwrap();
    mouse(overlay.hwnd(), WM_MOUSEMOVE, (60, 150));
    settle();
    write("overlay.png", &screenshot(overlay.hwnd()));
    mouse(overlay.hwnd(), WM_LBUTTONDOWN, (100, 330));
    mouse(overlay.hwnd(), WM_MOUSEMOVE, (700, 600));
    settle();
    write("overlay-drag.png", &screenshot(overlay.hwnd()));
    overlay.finish(None);
}

/// GDI objects, USER objects and committed private memory of this process.
fn resources() -> (u32, u32, usize) {
    use windows::Win32::System::ProcessStatus::*;
    unsafe {
        let process = GetCurrentProcess();
        let mut memory = PROCESS_MEMORY_COUNTERS_EX::default();
        let size = size_of_val(&memory) as u32;
        GetProcessMemoryInfo(process, (&raw mut memory).cast(), size).unwrap();
        (GetGuiResources(process, GR_GDIOBJECTS), GetGuiResources(process, GR_USEROBJECTS), memory.PrivateUsage)
    }
}

#[test]
fn nothing_leaks() {
    let _turn = alone();
    let desktop = Rc::new(FakeDesktop { visible: true, shot: Image::new(1200, 800, WHITE), ..FakeDesktop::new() });
    let app = App::open(desktop, |_, _| Scan {
        boxes: vec![((10, 10, 90, 40), "email".into()), ((10, 60, 90, 90), "ARN".into())],
        lines: vec![vec![word("text", 100.0, 100.0, 30.0)]],
        warnings: vec![QR_UNREADABLE],
        ..Scan::default()
    })
    .unwrap();
    let cycle = || {
        app.events().send(Event::Trigger);
        pump();
        let overlay = unsafe { FindWindowW(w!("RedactShotCapture"), None) }.unwrap();
        mouse(overlay, WM_LBUTTONDOWN, (100, 100));
        mouse(overlay, WM_MOUSEMOVE, (600, 500));
        pump();
        mouse(overlay, WM_LBUTTONUP, (1000, 700));
        wait_until(|| app.review().unwrap().ready());
        let review = app.review().unwrap();
        click(review.hwnd(), on_canvas(&review, (20, 20))); // one box dashed, one filled
        click(review.hwnd(), middle(review.button(Button::Text)));
        pump();
        review.close();
        pump();
    };
    (0..20).for_each(|_| cycle()); // caches and the heap settle first
    let before = resources();
    (0..200).for_each(|_| cycle());
    let after = resources();
    println!("GDI, USER, private bytes: {before:?} before, {after:?} after 200 more captures");
    assert!(after.0 <= before.0 + 2 && after.1 <= before.1 + 2, "{before:?} {after:?}");
    // Windows itself keeps about 3 KB per edit control. A shot is 2.9 MB, so 200 lost ones would be 576 MB.
    assert!(after.2 < before.2 + 10_000_000, "{before:?} {after:?}");
}
