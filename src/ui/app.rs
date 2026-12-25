//! The UI-thread coordinator: turns events into a capture, a scan and a review, one at a time.
use super::capture::{Desktop, clamp_box, shift_box};
use super::keys::Listener;
use super::overlay::{Overlay, Selection};
use super::review::ReviewWindow;
use super::window::{Handler, create};
use crate::config::{Settings, load_terms, log_error, terms_file};
use crate::scan::{OCR_FAILED, QR_FAILED, Scan};
use crate::{PxBox, export::Error, image::Image};
use std::cell::{Cell, OnceCell, RefCell};
use std::panic::catch_unwind;
use std::rc::{Rc, Weak};
use std::sync::{Arc, mpsc};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

const WM_EVENTS: u32 = WM_APP + 1;

pub enum Event {
    /// Open the overlay.
    Trigger,
    /// Capture the last region again.
    Repeat,
    /// A scan is done, with the number of the capture it belongs to.
    Scanned(u32, Scan),
}

/// Sends events to the UI thread from any thread. A message wakes it up, so nothing has to poll.
#[derive(Clone)]
pub struct Events {
    queue: mpsc::Sender<Event>,
    window: isize,
}

impl Events {
    pub fn send(&self, event: Event) {
        if self.queue.send(event).is_ok() {
            // SAFETY: the message carries no pointers, and a window that is gone only makes the call fail.
            let _ = unsafe { PostMessageW(Some(HWND(self.window as *mut _)), WM_EVENTS, WPARAM(0), LPARAM(0)) };
        }
    }
}

pub type ScanFn = fn(&Image, &[String]) -> Scan;

pub struct App {
    this: Weak<App>,
    desktop: Rc<dyn Desktop>,
    scan: ScanFn,
    settings: Rc<RefCell<Settings>>,
    events: OnceCell<Events>,
    queue: mpsc::Receiver<Event>,
    listener: OnceCell<Listener>,
    /// A capture or review is open.
    busy: Cell<bool>,
    /// Counts captures, so a scan that finishes after its review was closed is ignored.
    session: Cell<u32>,
    review: RefCell<Option<Rc<ReviewWindow>>>,
    /// Screen position of the current shot.
    origin: Cell<(i32, i32)>,
    /// Screen box of the last capture; coordinates only, never pixels.
    last: Cell<Option<PxBox>>,
}

impl App {
    /// The app is a hidden window that waits for events.
    pub fn open(desktop: Rc<dyn Desktop>, scan: ScanFn) -> Result<Rc<Self>, Error> {
        let (sender, queue) = mpsc::channel();
        let app = Rc::new_cyclic(|this| Self {
            this: this.clone(),
            desktop,
            scan,
            settings: Rc::new(RefCell::new(Settings::load())),
            events: OnceCell::new(),
            queue,
            listener: OnceCell::new(),
            busy: Cell::new(false),
            session: Cell::new(0),
            review: RefCell::new(None),
            origin: Cell::new((0, 0)),
            last: Cell::new(None),
        });
        let style = Default::default();
        let hwnd = create(&app, w!("RedactShotApp"), "RedactShot", style, (0, 0, 0, 0), Some(HWND_MESSAGE))?;
        let _ = app.events.set(Events { queue: sender, window: hwnd.0 as isize });
        Ok(app)
    }

    pub fn events(&self) -> Events {
        self.events.get().expect("set when the app was opened").clone()
    }

    pub fn set_listener(&self, listener: Listener) {
        let _ = self.listener.set(listener);
    }

    pub fn is_busy(&self) -> bool {
        self.busy.get()
    }

    pub fn last(&self) -> Option<PxBox> {
        self.last.get()
    }

    pub fn review(&self) -> Option<Rc<ReviewWindow>> {
        self.review.borrow().clone()
    }

    fn handle(&self, event: Event) {
        match event {
            Event::Trigger => self.start_capture(false),
            Event::Repeat => self.start_capture(true),
            Event::Scanned(session, scan) => {
                if let Some(review) = self.review().filter(|_| session == self.session.get()) {
                    review.scan_done(scan);
                }
            }
        }
    }

    fn start_capture(&self, repeat: bool) {
        if self.busy.replace(true) {
            return; // a capture or review is already open
        }
        if let Err(error) = self.capture(repeat) {
            log_error(&format!("capture failed: {error}"));
            self.done();
        }
    }

    fn capture(&self, repeat: bool) -> Result<(), Error> {
        // Grab first, before any RedactShot window exists, so none of them ends up in the shot.
        let (shot, origin) = self.desktop.grab()?;
        self.origin.set(origin);
        let size = shot.size();
        let to_shot = |b| clamp_box(shift_box(b, -origin.0, -origin.1), size);
        // Ignored if it is no longer on any monitor, because one was unplugged.
        let last = self.last.get().filter(|&b| self.desktop.monitor(b, false).is_some()).and_then(to_shot);
        if let Some(b) = last.filter(|_| repeat) {
            let crop = shot.crop(b);
            drop(shot);
            self.region_selected(Some((crop, b)));
            return Ok(());
        }
        let windows = self.desktop.windows().into_iter().filter_map(to_shot).collect();
        let this = self.this.clone();
        let on_done = move |selection| {
            if let Some(app) = this.upgrade() {
                app.region_selected(selection);
            }
        };
        Overlay::open(self.desktop.clone(), shot, origin, windows, last, Box::new(on_done))?;
        Ok(())
    }

    fn region_selected(&self, selection: Selection) {
        let Some((crop, b)) = selection else { return self.done() };
        let (origin, crop) = (self.origin.get(), Arc::new(crop));
        self.last.set(Some(shift_box(b, origin.0, origin.1)));
        self.session.set(self.session.get().wrapping_add(1));
        let this = self.this.clone();
        let on_close = move || {
            if let Some(app) = this.upgrade() {
                app.done();
            }
        };
        match ReviewWindow::open(self.desktop.clone(), crop.clone(), self.settings.clone(), Box::new(on_close)) {
            Ok(review) => *self.review.borrow_mut() = Some(review),
            Err(error) => {
                log_error(&format!("could not open the review window: {error}"));
                return self.done();
            }
        }
        self.start_scan(crop);
    }

    fn start_scan(&self, crop: Arc<Image>) {
        // Read again every time, so edits apply without a restart.
        let terms = load_terms(&terms_file()).unwrap_or_else(|error| {
            log_error(&format!("could not read the terms file: {error}"));
            Vec::new()
        });
        let (events, session, scan) = (self.events(), self.session.get(), self.scan);
        let worker = move || {
            // Fail closed: nothing was checked, so show both warnings and leave the boxes to the user. The
            // panic itself is logged by the hook.
            let result = catch_unwind(|| scan(&crop, &terms)).unwrap_or_else(|_| unchecked());
            drop(crop);
            events.send(Event::Scanned(session, result));
        };
        if let Err(error) = std::thread::Builder::new().name("scan".into()).spawn(worker) {
            log_error(&format!("could not start the scan: {error}"));
            self.events().send(Event::Scanned(session, unchecked()));
        }
    }

    /// Back to idle.
    fn done(&self) {
        self.review.take();
        self.busy.set(false);
        if let Some(listener) = self.listener.get() {
            listener.rehook();
        }
    }
}

fn unchecked() -> Scan {
    Scan { warnings: vec![OCR_FAILED, QR_FAILED], ..Default::default() }
}

impl Handler for App {
    fn message(&self, _: HWND, msg: u32, _: WPARAM, _: LPARAM) -> Option<LRESULT> {
        if msg != WM_EVENTS {
            return None;
        }
        while let Ok(event) = self.queue.try_recv() {
            self.handle(event);
        }
        Some(LRESULT(0))
    }

    /// This window must survive; whatever was open is closed instead.
    fn failed(&self, _: HWND) {
        if let Some(review) = self.review() {
            review.close();
        }
        self.done();
    }
}
