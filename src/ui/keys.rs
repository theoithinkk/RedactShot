//! The global shortcuts.
//!
//! Hotkey messages and low-level hook callbacks are delivered to the thread that registered them, so this
//! thread runs its own message loop. It never touches a window; it only sends events to the UI thread.
use super::app::{Event, Events};
use crate::config::log_error;
use std::cell::RefCell;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

const WM_REHOOK: u32 = WM_APP + 1; // our own "reinstall the hook" thread message
/// An unassigned virtual key, tapped so a lone Win release does not open Start.
const VK_MASK: u8 = 0xE8;

/// What to do with one key event.
#[derive(Default)]
pub struct Decision {
    /// Windows and Snipping Tool never see the key.
    pub swallow: bool,
    pub event: Option<Event>,
    pub tap_mask: bool,
}

/// Decides what the hook does. No Win32 here, so it can be tested without pressing keys.
#[derive(Default)]
pub struct Keys {
    /// Trigger keys whose key-down was swallowed, so their key-up is too.
    held: HashSet<u16>,
}

impl Keys {
    pub fn decide(&mut self, key: VIRTUAL_KEY, down: bool, pressed: impl Fn(VIRTUAL_KEY) -> bool) -> Decision {
        if !down {
            return Decision { swallow: self.held.remove(&key.0), ..Default::default() };
        }
        let win = pressed(VK_LWIN) || pressed(VK_RWIN);
        if key != VK_SNAPSHOT && !(key == VK_S && win && pressed(VK_SHIFT)) {
            return Decision::default();
        }
        let first = self.held.insert(key.0); // and not auto-repeat
        let repeat = key == VK_SNAPSHOT && pressed(VK_SHIFT);
        Decision {
            swallow: true,
            event: first.then_some(if repeat { Event::Repeat } else { Event::Trigger }),
            // With the combination swallowed, Windows would see a lone Win tap on release and open Start.
            // A dummy key in between stops that (the AutoHotkey "mask key" trick).
            tap_mask: win,
        }
    }
}

thread_local! {
    /// The hook callback gets no argument of ours, so its state is kept with the key thread.
    static HOOK: RefCell<Option<(Keys, Events)>> = const { RefCell::new(None) };
}

/// The running key thread.
pub struct Listener {
    thread: u32,
    hooked: bool,
}

impl Listener {
    /// None if the combination is taken, which is also the single-instance check. A global hotkey is seen
    /// before any app's own shortcuts, so it beats Edge's web capture.
    pub fn start(events: Events, take_os_keys: bool) -> Option<Self> {
        let (ready, started) = mpsc::channel();
        let thread = move || {
            // SAFETY: a hotkey of this thread, not tied to a window.
            let registered = unsafe {
                RegisterHotKey(None, 1, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, VK_S.0 as u32).is_ok()
            };
            // SAFETY: no arguments.
            let _ = ready.send(registered.then(|| unsafe { GetCurrentThreadId() }));
            if registered {
                listen(events, take_os_keys);
            }
        };
        std::thread::Builder::new().name("keys".into()).spawn(thread).ok()?;
        let thread = started.recv().ok()??;
        Some(Self { thread, hooked: take_os_keys })
    }

    /// Reinstall the hook from the key thread. Windows silently removes a low-level hook that once responds
    /// too slowly, so this runs after every capture as cheap insurance.
    pub fn rehook(&self) {
        if self.hooked {
            // SAFETY: the message carries no pointers.
            let _ = unsafe { PostThreadMessageW(self.thread, WM_REHOOK, WPARAM(0), LPARAM(0)) };
        }
    }
}

fn listen(events: Events, take_os_keys: bool) {
    HOOK.set(Some((Keys::default(), events.clone())));
    let mut hook = take_os_keys.then(|| install(None)).flatten();
    let mut message = MSG::default();
    // SAFETY: the standard message loop. Hook callbacks also run inside GetMessageW.
    while unsafe { GetMessageW(&mut message, None, 0, 0) }.0 > 0 {
        match message.message {
            WM_HOTKEY => events.send(Event::Trigger),
            WM_REHOOK => hook = install(hook),
            _ => {}
        }
    }
}

fn install(old: Option<HHOOK>) -> Option<HHOOK> {
    // SAFETY: the callback is a plain function that lives as long as the program.
    unsafe {
        if let Some(old) = old {
            let _ = UnhookWindowsHookEx(old);
        }
        let module = GetModuleHandleW(None).ok().map(Into::into);
        SetWindowsHookExW(WH_KEYBOARD_LL, Some(on_key), module, 0)
            .inspect_err(|error| log_error(&format!("keyboard hook not installed: {error}")))
            .ok()
    }
}

/// Runs inside every keystroke on the system, so it only decides and sends.
unsafe extern "system" fn on_key(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let handle = || {
        // SAFETY: for HC_ACTION the parameter points to this structure.
        let key = VIRTUAL_KEY(unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) }.vkCode as u16);
        let down = [WM_KEYDOWN, WM_SYSKEYDOWN].contains(&(wparam.0 as u32));
        // SAFETY: no pointers.
        let pressed = |key: VIRTUAL_KEY| unsafe { GetAsyncKeyState(key.0 as i32) } < 0;
        let decision = HOOK.with_borrow_mut(|hook| {
            let Some((keys, events)) = hook else { return Decision::default() };
            let mut decision = keys.decide(key, down, pressed);
            if let Some(event) = decision.event.take() {
                events.send(event);
            }
            decision
        });
        if decision.tap_mask {
            // After the borrow has ended: these keys come back through this hook.
            // SAFETY: no pointers.
            unsafe {
                keybd_event(VK_MASK, 0, KEYBD_EVENT_FLAGS(0), 0);
                keybd_event(VK_MASK, 0, KEYEVENTF_KEYUP, 0);
            }
        }
        decision.swallow
    };
    if code == HC_ACTION as i32 && catch_unwind(AssertUnwindSafe(handle)).unwrap_or(false) {
        return LRESULT(1);
    }
    // SAFETY: passes on exactly what came in.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}
