//! The fill menu, the colour picker and the save dialog. All three run a message loop of their own while
//! they are open, so nothing may be borrowed when they are called.
use super::gdi::{self, Font, wide};
use super::{ACCENT, Color, FG, HOVER, WHITE};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{COLORREF, ERROR_CANCELLED, HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateSolidBrush, DeleteObject};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Controls::Dialogs::{CC_ENABLEHOOK, CC_FULLOPEN, CC_RGBINIT, CHOOSECOLORW, ChooseColorW};
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_SELECTED};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_FORCEFILESYSTEM, FileSaveDialog, IFileSaveDialog, IShellItem, SHCreateItemFromParsingName, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HRESULT, HSTRING, PCWSTR, Result, w};

/// Show a menu with this many items, its bottom left corner at a screen position. The owner draws the items
/// (see measure_item and draw_item), because Windows has no dark menus for desktop apps.
pub fn menu(owner: HWND, items: usize, (x, y): (i32, i32)) -> Option<usize> {
    // SAFETY: the menu and its brush are freed here, after the menu has closed.
    unsafe {
        let menu = CreatePopupMenu().ok()?;
        let brush = CreateSolidBrush(gdi::colorref(HOVER));
        let _ = SetMenuInfo(menu, &MENUINFO {
            cbSize: size_of::<MENUINFO>() as u32,
            fMask: MIM_BACKGROUND | MIM_STYLE,
            dwStyle: MNS_NOCHECK,
            hbrBack: brush,
            ..Default::default()
        });
        for id in 1..=items {
            let _ = AppendMenuW(menu, MF_OWNERDRAW, id, PCWSTR::null());
        }
        let flags = TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD;
        let chosen = TrackPopupMenu(menu, flags, x, y, None, owner, None).0 as usize;
        let _ = DestroyMenu(menu);
        let _ = DeleteObject(brush.into());
        chosen.checked_sub(1)
    }
}

/// Answer WM_MEASUREITEM for a menu.
pub fn measure_item(lparam: LPARAM, font: &Font, labels: &[String]) {
    // SAFETY: the message carries this structure.
    let item = unsafe { &mut *(lparam.0 as *mut MEASUREITEMSTRUCT) };
    item.itemWidth = labels.iter().map(|label| font.width(label)).max().unwrap_or(0) as u32 + 12;
    item.itemHeight = font.line_height as u32 + 6;
}

/// Answer WM_DRAWITEM for a menu.
pub fn draw_item(lparam: LPARAM, font: &Font, labels: &[String]) {
    // SAFETY: the message carries this structure.
    let item = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
    let Some(label) = (item.itemID as usize).checked_sub(1).and_then(|i| labels.get(i)) else { return };
    let selected = item.itemState.0 & ODS_SELECTED.0 != 0;
    let (background, color) = if selected { (ACCENT, WHITE) } else { (HOVER, FG) };
    let area: RECT = item.rcItem;
    gdi::fill(item.hDC, &area, background);
    let y = (area.top + area.bottom - font.line_height) / 2;
    gdi::text(item.hDC, font, color, (area.left + 10, y), &area, label);
}

/// The Windows colour picker, or None if it was cancelled.
pub fn pick_color(owner: HWND, initial: Color) -> Option<Color> {
    let mut custom = [COLORREF(0x00ff_ffff); 16];
    let mut request = CHOOSECOLORW {
        lStructSize: size_of::<CHOOSECOLORW>() as u32,
        hwndOwner: owner,
        rgbResult: gdi::colorref(initial),
        lpCustColors: custom.as_mut_ptr(),
        Flags: CC_RGBINIT | CC_FULLOPEN | CC_ENABLEHOOK,
        lpfnHook: Some(name_dialog),
        ..Default::default()
    };
    // SAFETY: the request and its colour table outlive the dialog.
    let picked = unsafe { ChooseColorW(&mut request) }.as_bool();
    let [r, g, b, _] = request.rgbResult.0.to_le_bytes();
    picked.then_some([r, g, b])
}

/// The colour picker takes no title, so it is set when the dialog opens.
unsafe extern "system" fn name_dialog(dialog: HWND, msg: u32, _: WPARAM, _: LPARAM) -> usize {
    if msg == WM_INITDIALOG {
        // SAFETY: the dialog that is being opened, and a constant string.
        let _ = unsafe { SetWindowTextW(dialog, w!("Fill colour")) };
    }
    0
}

/// Ask where to save a PNG, starting in a folder. None if it was cancelled.
pub fn save_path(owner: HWND, folder: &Path, name: &str) -> Result<Option<PathBuf>> {
    // SAFETY: COM is only started for the dialog, so the idle app does not carry it around. Every interface is
    // released, by the end of the inner function, before COM is stopped.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
        let path = save_dialog(owner, folder, name);
        CoUninitialize();
        path
    }
}

unsafe fn save_dialog(owner: HWND, folder: &Path, name: &str) -> Result<Option<PathBuf>> {
    let (label, pattern) = (wide("PNG image"), wide("*.png"));
    let types = [COMDLG_FILTERSPEC { pszName: PCWSTR(label.as_ptr()), pszSpec: PCWSTR(pattern.as_ptr()) }];
    // SAFETY: called with COM started, and every string outlives the dialog.
    unsafe {
        let dialog: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
        dialog.SetOptions(dialog.GetOptions()? | FOS_FORCEFILESYSTEM)?;
        dialog.SetFileTypes(&types)?;
        dialog.SetDefaultExtension(w!("png"))?;
        dialog.SetFileName(&HSTRING::from(name))?;
        // The shell only takes backslashes. A folder it cannot open only costs the starting point.
        let folder = HSTRING::from(folder.to_string_lossy().replace('/', "\\"));
        if let Ok(folder) = SHCreateItemFromParsingName::<_, _, IShellItem>(&folder, None) {
            dialog.SetFolder(&folder)?;
        }
        match dialog.Show(Some(owner)) {
            Err(error) if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => return Ok(None),
            shown => shown?,
        }
        let path = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let text = path.to_hstring();
        CoTaskMemFree(Some(path.0.cast()));
        Ok(Some(PathBuf::from(text.to_os_string())))
    }
}
