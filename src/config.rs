//! The files in %APPDATA%\RedactShot: terms, settings and the error log.
use crate::export::{Error, Fill};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::{env, fs, io::Write};
use windows::Win32::System::SystemInformation::GetLocalTime;

const TERMS_TEMPLATE: &str = r"# RedactShot user terms. Anything listed here is blacked out wherever it appears.
# One term per line; lines starting with # are ignored. Matching ignores case,
# spaces and punctuation, and tolerates small OCR mistakes.
#
# Good things to list:
#   your 12-digit AWS account ID
#   your root user email address
#   your AWS account name or alias
#
# Never put secret access keys or passwords here: this is a plain text file.
# It lives in %APPDATA%\RedactShot, outside the code folder, so it cannot be committed.
";

fn home() -> PathBuf {
    env::var_os("USERPROFILE").map_or_else(|| PathBuf::from("."), PathBuf::from)
}

pub fn app_dir() -> PathBuf {
    env::var_os("APPDATA").map_or_else(home, PathBuf::from).join("RedactShot")
}

pub fn terms_file() -> PathBuf {
    app_dir().join("terms.txt")
}

pub fn error_log() -> PathBuf {
    app_dir().join("error.log")
}

/// Append a line to error.log. Never pass it captured text, QR payloads or image data.
pub fn log_error(message: &str) {
    // SAFETY: no arguments, it only returns the time.
    let t = unsafe { GetLocalTime() };
    let line = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02},{:03} {message}\n",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    );
    // There is nowhere left to report a log that cannot be written.
    let _ = fs::create_dir_all(app_dir());
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(error_log()) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// The user's terms. Creates the file with instructions if it is not there.
pub fn load_terms(path: &Path) -> Result<Vec<String>, Error> {
    if !path.exists() {
        if let Some(folder) = path.parent() {
            fs::create_dir_all(folder)?;
        }
        fs::write(path, TERMS_TEMPLATE.replace("\r\n", "\n").replace('\n', "\r\n"))?;
    }
    let bytes = fs::read(path)?; // read leniently: one stray byte must not switch off every other term
    let text = String::from_utf8_lossy(&bytes);
    let lines = text.trim_start_matches('\u{feff}').split(['\n', '\r']).map(str::trim);
    Ok(lines.filter(|line| !line.is_empty() && !line.starts_with('#')).map(str::to_owned).collect())
}

/// settings.json: the fill and the last save folder. Keys it does not know are kept.
#[derive(Default)]
pub struct Settings(Map<String, Value>);

impl Settings {
    pub fn load() -> Self {
        let text = fs::read_to_string(app_dir().join("settings.json")).unwrap_or_default();
        Self(serde_json::from_str(&text).unwrap_or_default())
    }

    pub fn save(&self) -> Result<(), Error> {
        fs::create_dir_all(app_dir())?;
        fs::write(app_dir().join("settings.json"), serde_json::to_string_pretty(&self.0)?)?;
        Ok(())
    }

    /// Black unless the file names a colour or "match".
    pub fn fill(&self) -> Fill {
        let hex = |text: &str| u32::from_str_radix(text.strip_prefix('#').filter(|t| t.len() == 6)?, 16).ok();
        match self.0.get("fill").and_then(Value::as_str) {
            Some("match") => Fill::Match,
            Some(text) => Fill::Color(hex(text).map_or([0; 3], |rgb| [(rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8])),
            None => Fill::Color([0; 3]),
        }
    }

    pub fn set_fill(&mut self, fill: Fill) {
        let text = match fill {
            Fill::Match => "match".to_owned(),
            Fill::Color([0, 0, 0]) => "black".to_owned(),
            Fill::Color([r, g, b]) => format!("#{r:02x}{g:02x}{b:02x}"),
        };
        self.0.insert("fill".to_owned(), text.into());
    }

    /// The remembered folder, or Pictures\RedactShot.
    pub fn save_dir(&self) -> PathBuf {
        match self.0.get("save_dir").and_then(Value::as_str) {
            Some(folder) if !folder.is_empty() => PathBuf::from(folder),
            _ => home().join("Pictures").join("RedactShot"),
        }
    }

    pub fn set_save_dir(&mut self, folder: &Path) {
        self.0.insert("save_dir".to_owned(), folder.to_string_lossy().into_owned().into());
    }
}
