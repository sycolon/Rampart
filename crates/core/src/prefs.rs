//! Preferences of the app itself, kept in the person's own folder.
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::common::{read, write_atomic, Res};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub confirm_delete: bool,
    /// show the icon in the top bar and start it at login
    pub tray: bool,
    /// all | attacks | off
    pub notify: String,
}
impl Default for Prefs {
    fn default() -> Self {
        Prefs { confirm_delete: true, tray: true, notify: "all".into() }
    }
}

fn path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
    });
    base.join("rampart/app.json")
}

impl Prefs {
    pub fn load() -> Self {
        read(path()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    pub fn save(&self) -> Res<()> {
        write_atomic(path(), &serde_json::to_string(self).unwrap_or_default(), 0o600)
    }
}
