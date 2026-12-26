//! Everything in Rampart that is not a window: ufw rules, the Shield,
//! hardening, threat lists and the protection check.
pub mod audit;
pub mod common;
pub mod gufwfile;
pub mod harden;
pub mod lists;
pub mod model;
pub mod prefs;
pub mod shield;
pub mod text;
pub mod ufw;
pub mod watch;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_ID: &str = "io.rampart.Firewall";
pub const TRAY_ID: &str = "io.rampart.Tray";
pub const WEBSITE: &str = env!("CARGO_PKG_REPOSITORY");
pub const HELPER: &str = "/usr/libexec/rampart-helper";
/// The watcher's socket: status and events for the tray, no commands.
pub const WATCH_SOCKET: &str = "/run/rampart/watch.sock";
