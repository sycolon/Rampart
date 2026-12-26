//! The only part of Rampart that runs as administrator.
//!
//! The window starts `serve` once through pkexec and talks to it in JSON
//! lines; the tray uses `do` for single changes. Both accept a fixed list of
//! operations, check every value, never run a shell and never take a file path.
mod backup;
mod ops;
mod watcher;

use std::fs::{self, File};
use std::io::{BufRead, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use rampart_core::common::{fail, read, write_atomic, Error, Res};
use rampart_core::model::{Config, Profile, Shield};
use rampart_core::{harden, shield, ufw};
use serde_json::{json, Value};

pub const RUN_DIR: &str = "/run/rampart";
pub const CHANGED: &str = "/run/rampart/changed";
pub const CONFIG: &str = "/etc/rampart/config.json";

// ---------------------------------------------------------------- config

pub fn load_config() -> Res<Config> {
    let mut cfg = match read(CONFIG) {
        Some(text) => serde_json::from_str(&text).unwrap_or_else(|_| {
            // keep the damaged file for inspection rather than losing it silently
            let _ = fs::copy(CONFIG, format!("{CONFIG}.damaged"));
            Config::default()
        }),
        None => Config::default(),
    };
    if cfg.profiles.is_empty() {
        let away = |hide: bool| Profile {
            shield: Shield { enabled: true, trust_lan: false, block_ping: hide, block_discovery: hide, ..Default::default() },
            ..Default::default()
        };
        cfg.profiles.insert("Home".into(), Profile { policies: ufw::get_policies(), ..Default::default() });
        cfg.profiles.insert("Work".into(), away(false));
        cfg.profiles.insert("Public Wi-Fi".into(), away(true));
    }
    if !cfg.profiles.contains_key(&cfg.profile) {
        cfg.profile = cfg.profiles.keys().next().cloned().unwrap_or_default();
    }
    for p in cfg.profiles.values_mut() {
        p.shield = shield::check(p.shield.clone())?;
    }
    Ok(cfg)
}

pub fn save_config(cfg: &Config) -> Res<()> {
    let text = serde_json::to_string_pretty(cfg).map_err(|e| Error(e.to_string()))?;
    if read(CONFIG).as_deref() == Some(&text) {
        return Ok(());
    }
    write_atomic(CONFIG, &text, 0o600)
}


/// One change at a time, also between the window, the tray and the daily job.
pub fn locked<T>(work: impl FnOnce() -> Res<T>) -> Res<T> {
    fs::create_dir_all(RUN_DIR)?;
    fs::set_permissions(RUN_DIR, fs::Permissions::from_mode(0o755))?;
    let f: File = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(format!("{RUN_DIR}/lock"))?;
    // released when the file closes at the end of this function
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return fail("Another change is still running");
    }
    work()
}

pub fn handle(name: &str, args: Value) -> Res<Value> {
    locked(|| {
        let mut cfg = load_config()?;
        let done = ops::call(&mut cfg, name, args)?;
        if !ops::READ_ONLY.contains(&name) {
            ops::sync(&mut cfg);
            save_config(&cfg)?;
            if name != "state" {
                let _ = fs::write(CHANGED, "");
            }
        }
        Ok(done)
    })
}

fn guarded(name: &str, args: Value) -> Value {
    let name = name.to_string();
    match std::panic::catch_unwind(move || handle(&name, args)) {
        Ok(Ok(v)) => json!({"ok": v}),
        Ok(Err(e)) => json!({"error": e.0}),
        Err(_) => json!({"error": "Something unexpected went wrong"}),
    }
}

fn serve() -> Res<()> {
    for line in std::io::stdin().lock().lines() {
        let msg: Value = serde_json::from_str(&line?).unwrap_or_default();
        let mut reply = guarded(msg["op"].as_str().unwrap_or(""), msg.get("args").cloned().unwrap_or_else(|| json!({})));
        reply["id"] = msg["id"].clone();
        let mut out = std::io::stdout().lock();
        writeln!(out, "{reply}")?;
        out.flush()?;
    }
    Ok(())
}

/// One operation for the tray: rampart-helper do OP JSON
fn once(op: &str, args: &str) -> Res<()> {
    let args = serde_json::from_str(args).map_err(|_| Error("Unknown operation".into()))?;
    println!("{}", handle(op, args)?);
    Ok(())
}

/// Run by rampart.service when the computer starts.
fn boot() -> Res<()> {
    locked(|| {
        if fs::exists(shield::FILE)? {
            rampart_core::common::run(&[shield::NFT, "-f", shield::FILE])?;
        }
        harden::reapply(&load_config()?.harden);
        Ok(())
    })
}

/// Run by rampart-lists.timer.
fn daily() -> Res<()> {
    locked(|| {
        let mut cfg = load_config()?;
        if cfg.lists_auto && !ops::list_keys(&cfg).is_empty() {
            ops::update_lists(&mut cfg)?;
        }
        Ok(())
    })
}

/// Undo everything outside ufw. Run when the package is removed.
fn teardown() -> Res<()> {
    locked(|| {
        let mut cfg = load_config()?;
        shield::set_lockdown(false)?;
        shield::remove()?;
        let off = cfg.harden.iter().map(|k| (k.clone(), false)).collect();
        harden::set_items(&off, &mut cfg.harden, &mut cfg.originals)?;
        harden::remove_files();
        cfg.ssh.clear();
        cfg.originals.clear();
        save_config(&cfg)
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("This part of Rampart needs administrator rights. Start the app with: rampart");
        std::process::exit(1);
    }
    unsafe { libc::umask(0o077) };
    let done = match args[..] {
        ["serve"] => serve(),
        ["do", op, json] => once(op, json),
        ["watch"] => watcher::run(),
        ["boot"] => boot(),
        ["daily"] => daily(),
        ["teardown"] => teardown(),
        _ => fail("usage: rampart-helper serve | do OP JSON | watch | boot | daily | teardown"),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
