//! Backups made before larger changes.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use rampart_core::common::*;
use rampart_core::model::{BackupInfo, Config};
use rampart_core::ufw;
use serde::{Deserialize, Serialize};

const DIR: &str = "/var/lib/rampart/backups";
const KEEP: usize = 15;

#[derive(Serialize, Deserialize)]
struct Backup {
    why: String,
    time: u64,
    ufw: ufw::Files,
    config: Config,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Names of all backups, oldest first.
fn names() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(DIR)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some(e.file_name().to_str()?.strip_suffix(".json")?.to_string()))
        .filter(|n| !n.starts_with('.'))
        .collect();
    v.sort();
    v
}

pub fn save(cfg: &Config, why: &str) -> Res<()> {
    fs::create_dir_all(DIR)?;
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o700))?;
    let time = now();
    let stamp = local_stamp(time);
    let n = (0..).find(|n| !fs::exists(format!("{DIR}/{stamp}-{n}.json")).unwrap_or(false)).unwrap_or(0);
    let b = Backup { why: why.into(), time, ufw: ufw::snapshot_files(), config: cfg.clone() };
    write_atomic(format!("{DIR}/{stamp}-{n}.json"), &serde_json::to_string(&b).map_err(|e| Error(e.to_string()))?, 0o600)?;
    let all = names();
    for old in &all[..all.len().saturating_sub(KEEP)] {
        remove_file(format!("{DIR}/{old}.json"));
    }
    Ok(())
}

fn local_stamp(t: u64) -> String {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&(t as libc::time_t), &mut tm) };
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn open(id: &str) -> Option<Backup> {
    serde_json::from_str(&read(format!("{DIR}/{id}.json"))?).ok()
}

pub fn list() -> Vec<BackupInfo> {
    names()
        .into_iter()
        .rev()
        .filter_map(|id| {
            let b = open(&id)?;
            let rules = b.config.profiles.get(&b.config.profile)?.rules.len();
            Some(BackupInfo { id, why: b.why, time: b.time, rules, profile: b.config.profile })
        })
        .collect()
}

/// Bring back ufw's files and Rampart's settings from a backup.
pub fn restore(cfg: &mut Config, id: &str) -> Res<()> {
    if !names().iter().any(|n| n == id) {
        return fail("Unknown backup");
    }
    let Some(b) = open(id) else { return fail("This backup is damaged") };
    save(cfg, "Before restoring a backup")?;
    ufw::restore_files(&b.ufw)?;
    // hardening describes the machine as it is now, so it stays
    let now = std::mem::replace(cfg, b.config);
    (cfg.harden, cfg.originals, cfg.ssh) = (now.harden, now.originals, now.ssh);
    Ok(())
}
