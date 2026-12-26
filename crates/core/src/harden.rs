//! Kernel, SSH and update settings.
use std::fs;

use indexmap::IndexMap;
use regex_lite::Regex;

use crate::common::*;
use crate::model::Setting;

const SYSCTL_FILE: &str = "/etc/sysctl.d/99-rampart.conf";
const SSH_FILE: &str = "/etc/ssh/sshd_config.d/10-rampart.conf";
const APT_FILE: &str = "/etc/apt/apt.conf.d/99rampart-auto-updates";
const SSHD: &str = "/usr/sbin/sshd";

struct Item {
    id: &'static str,
    group: &'static str,
    recommended: bool,
    title: &'static str,
    about: &'static str,
    /// A value like ">=1" is also satisfied by a stricter setting.
    set: &'static [(&'static str, &'static str)],
}
const fn item(id: &'static str, group: &'static str, recommended: bool, title: &'static str, about: &'static str,
              set: &'static [(&'static str, &'static str)]) -> Item {
    Item { id, group, recommended, title, about, set }
}

const ITEMS: [Item; 15] = [
    item("syncookies", "net", true, "Survive connection floods", "Keeps accepting real visitors during a SYN flood.",
         &[("net.ipv4.tcp_syncookies", ">=1")]),
    item("redirects", "net", true, "Ignore route redirects",
         "Other devices can't tell this computer to send its traffic through them.",
         &[("net.ipv4.conf.*.accept_redirects", "0"), ("net.ipv6.conf.*.accept_redirects", "0"),
           ("net.ipv4.conf.*.secure_redirects", "0"), ("net.ipv4.conf.*.send_redirects", "0")]),
    item("sourceroute", "net", true, "Refuse source-routed packets",
         "Senders can't dictate the path a packet takes past your firewall.",
         &[("net.ipv4.conf.*.accept_source_route", "0"), ("net.ipv6.conf.*.accept_source_route", "0")]),
    item("broadcast", "net", true, "Ignore broadcast pings",
         "Your computer can't be used to amplify an attack on someone else.",
         &[("net.ipv4.icmp_echo_ignore_broadcasts", "1"), ("net.ipv4.icmp_ignore_bogus_error_responses", "1")]),
    item("timewait", "net", true, "Protect closing connections",
         "Stops stray packets from resetting connections that are just closing.", &[("net.ipv4.tcp_rfc1337", "1")]),
    item("ipv6privacy", "net", true, "Changing IPv6 addresses",
         "Uses temporary IPv6 addresses, so websites can't recognise this device by its address.",
         &[("net.ipv6.conf.*.use_tempaddr", "2")]),
    item("rpfilter", "net", false, "Strict anti-spoofing",
         "Drops packets that arrive on the wrong network card. Can break VPNs such as WireGuard or Tailscale, and \
          computers that use Wi-Fi and cable together.", &[("net.ipv4.conf.*.rp_filter", "1")]),
    item("martians", "net", false, "Log impossible addresses",
         "Records packets whose sender address can't be real. Can fill the log on busy networks.",
         &[("net.ipv4.conf.*.log_martians", "1")]),
    item("kptr", "kernel", true, "Hide kernel addresses", "Exploits can't look up where the kernel sits in memory.",
         &[("kernel.kptr_restrict", ">=1"), ("kernel.dmesg_restrict", "1")]),
    item("links", "kernel", true, "Protect shared folders", "Stops link and file tricks in shared folders such as /tmp.",
         &[("fs.protected_symlinks", "1"), ("fs.protected_hardlinks", "1"), ("fs.protected_fifos", ">=1"),
           ("fs.protected_regular", ">=1")]),
    item("bpf", "kernel", true, "Lock down kernel programs",
         "Only administrators can load BPF programs, and they are hardened.",
         &[("kernel.unprivileged_bpf_disabled", ">=1"), ("net.core.bpf_jit_harden", "2")]),
    item("tty", "kernel", true, "Block rare terminal drivers",
         "Ordinary users can't make the kernel load old, seldom-tested terminal drivers.",
         &[("dev.tty.ldisc_autoload", "0")]),
    item("coredump", "kernel", false, "No memory dumps of privileged programs",
         "Crashed privileged programs leave no memory contents behind. Ubuntu's crash reports for those programs stop \
          working.", &[("fs.suid_dumpable", "0")]),
    item("ptrace", "kernel", false, "Only administrators may inspect programs",
         "Programs can't read each other's memory. Debuggers such as gdb then need sudo.",
         &[("kernel.yama.ptrace_scope", ">=2")]),
    item("sysrq", "kernel", false, "Turn off the emergency keys",
         "Disables the Alt+Print key combinations, which work even on a locked screen.", &[("kernel.sysrq", "0")]),
];

fn paths(key: &str) -> Vec<String> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    let Some((dir, rest)) = path.split_once("/*") else {
        return if fs::exists(&path).unwrap_or(false) { vec![path] } else { vec![] };
    };
    let mut out: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some(format!("{dir}/{}{rest}", e.file_name().to_str()?)))
        .filter(|p| fs::exists(p).unwrap_or(false))
        .collect();
    out.sort();
    out
}

fn meets(value: &str, want: &str) -> bool {
    match want.strip_prefix(">=") {
        Some(min) => matches!((value.parse::<i64>(), min.parse::<i64>()), (Ok(v), Ok(m)) if v >= m),
        None => value == want,
    }
}
fn target(want: &str) -> &str {
    want.trim_start_matches(">=")
}

/// (path, value, wanted) for everything an item sets.
fn live(i: &Item) -> Vec<(String, String, &'static str)> {
    i.set.iter()
        .flat_map(|(k, want)| paths(k).into_iter().filter_map(move |p| Some((p.clone(), read(&p)?.trim().to_string(), *want))))
        .collect()
}

pub fn status(managed: &[String]) -> Vec<Setting> {
    ITEMS.iter()
        .map(|i| {
            let l = live(i);
            Setting {
                id: i.id.into(), group: i.group.into(), recommended: i.recommended, title: i.title.into(), about: i.about.into(),
                managed: managed.iter().any(|m| m == i.id),
                supported: !l.is_empty(),
                ok: !l.is_empty() && l.iter().all(|(_, v, w)| meets(v, w)),
            }
        })
        .collect()
}

/// Switch kernel settings on or off. The values from before are remembered in
/// `originals`, and switching off puts them back. Returns what couldn't change.
pub fn set_items(changes: &IndexMap<String, bool>, managed: &mut Vec<String>, originals: &mut IndexMap<String, String>) -> Res<Vec<String>> {
    let mut stuck = vec![];
    let mut put = |path: &str, value: &str| {
        if fs::write(path, value).is_err() {
            stuck.push(path.trim_start_matches("/proc/sys/").replace('/', "."));
        }
    };
    for (id, on) in changes {
        let Some(i) = ITEMS.iter().find(|i| i.id == id) else { return fail("Unknown setting") };
        let have = managed.contains(id);
        if *on {
            for (path, value, want) in live(i) {
                originals.entry(path.clone()).or_insert(value.clone());
                if !meets(&value, want) {
                    put(&path, target(want));
                }
            }
            if !have {
                managed.push(id.clone());
            }
        } else if have {
            for (path, value, _) in live(i) {
                if let Some(old) = originals.shift_remove(&path) {
                    if old != value {
                        put(&path, &old);
                    }
                }
            }
            managed.retain(|m| m != id);
        }
    }
    managed.sort();
    write_sysctl(managed)?;
    Ok(stuck)
}

fn write_sysctl(managed: &[String]) -> Res<()> {
    if managed.is_empty() {
        remove_file(SYSCTL_FILE);
        return Ok(());
    }
    let mut o = String::from("# Written by Rampart. Change these settings in the app.\n");
    for i in ITEMS.iter().filter(|i| managed.iter().any(|m| m == i.id)) {
        o += &format!("\n# {}\n", i.title);
        for (k, want) in i.set {
            // the leading '-' lets kernels without this setting start normally
            o += &format!("-{k} = {}\n", target(want));
        }
    }
    write_atomic(SYSCTL_FILE, &o, 0o644)
}

/// ufw loads its own sysctl file when it starts; put ours back on top.
pub fn reapply(managed: &[String]) {
    for i in ITEMS.iter().filter(|i| managed.iter().any(|m| m == i.id)) {
        for (path, value, want) in live(i) {
            if !meets(&value, want) {
                let _ = fs::write(path, target(want));
            }
        }
    }
}

// ---------------------------------------------------------------- SSH

const SSH_ITEMS: [Item; 5] = [
    item("root", "ssh", true, "No direct root login", "Attackers must also guess a user name.", &[("PermitRootLogin", "no")]),
    item("tries", "ssh", true, "Fewer password attempts",
         "Closes the connection after 3 wrong attempts and after 30 seconds without a login.",
         &[("MaxAuthTries", "3"), ("LoginGraceTime", "30")]),
    item("empty", "ssh", true, "No empty passwords", "Accounts without a password can't log in.", &[("PermitEmptyPasswords", "no")]),
    item("x11", "ssh", true, "No remote windows", "Turns off X11 forwarding, which servers rarely need.", &[("X11Forwarding", "no")]),
    item("keys", "ssh", false, "Keys only, no passwords", "Makes guessing passwords pointless. Needs an SSH key that already works.",
         &[("PasswordAuthentication", "no"), ("KbdInteractiveAuthentication", "no")]),
];

pub fn ssh_installed() -> bool {
    fs::exists(SSHD).unwrap_or(false)
}

/// The settings the SSH server really uses, as lines of "key value".
pub fn ssh_live() -> Vec<(String, String)> {
    if !ssh_installed() {
        return vec![];
    }
    let _ = fs::create_dir_all("/run/sshd");
    output(&[SSHD, "-T"])
        .lines()
        .filter_map(|l| l.split_once(' ').map(|(k, v)| (k.to_lowercase(), v.trim().to_string())))
        .collect()
}
fn has(live: &[(String, String)], k: &str, v: &str) -> bool {
    live.iter().find(|x| x.0 == k.to_lowercase()).is_some_and(|x| x.1 == v)
}

pub fn ssh_ports(live: &[(String, String)]) -> Vec<u16> {
    let p: Vec<u16> = live.iter().filter(|x| x.0 == "port").filter_map(|x| x.1.parse().ok()).collect();
    if p.is_empty() && ssh_installed() { vec![22] } else { p }
}

pub fn ssh_status(managed: &[String], live: &[(String, String)]) -> Vec<Setting> {
    if !ssh_installed() {
        return vec![];
    }
    SSH_ITEMS.iter()
        .map(|i| Setting {
            id: i.id.into(), group: "ssh".into(), recommended: i.recommended, title: i.title.into(), about: i.about.into(),
            managed: managed.iter().any(|m| m == i.id), supported: true, ok: i.set.iter().all(|(k, v)| has(live, k, v)),
        })
        .collect()
}

/// Accounts that can log in and have at least one SSH key.
fn users_with_keys() -> Vec<String> {
    let key = Regex::new(r"(?m)^[^#\n]*(ssh-|ecdsa-|sk-)\S+ +\S{20,}").unwrap();
    output(&["/usr/bin/getent", "passwd"])
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let shell = f.get(6)?;
            let person = uid == 0 || (1000..60000).contains(&uid);
            if !person || shell.ends_with("nologin") || shell.ends_with("false") {
                return None;
            }
            key.is_match(&read(format!("{}/.ssh/authorized_keys", f[5]))?).then(|| f[0].to_string())
        })
        .collect()
}

pub fn set_ssh(id: &str, on: bool, managed: &mut Vec<String>) -> Res<()> {
    let Some(it) = SSH_ITEMS.iter().find(|i| i.id == id).filter(|_| ssh_installed()) else {
        return fail("The SSH server is not installed");
    };
    let mut new: Vec<String> = managed.iter().filter(|m| *m != id).cloned().collect();
    if on {
        new.push(id.into());
    }
    if id == "keys" && on {
        let no_root = new.iter().any(|m| m == "root");
        if !users_with_keys().iter().any(|u| u != "root" || !no_root) {
            return fail("No account on this computer has an SSH key yet, so this would lock everyone out. Run ssh-copy-id \
                         from your other device first");
        }
    }
    let before = read(SSH_FILE);
    let result = (|| {
        if new.is_empty() {
            remove_file(SSH_FILE);
        } else {
            let mut o = String::from("# Written by Rampart. Change these settings in the app.\n");
            for i in SSH_ITEMS.iter().filter(|i| new.iter().any(|m| m == i.id)) {
                for (k, v) in i.set {
                    o += &format!("{k} {v}\n");
                }
            }
            write_atomic(SSH_FILE, &o, 0o644)?;
        }
        let _ = fs::create_dir_all("/run/sshd");
        run(&[SSHD, "-t"])?;
        let live = ssh_live();
        if let Some((k, _)) = it.set.iter().find(|(k, v)| on && !has(&live, k, v)) {
            return fail(format!("Another SSH configuration file overrides {k}. Nothing was changed"));
        }
        Ok(())
    })();
    if let Err(e) = result {
        match before {
            Some(t) => write_atomic(SSH_FILE, &t, 0o644)?,
            None => remove_file(SSH_FILE),
        }
        return Err(e);
    }
    reload_ssh();
    *managed = new;
    managed.sort();
    Ok(())
}

pub fn reload_ssh() {
    if ssh_installed() {
        let _ = run_raw(&["/usr/bin/systemctl", "try-reload-or-restart", "ssh.service"], None);
    }
}

/// Take away the SSH and update files. Used when the package is removed.
pub fn remove_files() {
    remove_file(SSH_FILE);
    remove_file(APT_FILE);
    reload_ssh();
}

// ---------------------------------------------------------------- updates

/// on | off | missing
pub fn updates_status() -> &'static str {
    if !fs::exists("/usr/bin/unattended-upgrade").unwrap_or(false) {
        return "missing";
    }
    let text = output(&["/usr/bin/apt-config", "dump", "APT::Periodic"]);
    let on = |k: &str| {
        text.lines().any(|l| l.strip_prefix(&format!("APT::Periodic::{k} \"")).is_some_and(|v| !v.starts_with('0') && !v.starts_with('"')))
    };
    if on("Update-Package-Lists") && on("Unattended-Upgrade") { "on" } else { "off" }
}

pub fn set_updates(on: bool) -> Res<()> {
    if updates_status() == "missing" {
        return fail("Install the package unattended-upgrades first");
    }
    if on {
        write_atomic(APT_FILE, "// Written by Rampart\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n", 0o644)
    } else {
        remove_file(APT_FILE);
        if updates_status() == "on" {
            // Ubuntu's own file switches them on, so ours has to say no
            write_atomic(APT_FILE, "// Written by Rampart\nAPT::Periodic::Unattended-Upgrade \"0\";\n", 0o644)?;
        }
        Ok(())
    }
}
