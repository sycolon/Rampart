//! Watches the kernel log and tells the tray what happens.
//!
//! It only sends: nothing that arrives on the socket is read. Only root and
//! administrators (groups sudo and adm) may listen, because the messages say
//! who tried to connect.
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use rampart_core::common::{fail, remove_file, Res};
use rampart_core::model::{Notice, Status};
use rampart_core::{shield, ufw, watch, WATCH_SOCKET};

use crate::{backup, load_config, CHANGED, CONFIG};

#[derive(Default)]
struct Shared {
    clients: Vec<UnixStream>,
    status: Status,
    scan_ban: u32,
    brute_ban: u32,
}
type Hub = Arc<Mutex<Shared>>;

impl Shared {
    fn send(&mut self, n: &Notice) {
        let Ok(mut line) = serde_json::to_vec(n) else { return };
        line.push(b'\n');
        // a client that has gone or doesn't keep up is dropped; it reconnects
        self.clients.retain_mut(|c| c.write_all(&line).is_ok());
    }
}

fn hub(h: &Hub) -> std::sync::MutexGuard<'_, Shared> {
    h.lock().unwrap_or_else(|e| e.into_inner())
}

fn may_listen(s: &UnixStream) -> bool {
    unsafe {
        let mut c: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut c).cast(), &mut len) != 0 {
            return false;
        }
        if c.uid == 0 {
            return true;
        }
        let pw = libc::getpwuid(c.uid);
        if pw.is_null() {
            return false;
        }
        let mut groups = [0 as libc::gid_t; 256];
        let mut n = groups.len() as libc::c_int;
        if libc::getgrouplist((*pw).pw_name, (*pw).pw_gid, groups.as_mut_ptr(), &mut n) < 0 {
            return false;
        }
        [c"sudo", c"adm", c"admin"].iter().any(|name| {
            let g = libc::getgrnam(name.as_ptr());
            !g.is_null() && groups[..n as usize].contains(&(*g).gr_gid)
        })
    }
}

fn mtime(path: &str) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn look(h: &Hub) {
    let Ok(cfg) = load_config() else { return };
    let (sh, lock) = shield::tables();
    let active = ufw::is_active();
    let mut g = hub(h);
    if let Some(p) = cfg.profiles.get(&cfg.profile) {
        (g.scan_ban, g.brute_ban) = (p.shield.scan_ban, p.shield.brute_ban);
    }
    let new = Status {
        active, shield: sh, lockdown: lock, profile: cfg.profile.clone(),
        profiles: cfg.profiles.keys().cloned().collect(), blocked: g.status.blocked,
    };
    if new != g.status {
        g.status = new.clone();
        g.send(&Notice::Status(new));
    }
}

/// Programs that newly accept connections which the firewall lets through.
fn ports(h: &Hub, known: &mut Option<HashSet<(String, u16)>>) {
    let v = watch::listening_now(&ufw::get_rules(), &ufw::get_policies().incoming, ufw::is_active(), ufw::get_ipv6());
    let open: HashSet<(String, u16)> =
        v.into_iter().filter(|e| e.proto == "tcp" && (e.state == "open" || e.state == "limited")).map(|e| (e.name, e.port)).collect();
    if let Some(old) = known {
        // with the firewall off everything is open; that is said once, by the status
        if hub(h).status.active {
            for (name, port) in open.difference(old) {
                hub(h).send(&Notice::Port { name: name.clone(), port: *port });
            }
        }
        // remember ports for good, so a restarting program isn't news
        old.extend(open);
    } else {
        *known = Some(open);
    }
}

fn kernel_log(h: Hub) -> Res<()> {
    let mut f = fs::File::open("/dev/kmsg")?;
    f.seek(SeekFrom::End(0))?;
    let mut buf = [0u8; 8192];
    loop {
        // every read returns exactly one message: "prio,seq,time,flags;text"
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            // the log moved on faster than we read; continue with what is there
            Err(e) if e.raw_os_error() == Some(libc::EPIPE) || e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return fail(format!("Can't read the kernel log: {e}")),
        };
        let line = String::from_utf8_lossy(&buf[..n]);
        let text = line.split_once(';').map(|x| x.1).and_then(|t| t.lines().next()).unwrap_or("");
        let Some(e) = watch::parse_event(text, backup::now() as f64) else { continue };
        if !e.blocked {
            continue;
        }
        let mut g = hub(&h);
        g.status.blocked += 1;
        let ban = match e.kind.as_str() {
            "Port scan" => g.scan_ban,
            "Password guessing" => g.brute_ban,
            _ => 0,
        };
        g.send(&Notice::Event { event: e, ban });
    }
}

pub fn run() -> Res<()> {
    fs::create_dir_all(crate::RUN_DIR)?;
    fs::set_permissions(crate::RUN_DIR, fs::Permissions::from_mode(0o755))?;
    remove_file(WATCH_SOCKET);
    let socket = UnixListener::bind(WATCH_SOCKET)?;
    // anyone may knock; may_listen decides
    fs::set_permissions(WATCH_SOCKET, fs::Permissions::from_mode(0o666))?;
    let h: Hub = Default::default();
    look(&h);

    let hub2 = h.clone();
    thread::spawn(move || {
        if let Err(e) = kernel_log(hub2) {
            eprintln!("{e}");
            std::process::exit(1); // systemd starts us again
        }
    });
    let hub3 = h.clone();
    thread::spawn(move || {
        for s in socket.incoming().flatten() {
            if !may_listen(&s) || s.set_nonblocking(true).is_err() {
                continue;
            }
            let mut g = hub(&hub3);
            if g.clients.len() < 32 {
                g.clients.push(s);
                let now = Notice::Status(g.status.clone());
                g.send(&now);
            }
        }
    });

    let files = [CHANGED, CONFIG, "/etc/ufw/ufw.conf"];
    let mut seen = files.map(mtime);
    let mut full = Instant::now();
    let mut port_check = Instant::now();
    let mut known = None;
    loop {
        thread::sleep(Duration::from_secs(2));
        let now = files.map(mtime);
        if now != seen || full.elapsed() > Duration::from_secs(60) {
            seen = now;
            full = Instant::now();
            look(&h);
        }
        if port_check.elapsed() > Duration::from_secs(20) && !hub(&h).clients.is_empty() {
            port_check = Instant::now();
            ports(&h, &mut known);
        }
    }
}
