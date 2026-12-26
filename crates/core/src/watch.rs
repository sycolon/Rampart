//! What is listening on this computer, and what has been blocked.
use std::collections::HashMap;

use crate::common::{output, touches_private};
use crate::harden;
use crate::model::{Activity, Event, Listener, Rule};
use crate::ufw;

fn risk(port: u16) -> &'static str {
    match port {
        21 => "FTP sends passwords unencrypted",
        23 => "Telnet sends everything unencrypted",
        111 => "Port mapper gives away running services",
        139 | 445 => "Windows file sharing",
        2049 => "NFS file sharing",
        2375 => "Docker control without a password",
        3306 => "MySQL database",
        3389 => "Remote desktop",
        5432 => "PostgreSQL database",
        5900 | 5901 => "VNC remote desktop",
        6379 => "Redis database",
        9200 => "Elasticsearch database",
        11211 => "Memcached",
        27017 => "MongoDB database",
        _ => "",
    }
}

pub fn parse_ss(text: &str) -> Vec<Listener> {
    let mut out: Vec<Listener> = vec![];
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 || !["tcp", "udp"].contains(&f[0]) {
            continue;
        }
        let Some((addr, port)) = f[4].rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let addr = addr.trim_matches(['[', ']']).split('%').next().unwrap_or("").trim_matches(['[', ']']);
        let (name, pid) = line
            .split_once("((\"")
            .and_then(|(_, r)| {
                let (name, r) = r.split_once("\",pid=")?;
                Some((name.to_string(), r.split(',').next()?.parse().ok()?))
            })
            .unwrap_or_default();
        let local = addr.starts_with("127.") || addr == "::1";
        let i = out.iter().position(|e| e.proto == f[0] && e.port == port && e.name == name && e.local == local).unwrap_or_else(|| {
            out.push(Listener { proto: f[0].into(), port, name, pid, local, ..Default::default() });
            out.len() - 1
        });
        let e = &mut out[i];
        if addr == "*" {
            (e.v4, e.v6) = (true, true);
        } else if addr.contains(':') {
            e.v6 = true;
        } else {
            e.v4 = true;
        }
    }
    out.sort_by(|a, b| (a.local, a.port, &a.proto).cmp(&(b.local, b.port, &b.proto)));
    out
}

pub fn listening(rules: &[Rule], policy: &str, active: bool, ipv6_on: bool, ssh_ports: &[u16]) -> Vec<Listener> {
    let rank = |s: &str| ["blocked", "partial", "limited", "open"].iter().position(|x| *x == s);
    let mut out = parse_ss(&output(&["/usr/bin/ss", "-H", "-tulpn"]));
    for e in &mut out {
        // Ubuntu lets systemd hold the SSH port until someone connects
        e.ssh = e.name == "sshd" || (e.proto == "tcp" && ssh_ports.contains(&e.port) && (e.name == "systemd" || e.name.is_empty()));
        if e.ssh {
            e.name = "sshd".into();
        }
        if e.pid > 0 {
            e.path = std::fs::read_link(format!("/proc/{}/exe", e.pid)).map(|p| p.display().to_string()).unwrap_or_default();
        }
        e.risk = risk(e.port).into();
        e.docker = e.name == "docker-proxy";
        if e.local {
            e.state = "local".into();
            continue;
        }
        let found = [(e.v4, false), (e.v6, true)]
            .into_iter()
            .filter(|x| x.0)
            .map(|(_, v6)| ufw::verdict(e.port, &e.proto, v6, rules, policy, active, ipv6_on))
            .max_by_key(|v| rank(v.0));
        let (state, sources) = found.unwrap_or(("blocked", vec![]));
        // Docker's own rules come before ufw's
        e.state = if e.docker { "open" } else { state }.into();
        e.sources = sources;
    }
    out
}

/// SSH listeners matter to the watcher too, which has no other SSH data.
pub fn listening_now(rules: &[Rule], policy: &str, active: bool, ipv6_on: bool) -> Vec<Listener> {
    listening(rules, policy, active, ipv6_on, &harden::ssh_ports(&[]))
}

/// Read one kernel log line written by ufw or the Shield.
pub fn parse_event(message: &str, time: f64) -> Option<Event> {
    let (ours, rest) = if let Some((_, r)) = message.split_once("[RAMPART ") {
        (true, r)
    } else {
        (false, message.split_once("[UFW ")?.1)
    };
    let (tag, rest) = rest.split_once(']')?;
    let f: HashMap<&str, &str> = rest.split_whitespace().filter_map(|w| w.split_once('=')).collect();
    let get = |k: &str| f.get(k).copied().unwrap_or("");
    if get("SRC").is_empty() {
        return None;
    }
    let (kind, blocked) = match (ours, tag) {
        (true, "SCAN") => ("Port scan", true),
        (true, "BRUTE") => ("Password guessing", true),
        (true, "LIST") => ("Threat list", true),
        (true, "OUT") => ("Outgoing", true),
        (true, _) => return None,
        (false, "LIMIT BLOCK") => ("Rate limit", true),
        (false, "BLOCK") => ("Blocked", true),
        (false, "ALLOW") => ("Allowed", false),
        (false, _) => ("Seen", false),
    };
    // late answers of closed connections are not somebody knocking
    let words = || rest.split_whitespace();
    let stray = match get("PROTO") {
        "TCP" => !words().any(|w| w == "SYN") || words().any(|w| w == "ACK"),
        "UDP" => matches!(get("SPT"), "53" | "123" | "443" | "853"),
        _ => false,
    };
    let kind = if !ours && kind == "Blocked" && stray { "Stray packet" } else { kind };
    Some(Event {
        time, kind: kind.into(), blocked,
        src: get("SRC").into(), dst: get("DST").into(), proto: get("PROTO").into(),
        port: get("DPT").parse().unwrap_or(0),
        iface: if get("IN").is_empty() { get("OUT") } else { get("IN") }.into(),
        out: get("IN").is_empty() && !get("OUT").is_empty(),
    })
}

/// Household noise that every network produces: announcements to all devices.
/// Shown in the list, but not worth a notification.
pub fn is_chatter(e: &Event) -> bool {
    let Ok(ip) = e.dst.parse::<std::net::IpAddr>() else { return true };
    match ip {
        std::net::IpAddr::V4(a) => a.is_multicast() || a.is_broadcast() || (a.octets()[3] == 255 && touches_private(&ip.into())),
        std::net::IpAddr::V6(a) => a.is_multicast(),
    }
}

/// Blocked traffic of the last 24 hours, newest first.
pub fn events(limit: usize) -> Vec<Event> {
    #[cfg(feature = "lab")]
    if let Some(e) = crate::common::read("/tmp/rampart-lab-events").and_then(|t| serde_json::from_str(&t).ok()) {
        return e; // sample data for screenshots
    }
    let n = limit.to_string();
    let raw = output(&["/usr/bin/journalctl", "-k", "-o", "json", "--no-pager", "--output-fields=MESSAGE", "--since=-24h", "-n", &n,
                       "--grep", r"\[(UFW|RAMPART) "]);
    let mut out: Vec<Event> = raw
        .lines()
        .filter_map(|l| {
            let j: serde_json::Value = serde_json::from_str(l).ok()?;
            let t: f64 = j["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?;
            parse_event(j["MESSAGE"].as_str()?, t / 1e6)
        })
        .collect();
    out.reverse();
    out
}

/// Blocked packets per hour (oldest first), the busiest senders, latest events.
pub fn summary(evs: Vec<Event>, now: f64) -> Activity {
    let mut hours = vec![0u32; 24];
    let mut top: HashMap<&str, u32> = HashMap::new();
    for e in evs.iter().filter(|e| e.blocked) {
        let ago = ((now - e.time) / 3600.0).floor();
        if (0.0..24.0).contains(&ago) {
            hours[23 - ago as usize] += 1;
        }
        if !e.out {
            *top.entry(&e.src).or_default() += 1;
        }
    }
    let mut top: Vec<(String, u32)> = top.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(5);
    Activity { hours, top, events: evs.into_iter().take(500).collect() }
}
