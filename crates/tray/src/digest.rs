//! Decides what is worth a notification, so that it informs instead of nagging.
//!
//! Attacks are reported at once. Ordinary blocked connections are collected
//! for a moment and reported together, at most once a minute, and the same
//! visitor at the same door isn't reported again for half an hour.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use rampart_core::model::Event;
use rampart_core::text::{service_name, span};
use rampart_core::watch::is_chatter;

const GATHER: Duration = Duration::from_secs(4);
const QUIET: Duration = Duration::from_secs(60);
const REPEAT: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub title: String,
    pub body: String,
    /// address that the “Block for good” button blocks
    pub block: Option<String>,
    /// an attack, as opposed to an ordinary blocked connection
    pub attack: bool,
}

#[derive(Default)]
pub struct Digest {
    told: HashMap<String, Instant>,
    waiting: Vec<(Event, u32)>,
    first: Option<Instant>,
    last: Option<Instant>,
}

fn door(e: &Event) -> String {
    let port = e.port.to_string();
    match (e.port, service_name(&port)) {
        (0, _) => format!("{} traffic", e.proto),
        (_, "") => format!("port {port}"),
        (_, s) => format!("{s}, port {port}"),
    }
}

impl Digest {
    /// True the first time, and again once REPEAT has passed.
    fn news(&mut self, key: String, now: Instant) -> bool {
        self.told.retain(|_, t| now.duration_since(*t) < REPEAT);
        if self.told.contains_key(&key) {
            return false;
        }
        self.told.insert(key, now);
        true
    }

    pub fn push(&mut self, e: Event, ban: u32, now: Instant) -> Option<Note> {
        let who = e.src.clone();
        if matches!(e.kind.as_str(), "Port scan" | "Password guessing") {
            // the knocks that led to the ban are part of the attack, not extra news
            self.waiting.retain(|(w, _)| w.src != who);
            if self.waiting.is_empty() {
                self.first = None;
            }
        }
        let until = format!("is banned for {}", span(ban.max(1) as u64 * 60));
        match e.kind.as_str() {
            "Port scan" => self.news(format!("scan {who}"), now).then(|| Note {
                title: "Port scan stopped".into(),
                body: format!("{who} tried many ports and {until}."),
                block: Some(who), attack: true,
            }),
            "Password guessing" => self.news(format!("brute {who}"), now).then(|| Note {
                title: "Password guessing stopped".into(),
                body: format!("{who} connected to {} too often and {until}.", door(&e)),
                block: Some(who), attack: true,
            }),
            "Outgoing" => self.news(format!("out {} {}", e.dst, e.port), now).then(|| Note {
                title: "Outgoing connection stopped".into(),
                body: match e.port {
                    25 => format!("A program tried to deliver mail directly to {}.", e.dst),
                    137..=139 | 445 => format!("A program tried to use Windows file sharing with {} on the internet.", e.dst),
                    _ => format!("A program tried to reach {}, which is on a list of blocked addresses.", e.dst),
                },
                block: None, attack: true,
            }),
            "Stray packet" => None,
            _ if is_chatter(&e) => None,
            _ if self.told.contains_key(&format!("scan {who}")) => None,
            _ => {
                let key = (e.src.clone(), e.port, e.proto.clone());
                if let Some(w) = self.waiting.iter_mut().find(|(x, _)| (&x.src, x.port, &x.proto) == (&key.0, key.1, &key.2)) {
                    w.1 += 1;
                } else if self.news(format!("block {who} {} {}", e.proto, e.port), now) && self.waiting.len() < 500 {
                    self.waiting.push((e, 1));
                    self.first.get_or_insert(now);
                }
                None
            }
        }
    }

    /// When take() has something to say, or None if nothing is waiting.
    pub fn due(&self) -> Option<Instant> {
        let gathered = self.first? + GATHER;
        Some(self.last.map_or(gathered, |l| gathered.max(l + QUIET)))
    }

    pub fn take(&mut self, now: Instant) -> Option<Note> {
        if self.due()? > now {
            return None;
        }
        self.first = None;
        self.last = Some(now);
        let all = std::mem::take(&mut self.waiting);
        let mut from: Vec<&str> = all.iter().map(|(e, _)| e.src.as_str()).collect();
        from.sort_unstable();
        from.dedup();
        let (e, _) = all.first()?;
        let block = (from.len() == 1).then(|| e.src.clone());
        let listed = all.iter().any(|(e, _)| e.kind == "Threat list");
        Some(if all.len() == 1 {
            Note {
                title: if listed { "Known attacker blocked" } else { "Connection blocked" }.into(),
                body: format!("{} tried {}.", e.src, door(e)),
                block, attack: false,
            }
        } else {
            let n: u32 = all.iter().map(|(_, n)| n).sum();
            let mut doors: Vec<String> = vec![];
            for (e, _) in &all {
                if !doors.contains(&door(e)) {
                    doors.push(door(e));
                }
            }
            let more = doors.len().saturating_sub(3);
            doors.truncate(3);
            let what = doors.join("; ") + &if more > 0 { format!(" and {more} more") } else { String::new() };
            let who = if from.len() == 1 { from[0].to_string() } else { format!("{} addresses", from.len()) };
            Note { title: format!("{n} connections blocked"), body: format!("{who} tried {what}."), block, attack: false }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str, src: &str, port: u16) -> Event {
        Event { kind: kind.into(), src: src.into(), dst: "192.168.1.20".into(), proto: "TCP".into(), port, blocked: true, ..Default::default() }
    }
    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn attacks_are_told_once() {
        let (mut d, t) = (Digest::default(), Instant::now());
        let n = d.push(ev("Port scan", "9.9.9.9", 80), 60, t).unwrap();
        assert_eq!(n.body, "9.9.9.9 tried many ports and is banned for 60 minutes.");
        assert_eq!(n.block.as_deref(), Some("9.9.9.9"));
        assert!(d.push(ev("Port scan", "9.9.9.9", 81), 60, t + s(60)).is_none());
        assert!(d.push(ev("Port scan", "9.9.9.8", 81), 60, t).is_some());
        assert!(d.push(ev("Port scan", "9.9.9.9", 81), 60, t + s(1801)).is_some());
    }

    #[test]
    fn ordinary_blocks_are_gathered() {
        let (mut d, t) = (Digest::default(), Instant::now());
        assert!(d.due().is_none());
        assert!(d.push(ev("Blocked", "192.168.1.5", 445), 0, t).is_none());
        assert!(d.take(t + s(1)).is_none());
        let n = d.take(t + s(4)).unwrap();
        assert_eq!((n.title.as_str(), n.body.as_str()), ("Connection blocked", "192.168.1.5 tried Windows file sharing, port 445."));
        // the same visitor stays quiet, new ones wait for the quiet minute to end
        d.push(ev("Blocked", "192.168.1.5", 445), 0, t + s(5));
        assert!(d.due().is_none());
        for p in [22, 23, 5000, 6000, 7000] {
            d.push(ev("Blocked", if p < 100 { "1.1.1.1" } else { "2.2.2.2" }, p), 0, t + s(6));
        }
        d.push(ev("Blocked", "1.1.1.1", 22), 0, t + s(6));
        assert!(d.take(t + s(30)).is_none());
        let n = d.take(t + s(64)).unwrap();
        assert_eq!(n.title, "6 connections blocked");
        assert_eq!(n.body, "2 addresses tried SSH, port 22; Telnet, port 23; port 5000 and 2 more.");
        assert_eq!(n.block, None);
    }

    #[test]
    fn a_scan_is_one_message() {
        let (mut d, t) = (Digest::default(), Instant::now());
        for p in 1..9 {
            d.push(ev("Blocked", "9.9.9.9", p), 0, t);
        }
        assert!(d.due().is_some());
        assert!(d.push(ev("Port scan", "9.9.9.9", 9), 60, t).is_some());
        assert!(d.due().is_none());
        d.push(ev("Blocked", "9.9.9.9", 10), 0, t);
        assert!(d.due().is_none());
    }

    #[test]
    fn household_noise_is_silent() {
        let (mut d, t) = (Digest::default(), Instant::now());
        let mut e = ev("Blocked", "192.168.1.1", 0);
        e.dst = "224.0.0.1".into();
        d.push(e, 0, t);
        d.push(ev("Stray packet", "1.2.3.4", 50122), 0, t);
        assert!(d.due().is_none());
    }
}
