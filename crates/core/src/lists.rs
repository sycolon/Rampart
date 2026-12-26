//! Public threat lists and country ranges.
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::common::*;

const DIR: &str = "/var/lib/rampart/lists";
const MAX_BYTES: u64 = 12 * 1024 * 1024;

pub struct Source {
    pub key: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    urls: &'static [&'static str],
}

pub const SOURCES: [Source; 4] = [
    Source {
        key: "spamhaus",
        title: "Spamhaus DROP",
        about: "Networks run by criminals or hijacked. Very few false alarms.",
        urls: &["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"],
    },
    Source {
        key: "firehol1",
        title: "FireHOL Level 1",
        about: "Combines Spamhaus, DShield and other lists chosen for few false alarms.",
        urls: &["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"],
    },
    Source {
        key: "cins",
        title: "CINS Army",
        about: "Addresses with a bad reputation, seen attacking sensors worldwide.",
        urls: &["https://cinsscore.com/list/ci-badguys.txt"],
    },
    Source {
        key: "blocklistde",
        title: "blocklist.de",
        about: "Addresses reported in the last two days for attacking SSH, mail and web servers. Large; can include \
                ordinary people with infected devices.",
        urls: &["https://lists.blocklist.de/lists/all.txt"],
    },
];

pub fn country_of(key: &str) -> Option<&str> {
    key.strip_prefix("country-").filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_lowercase()))
}

pub fn urls_for(key: &str) -> Res<Vec<String>> {
    if let Some(s) = SOURCES.iter().find(|s| s.key == key) {
        return Ok(s.urls.iter().map(|u| u.to_string()).collect());
    }
    match country_of(key) {
        Some(cc) => Ok(vec![
            format!("https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"),
            format!("https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone"),
        ]),
        None => fail("Unknown list"),
    }
}

/// Networks in a list file. Anything that touches private, loopback, VPN or
/// multicast ranges, or is wider than /6 (IPv6: /12), is left out, so a bad
/// list can't cut off your own network or half the internet.
pub fn parse(text: &str) -> HashSet<IpNet> {
    let mut nets = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        let json;
        let line = if line.starts_with('{') {
            json = serde_json::from_str::<serde_json::Value>(line).unwrap_or_default();
            json["cidr"].as_str().unwrap_or("")
        } else {
            line
        };
        let token = line.split([' ', '\t', ';', '#', ',']).next().unwrap_or("");
        let Some(net) = parse_net(token) else { continue };
        let widest = if matches!(net, IpNet::V4(_)) { 6 } else { 12 };
        if net.prefix_len() >= widest && !touches_private(&net) {
            nets.insert(net);
        }
    }
    nets
}

pub fn collapse(nets: impl IntoIterator<Item = IpNet>) -> Vec<IpNet> {
    let (mut a, mut b): (Vec<Ipv4Net>, Vec<Ipv6Net>) = (vec![], vec![]);
    for n in nets {
        match n {
            IpNet::V4(n) => a.push(n),
            IpNet::V6(n) => b.push(n),
        }
    }
    let mut out: Vec<IpNet> = Ipv4Net::aggregate(&a).into_iter().map(IpNet::V4).collect();
    out.extend(Ipv6Net::aggregate(&b).into_iter().map(IpNet::V6));
    out
}

#[cfg(not(feature = "lab"))]
fn fetch(url: &str) -> Res<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(45)))
        .user_agent(format!("Rampart/{} (+{})", crate::VERSION, crate::WEBSITE))
        .build()
        .into();
    let mut r = agent.get(url).call().map_err(|e| Error(e.to_string()))?;
    let bytes = r.body_mut().with_config().limit(MAX_BYTES).read_to_vec().map_err(|e| Error(e.to_string()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
#[cfg(feature = "lab")]
fn fetch(_url: &str) -> Res<String> {
    let _ = (Duration::ZERO, MAX_BYTES);
    read("/tmp/rampart-lab-list").ok_or(Error("offline".into()))
}

pub fn title(key: &str) -> String {
    match SOURCES.iter().find(|s| s.key == key) {
        Some(s) => s.title.into(),
        None => format!("country {}", country_of(key).unwrap_or("?").to_uppercase()),
    }
}

/// Download one list. The previous copy stays if anything goes wrong.
pub fn update(key: &str) -> Res<usize> {
    let mut nets = HashSet::new();
    let mut error = None;
    for (n, url) in urls_for(key)?.iter().enumerate() {
        match fetch(url) {
            Ok(text) => nets.extend(parse(&text)),
            // some countries simply have no IPv6 file
            Err(_) if country_of(key).is_some() && n == 1 => {}
            Err(e) => error = Some(e.0),
        }
    }
    if nets.is_empty() && error.is_none() {
        error = Some("the list was empty".into());
    }
    if let Some(e) = error {
        return fail(format!("Could not download {}: {e}", title(key)));
    }
    let nets = collapse(nets);
    let text: String = nets.iter().map(|n| format!("{n}\n")).collect();
    write_atomic(file(key), &text, 0o600)?;
    Ok(nets.len())
}

fn file(key: &str) -> PathBuf {
    PathBuf::from(DIR).join(format!("{key}.txt"))
}

/// (entries, time of the last update)
pub fn info(key: &str) -> (usize, u64) {
    let at = std::fs::metadata(file(key)).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    match at {
        Some(t) => (read(file(key)).unwrap_or_default().lines().count(), t.as_secs()),
        None => (0, 0),
    }
}

pub fn stale(key: &str) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    now.saturating_sub(info(key).1) > 20 * 3600
}

pub fn load(keys: &[String]) -> Res<Vec<IpNet>> {
    let mut nets = HashSet::new();
    for k in keys {
        urls_for(k)?;
        nets.extend(parse(&read(file(k)).unwrap_or_default()));
    }
    Ok(nets.into_iter().collect())
}

pub fn forget(key: &str) -> Res<()> {
    urls_for(key)?;
    remove_file(file(key));
    Ok(())
}
