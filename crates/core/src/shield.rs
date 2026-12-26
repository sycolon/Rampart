//! The Shield: a separate nftables table that filters packets before ufw does.
//!
//! It never edits ufw's files. The table sits in the prerouting hook, so it
//! also covers ports that Docker publishes around ufw. Automatic bans only
//! drop connections the other side starts: a forged packet can't cut off your
//! own outgoing connections to, say, your DNS server.
use indexmap::IndexMap;
use ipnet::IpNet;
use serde_json::Value;

use crate::common::*;
use crate::lists;
use crate::model::{Ban, Shield};

pub const NFT: &str = "/usr/sbin/nft";
pub const FILE: &str = "/etc/rampart/shield.nft";
const COUNTERS: [&str; 11] = ["scan", "brute", "banned", "lists", "manual", "bad", "flood", "conn", "ping", "discovery", "out"];
const LAN4: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16";
const LAN6: &str = "fe80::/10, fc00::/7";

/// Allowed range of each number.
pub fn limits(key: &str) -> (u32, u32) {
    match key {
        "scan_ports" => (3, 100),
        "scan_ban" | "brute_ban" => (1, 10080),
        "brute_tries" => (2, 60),
        "syn_rate" => (5, 1000),
        _ => (5, 5000), // conn_max
    }
}

/// Validate settings and bring lists into a clean form.
pub fn check(mut c: Shield) -> Res<Shield> {
    for (k, v) in [("scan_ports", c.scan_ports), ("scan_ban", c.scan_ban), ("brute_tries", c.brute_tries),
                   ("brute_ban", c.brute_ban), ("syn_rate", c.syn_rate), ("conn_max", c.conn_max)] {
        let (lo, hi) = limits(k);
        if !(lo..=hi).contains(&v) {
            return fail(format!("{k} must be a whole number from {lo} to {hi}"));
        }
    }
    c.brute_ports.sort_unstable();
    c.brute_ports.dedup();
    if c.brute_ports.len() > 30 || c.brute_ports.first() == Some(&0) {
        return fail("At most 30 ports from 1 to 65535 can be guarded");
    }
    for list in [&mut c.trusted, &mut c.blocked] {
        if list.len() > 5000 {
            return fail("That list is too long");
        }
        let mut nets: Vec<String> = vec![];
        for n in list.iter() {
            let n = check_net(n, "Address")?;
            if n.is_empty() {
                return fail("“Everything” can't be on this list");
            }
            if !nets.contains(&n) {
                nets.push(n);
            }
        }
        *list = nets;
    }
    Ok(c)
}

/// Lay changed keys over the current settings; unknown keys are ignored.
pub fn merge(current: &Shield, changes: &Value) -> Res<Shield> {
    let mut v = serde_json::to_value(current).map_err(|e| Error(e.to_string()))?;
    let (Some(all), Some(new)) = (v.as_object_mut(), changes.as_object()) else {
        return fail("Those are not Shield settings");
    };
    for (k, x) in new {
        if let Some(slot) = all.get_mut(k) {
            *slot = x.clone();
        }
    }
    check(serde_json::from_value(v).map_err(|_| Error("Those are not Shield settings".into()))?)
}

fn set(name: &str, kind: &str, flags: &str, extra: &str, elements: &[String]) -> String {
    let mut s = format!("  set {name} {{\n    type {kind}\n    flags {flags}\n{extra}");
    if !elements.is_empty() {
        s += &format!("    elements = {{ {} }}\n", elements.join(",\n      "));
    }
    s + "  }\n"
}

pub type Counts = IndexMap<String, (u64, u64)>;

/// The complete nft script for these settings.
pub fn build(c: &Shield, blocklist: &[IpNet], block_out: bool, bans: &[Ban], counts: &Counts) -> String {
    let log = |tag: &str| format!("limit rate 10/minute burst 10 packets log prefix \"[RAMPART {tag}] \"");
    // a ban is logged once: later packets are dropped before they get this far
    let ban_log = |tag: &str| if c.log { format!("log prefix \"[RAMPART {tag}] \" ") } else { String::new() };
    let mut o = String::from("#!/usr/sbin/nft -f\n# Written by Rampart. Changes made here are overwritten.\n\
                              table inet rampart { }\ndelete table inet rampart\n\ntable inet rampart {\n");
    for n in COUNTERS {
        let (p, b) = counts.get(n).copied().unwrap_or_default();
        o += &format!("  counter c_{n} {{ packets {p} bytes {b} }}\n");
    }
    let nets = |v: &[String]| lists::collapse(v.iter().filter_map(|n| parse_net(n)));
    let (trusted, manual, listed) = (nets(&c.trusted), nets(&c.blocked), lists::collapse(blocklist.iter().copied()));
    let fams = [(4, "ip", "ipv4_addr"), (6, "ip6", "ipv6_addr")];
    for (f, _, kind) in fams {
        let pick = |v: &[IpNet]| -> Vec<String> {
            v.iter().filter(|n| matches!(n, IpNet::V6(_)) == (f == 6)).map(|n| n.to_string()).collect()
        };
        let pair = format!("{kind} . inet_service");
        let big = "    size 65535\n";
        o += &set(&format!("trusted{f}"), kind, "interval", "", &pick(&trusted));
        o += &set(&format!("manual{f}"), kind, "interval", "", &pick(&manual));
        o += &set(&format!("lists{f}"), kind, "interval", "", &pick(&listed));
        let kept: Vec<String> = bans.iter().filter(|b| is_v6(&b.ip) == (f == 6)).map(|b| format!("{} timeout {}s", b.ip, b.left)).collect();
        o += &set(&format!("banned{f}"), kind, "dynamic, timeout", big, &kept);
        o += &set(&format!("pairs{f}"), &pair, "dynamic, timeout", &format!("    timeout 1m\n{big}"), &[]);
        o += &set(&format!("scan{f}"), kind, "dynamic, timeout", &format!("    timeout 2m\n{big}"), &[]);
        o += &set(&format!("brute{f}"), &pair, "dynamic, timeout", &format!("    timeout 2m\n{big}"), &[]);
        o += &set(&format!("syn{f}"), kind, "dynamic, timeout", &format!("    timeout 10s\n{big}"), &[]);
        o += &set(&format!("conn{f}"), kind, "dynamic", big, &[]);
    }

    // --- the first packet of a new incoming TCP connection
    let mut g: Vec<String> = vec![];
    if c.conn_limit {
        for (f, a, _) in fams {
            g.push(format!("add @conn{f} {{ {a} saddr ct count over {} }} counter name c_conn drop", c.conn_max));
        }
    }
    if c.trust_lan {
        g.push(format!("ip saddr {{ {LAN4} }} return"));
        g.push(format!("ip6 saddr {{ {LAN6} }} return"));
    }
    if c.syn_guard {
        for (f, a, _) in fams {
            g.push(format!("update @syn{f} {{ {a} saddr limit rate over {}/second burst {} packets }} counter name c_flood drop",
                           c.syn_rate, c.syn_rate * 2));
        }
    }
    if c.brute_guard && !c.brute_ports.is_empty() {
        let ports = c.brute_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        for (f, a, _) in fams {
            g.push(format!("tcp dport {{ {ports} }} update @brute{f} {{ {a} saddr . tcp dport limit rate over {t}/minute burst {t} packets }} \
                            add @banned{f} {{ {a} saddr timeout {}m }} counter name c_brute {}drop",
                           c.brute_ban, ban_log("BRUTE"), t = c.brute_tries));
        }
    }
    if c.scan_guard {
        // A pair seen in the last minute is an ordinary retry. What remains
        // counts how many *different* ports one address knocks on.
        for (f, a, _) in fams {
            g.push(format!("{a} saddr . tcp dport @pairs{f} return"));
        }
        for (f, a, _) in fams {
            g.push(format!("add @pairs{f} {{ {a} saddr . tcp dport }}"));
            g.push(format!("update @scan{f} {{ {a} saddr limit rate over {n}/minute burst {n} packets }} \
                            add @banned{f} {{ {a} saddr timeout {}m }} counter name c_scan {}drop",
                           c.scan_ban, ban_log("SCAN"), n = c.scan_ports));
        }
    }
    let chain = |name: &str, head: &str, rules: &[String]| {
        format!("  chain {name} {{\n{head}{}  }}\n", rules.iter().map(|r| format!("    {r}\n")).collect::<String>())
    };
    o += &chain("guard", "", &g);

    // --- everything that arrives
    let mut i: Vec<String> = ["iif \"lo\" accept", "ip saddr @trusted4 accept", "ip6 saddr @trusted6 accept"].map(String::from).into();
    for (f, a, _) in fams {
        i.push(format!("{a} saddr @manual{f} counter name c_manual drop"));
        i.push(format!("{a} saddr @lists{f} jump listed"));
        i.push(format!("{a} saddr @banned{f} ct direction original counter name c_banned drop"));
    }
    i.push("ct state established,related accept".into());
    if c.bad_packets {
        for m in ["ip saddr 127.0.0.0/8", "ip6 saddr ::1", "tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0",
                  "tcp flags & (fin|psh|urg) == fin|psh|urg", "tcp flags & (fin|syn) == fin|syn",
                  "tcp flags & (syn|rst) == syn|rst", "tcp flags & (fin|rst) == fin|rst",
                  "tcp flags & (fin|ack) == fin", "tcp flags syn tcp option maxseg size 1-500"] {
            i.push(format!("{m} counter name c_bad drop"));
        }
    }
    if c.block_ping {
        i.push("icmp type echo-request counter name c_ping drop".into());
        i.push("icmpv6 type echo-request counter name c_ping drop".into());
    }
    if c.block_discovery {
        i.push("udp dport { 1900, 3702, 5353, 5355 } counter name c_discovery drop".into());
    }
    i.push("fib daddr type local tcp flags & (fin|syn|rst|ack) == syn ct state new jump guard".into());
    let logged = |tag: &str, end: &str| -> Vec<String> {
        c.log.then(|| log(tag)).into_iter().chain([end.to_string()]).collect()
    };
    o += &chain("listed", "", &logged("LIST", "counter name c_lists drop"));
    o += &chain("incoming", "    type filter hook prerouting priority mangle; policy accept;\n", &i);

    // --- everything this computer sends
    let mut u: Vec<String> = ["oif \"lo\" accept", "ip daddr @trusted4 accept", "ip6 daddr @trusted6 accept"].map(String::from).into();
    for (f, a, _) in fams {
        u.push(format!("{a} daddr @manual{f} jump refused"));
        if block_out {
            u.push(format!("{a} daddr @lists{f} jump refused"));
        }
    }
    let public = [format!("ip daddr != {{ {LAN4}, 100.64.0.0/10, 224.0.0.0/4 }}"),
                  format!("meta nfproto ipv6 ip6 daddr != {{ {LAN6}, ff00::/8 }}")];
    for p in &public {
        if c.block_smb_out {
            u.push(format!("{p} meta l4proto {{ tcp, udp }} th dport {{ 137, 138, 139, 445 }} jump refused"));
        }
        if c.block_smtp_out {
            u.push(format!("{p} tcp dport 25 jump refused"));
        }
    }
    o += &chain("refused", "", &logged("OUT", "counter name c_out reject with icmpx type admin-prohibited"));
    o += &chain("outgoing", "    type filter hook output priority filter - 10; policy accept;\n", &u);
    o + "}\n"
}

// ---------------------------------------------------------------- live state

fn json(args: &[&str]) -> Vec<Value> {
    let mut cmd = vec![NFT, "-j"];
    cmd.extend(args);
    match run_raw(&cmd, None) {
        Ok((0, out, _)) => match serde_json::from_str::<Value>(&out) {
            Ok(mut v) => v["nftables"].as_array_mut().map(std::mem::take).unwrap_or_default(),
            Err(_) => vec![],
        },
        _ => vec![],
    }
}

/// (Shield loaded, lockdown on)
pub fn tables() -> (bool, bool) {
    let t = json(&["list", "tables", "inet"]);
    let has = |n: &str| t.iter().any(|x| x["table"]["name"] == n);
    (has("rampart"), has("rampart_lockdown"))
}

pub fn get_counts() -> Counts {
    json(&["list", "counters", "table", "inet", "rampart"])
        .iter()
        .filter_map(|x| {
            let c = x.get("counter")?;
            Some((c["name"].as_str()?.strip_prefix("c_")?.to_string(), (c["packets"].as_u64()?, c["bytes"].as_u64()?)))
        })
        .collect()
}

pub fn get_bans() -> Vec<Ban> {
    let mut bans = vec![];
    for f in ["banned4", "banned6"] {
        for x in json(&["list", "set", "inet", "rampart", f]) {
            for e in x["set"]["elem"].as_array().into_iter().flatten() {
                let e = &e["elem"];
                if let (Some(ip), Some(left @ 1..)) = (e["val"].as_str(), e["expires"].as_u64()) {
                    bans.push(Ban { ip: ip.into(), left });
                }
            }
        }
    }
    bans.sort_by_key(|b| std::cmp::Reverse(b.left));
    bans
}

pub fn unban(ip: &str) -> Res<()> {
    let ip = check_net(ip, "Address")?;
    if ip.is_empty() || ip.contains('/') {
        return fail("That is not a single address");
    }
    let set = if is_v6(&ip) { "banned6" } else { "banned4" };
    run(&[NFT, "delete", "element", "inet", "rampart", set, "{", &ip, "}"]).map(drop)
}

/// Load the Shield in one atomic step, keeping current bans and counts.
pub fn apply(c: &Shield, blocklist: &[IpNet], block_out: bool) -> Res<()> {
    let live = build(c, blocklist, block_out, &get_bans(), &get_counts());
    run_in(&[NFT, "-f", "-"], Some(&live))?;
    write_atomic(FILE, &build(c, blocklist, block_out, &[], &Counts::new()), 0o600)
}

pub fn remove() -> Res<()> {
    if tables().0 {
        run(&[NFT, "delete", "table", "inet", "rampart"])?;
    }
    remove_file(FILE);
    Ok(())
}

// ---------------------------------------------------------------- lockdown

const LOCK: &str = r#"table inet rampart_lockdown {
  chain i { type filter hook input priority -300; policy drop; iif "lo" accept; }
  chain f { type filter hook forward priority -300; policy drop; }
  chain o { type filter hook output priority -300; policy drop; oif "lo" accept; }
}
"#;

/// Cut every network connection. Not saved: a restart always clears it.
pub fn set_lockdown(on: bool) -> Res<()> {
    match (on, tables().1) {
        (true, false) => run_in(&[NFT, "-f", "-"], Some(LOCK)).map(drop),
        (false, true) => run(&[NFT, "delete", "table", "inet", "rampart_lockdown"]).map(drop),
        _ => Ok(()),
    }
}
