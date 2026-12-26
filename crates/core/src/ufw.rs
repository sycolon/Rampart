//! Everything that concerns ufw.
//!
//! Rules are read straight from ufw's own files. That works while the firewall
//! is off and takes no time; ufw itself is only started to change something.
use std::collections::HashMap;
use std::fs;

use crate::common::*;
use crate::model::{Policies, Rule};

const UFW: &str = "/usr/sbin/ufw";
const DEFAULTS: &str = "/etc/default/ufw";
const CONF: &str = "/etc/ufw/ufw.conf";
const RULES4: &str = "/etc/ufw/user.rules";
const RULES6: &str = "/etc/ufw/user6.rules";
const RULE_FILES: [&str; 4] = [RULES4, RULES6, DEFAULTS, CONF];
pub const LEVELS: [&str; 5] = ["off", "low", "medium", "high", "full"];
pub const ACTIONS: [&str; 4] = ["allow", "deny", "reject", "limit"];
pub const PROTOS: [&str; 7] = ["any", "tcp", "udp", "ah", "esp", "gre", "igmp"];

// ---------------------------------------------------------------- reading

/// The value of KEY=value or KEY="value" in a settings file.
fn setting(text: &str, key: &str) -> Option<String> {
    text.lines().rev().find_map(|l| {
        let v = l.trim().strip_prefix(key)?.strip_prefix('=')?;
        Some(v.trim().trim_matches('"').to_string())
    })
}

/// ufw is on when its chains are loaded. This is the same test ufw makes.
pub fn is_active() -> bool {
    run_raw(&["/usr/sbin/iptables", "-w", "-n", "-L", "ufw-user-input"], None).is_ok_and(|r| r.0 == 0)
}

pub fn get_policies() -> Policies {
    let text = read(DEFAULTS).unwrap_or_default();
    let get = |k: &str| {
        match setting(&text, &format!("DEFAULT_{k}_POLICY")).as_deref() {
            Some("ACCEPT") => "allow",
            Some("REJECT") => "reject",
            _ => "deny",
        }
        .to_string()
    };
    Policies { incoming: get("INPUT"), outgoing: get("OUTPUT"), fwd: get("FORWARD") }
}

pub fn get_ipv6() -> bool {
    setting(&read(DEFAULTS).unwrap_or_default(), "IPV6").is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

pub fn get_loglevel() -> String {
    setting(&read(CONF).unwrap_or_default(), "LOGLEVEL").filter(|v| LEVELS.contains(&v.as_str())).unwrap_or("off".into())
}

/// The rules in the order the firewall checks them.
pub fn get_rules() -> Vec<Rule> {
    let mut text = read(RULES4).unwrap_or_default();
    if get_ipv6() {
        text.push('\n');
        text += &read(RULES6).unwrap_or_default();
    }
    parse_rules(&text)
}

pub fn parse_rules(text: &str) -> Vec<Rule> {
    let mut out: Vec<Rule> = Vec::new();
    for r in text.lines().filter_map(|l| l.strip_prefix("### tuple ###")).filter_map(parse_tuple) {
        // IPv4 and IPv6 twins, and the ports of one application, are one rule
        if !out.iter().any(|x| x.raw == r.raw) {
            out.push(r);
        }
    }
    out
}

fn unhex(s: &str) -> String {
    let bytes: Vec<u8> = (0..s.len() / 2).filter_map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// One line of ufw's rule files:
/// action proto dport dst sport src [dst-app src-app] direction[_card]
fn parse_tuple(line: &str) -> Option<Rule> {
    let (line, comment) = line.split_once(" comment=").unwrap_or((line, ""));
    let t: Vec<&str> = line.split_whitespace().collect();
    if !(6..=9).contains(&t.len()) {
        return None;
    }
    let mut r = Rule { comment: unhex(comment.trim()), ..Default::default() };
    let action = match t[0].strip_prefix("route:") {
        Some(a) => {
            r.direction = "fwd".into();
            a
        }
        None => t[0],
    };
    let (action, log) = action.split_once('_').unwrap_or((action, ""));
    if !ACTIONS.contains(&action) {
        return None;
    }
    r.action = action.into();
    r.log = log.into();
    let addr = |a: &str| if a == "0.0.0.0/0" || a == "::/0" || a == "any" { String::new() } else { a.to_string() };
    let port = |p: &str| if p == "any" { String::new() } else { p.to_string() };
    r.proto = t[1].into();
    (r.to_port, r.to_ip, r.from_port, r.from_ip) = (port(t[2]), addr(t[3]), port(t[4]), addr(t[5]));
    if t.len() >= 8 {
        let app = |a: &str| if a == "-" { String::new() } else { a.replace("%20", " ") };
        (r.app, r.from_app) = (app(t[6]), app(t[7]));
        // the ports come from the application
        r.proto = "any".into();
        if !r.app.is_empty() {
            r.to_port.clear();
        }
        if !r.from_app.is_empty() {
            r.from_port.clear();
        }
    }
    if t.len() == 7 || t.len() == 9 {
        for part in t[t.len() - 1].split('!') {
            let (dir, card) = part.split_once('_').unwrap_or((part, ""));
            if r.direction != "fwd" {
                r.direction = one_of(dir, &["in", "out"], "").ok()?;
                r.iface = card.into();
            } else if dir == "out" {
                r.iface_out = card.into();
            } else {
                r.iface = card.into();
            }
        }
    }
    r.raw = key(&r);
    Some(r)
}

fn key(r: &Rule) -> String {
    format!("{} {}", r.direction, shell_join(&spec(r, true)))
}

/// Ports of a ufw application profile as (ports, protocol).
fn app_ports(name: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for f in fs::read_dir("/etc/ufw/applications.d").into_iter().flatten().flatten() {
        let mut here = false;
        for l in read(f.path()).unwrap_or_default().lines() {
            let l = l.trim();
            if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                here = s == name;
            } else if let (true, Some(p)) = (here, l.strip_prefix("ports=")) {
                for part in p.split('|') {
                    let (ports, proto) = part.split_once('/').unwrap_or((part, "any"));
                    out.push((ports.into(), proto.into()));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- writing

/// Validate a rule that came from the window or from an imported file.
pub fn check_rule(d: &Rule) -> Res<Rule> {
    let mut r = Rule {
        action: one_of(&d.action, &ACTIONS, "Action")?,
        direction: one_of(&d.direction, &["in", "out", "fwd"], "Direction")?,
        proto: one_of(if d.proto.is_empty() { "any" } else { &d.proto }, &PROTOS, "Protocol")?,
        log: one_of(&d.log, &["", "log", "log-all"], "Logging")?,
        iface: check_iface(&d.iface)?,
        iface_out: String::new(),
        from_ip: check_net(&d.from_ip, "Source address")?,
        to_ip: check_net(&d.to_ip, "Destination address")?,
        from_port: check_ports(&d.from_port, "Source port")?,
        to_port: check_ports(&d.to_port, "Port")?,
        comment: check_text(&d.comment, 80, "Description")?,
        app: check_app(&d.app)?,
        from_app: check_app(&d.from_app)?,
        raw: String::new(),
    };
    if r.direction == "fwd" {
        r.iface_out = check_iface(&d.iface_out)?;
    }
    if !r.from_ip.is_empty() && !r.to_ip.is_empty() && is_v6(&r.from_ip) != is_v6(&r.to_ip) {
        return fail("Source and destination must both be IPv4 or both be IPv6");
    }
    let ports = format!("{}{}", r.from_port, r.to_port);
    if !ports.is_empty() && !["any", "tcp", "udp"].contains(&r.proto.as_str()) {
        return fail("Ports only work with TCP or UDP");
    }
    if ports.contains([',', ':']) && r.proto == "any" {
        return fail("Port lists and ranges need TCP or UDP. Use “TCP and UDP” to add one rule for each");
    }
    if r.action == "limit" && r.direction == "out" {
        return fail("Limit only makes sense for incoming traffic");
    }
    Ok(r)
}

fn check_app(v: &str) -> Res<String> {
    let v = check_text(v, 60, "Application")?;
    if v.is_empty()
        || (v.starts_with(|c: char| c.is_ascii_alphanumeric())
            && v.chars().all(|c| c.is_alphanumeric() || "_ .+-()".contains(c)))
    {
        return Ok(v);
    }
    fail("That application name can't be used")
}

/// 'both' becomes one rule for TCP and one for UDP when ports need it.
pub fn split(rule: &Rule) -> Vec<Rule> {
    if rule.proto != "both" {
        return vec![rule.clone()];
    }
    let with = |p: &str| Rule { proto: p.into(), ..rule.clone() };
    if format!("{}{}", rule.to_port, rule.from_port).contains([',', ':', '-']) {
        vec![with("tcp"), with("udp")]
    } else {
        vec![with("any")]
    }
}

/// ufw's arguments for a rule, after 'ufw' or 'ufw route'.
pub fn spec(r: &Rule, comment: bool) -> Vec<String> {
    let mut a: Vec<&str> = vec![&r.action];
    if r.direction == "fwd" {
        if !r.iface.is_empty() {
            a.extend(["in", "on", &r.iface]);
        }
        if !r.iface_out.is_empty() {
            a.extend(["out", "on", &r.iface_out]);
        }
    } else {
        a.push(&r.direction);
        if !r.iface.is_empty() {
            a.extend(["on", &r.iface]);
        }
    }
    if !r.log.is_empty() {
        a.push(&r.log);
    }
    if r.proto != "any" {
        a.extend(["proto", &r.proto]);
    }
    for (side, ip, port, app) in [("from", &r.from_ip, &r.from_port, &r.from_app), ("to", &r.to_ip, &r.to_port, &r.app)] {
        a.extend([side, if ip.is_empty() { "any" } else { ip }]);
        if !app.is_empty() {
            a.extend(["app", app]);
        } else if !port.is_empty() {
            a.extend(["port", port]);
        }
    }
    if comment && !r.comment.is_empty() {
        a.extend(["comment", &r.comment]);
    }
    a.into_iter().map(String::from).collect()
}

/// The command a person would type for this rule.
pub fn command(r: &Rule, first: bool) -> String {
    let mut s = String::from("sudo ufw ");
    if r.direction == "fwd" {
        s += "route ";
    }
    if first {
        s += "prepend ";
    }
    s + &shell_join(&spec(r, true))
}

pub fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)) {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn ufw_rule(verb: &[&str], r: &Rule, comment: bool) -> Res<String> {
    let mut a = vec![UFW];
    if verb.contains(&"delete") {
        a.push("--force");
    }
    if r.direction == "fwd" {
        a.push("route");
    }
    a.extend(verb);
    let s = spec(r, comment);
    a.extend(s.iter().map(String::as_str));
    run(&a)
}

pub type Files = HashMap<String, String>;

pub fn snapshot_files() -> Files {
    RULE_FILES.iter().filter_map(|p| Some((p.to_string(), read(p)?))).collect()
}

pub fn restore_files(files: &Files) -> Res<()> {
    for p in RULE_FILES {
        if let Some(text) = files.get(p) {
            write_atomic(p, text, if p == DEFAULTS || p == CONF { 0o644 } else { 0o640 })?;
        }
    }
    if setting(&read(CONF).unwrap_or_default(), "ENABLED").as_deref() == Some("yes") {
        let _ = run(&[UFW, "--force", "enable"]);
        let _ = run(&[UFW, "reload"]);
    } else {
        let _ = run(&[UFW, "disable"]);
    }
    Ok(())
}

/// Puts ufw's files back if anything inside fails.
pub fn transaction<T>(work: impl FnOnce() -> Res<T>) -> Res<T> {
    let saved = snapshot_files();
    let out = work();
    if out.is_err() {
        restore_files(&saved)?;
    }
    out
}

pub fn exists(rule: &Rule) -> bool {
    get_rules().iter().any(|r| r.direction == rule.direction && spec(r, false) == spec(rule, false))
}

/// Append a rule, or put it at a position in the visible list.
pub fn add_rule(rule: &Rule, index: Option<usize>) -> Res<()> {
    let current = get_rules();
    if exists(rule) {
        return fail("This rule already exists");
    }
    let verb = index.filter(|i| *i < current.len()).and_then(|i| position(rule, &current, i));
    match verb {
        Some(n) => ufw_rule(&["insert", &n.to_string()], rule, true)?,
        None => ufw_rule(&[], rule, true)?,
    };
    Ok(())
}

fn families(r: &Rule, ipv6: bool) -> (bool, bool) {
    let ip = if r.from_ip.is_empty() { &r.to_ip } else { &r.from_ip };
    if ip.is_empty() {
        (true, ipv6)
    } else {
        (!is_v6(ip), is_v6(ip))
    }
}

/// Translate a list position into the number ufw counts with: it numbers all
/// IPv4 rules first and all IPv6 rules after them. None means "at the end".
fn position(rule: &Rule, current: &[Rule], index: usize) -> Option<usize> {
    let on = get_ipv6();
    let fam: Vec<_> = current.iter().map(|r| families(r, on)).collect();
    let v4 = fam.iter().filter(|f| f.0).count();
    let v6 = fam.iter().filter(|f| f.1).count();
    if families(rule, on).0 {
        let before = fam[..index].iter().filter(|f| f.0).count();
        (before < v4).then_some(before + 1)
    } else {
        let before = fam[..index].iter().filter(|f| f.1).count();
        (before < v6).then_some(v4 + before + 1)
    }
}

pub fn delete_rule(raw: &str) -> Res<(usize, Rule)> {
    let rules = get_rules();
    let Some(i) = rules.iter().position(|r| r.raw == raw) else {
        return fail("That rule has changed or is already gone. The list has been refreshed");
    };
    ufw_rule(&["delete"], &rules[i], false)?;
    if get_rules().len() >= rules.len() {
        return fail("The firewall did not remove this rule");
    }
    Ok((i, rules[i].clone()))
}

pub fn replace_rule(raw: &str, new: &Rule) -> Res<()> {
    transaction(|| {
        let (i, _) = delete_rule(raw)?;
        add_rule(new, Some(i))
    })
}

pub fn move_rule(raw: &str, to: usize) -> Res<()> {
    transaction(|| {
        let (_, r) = delete_rule(raw)?;
        add_rule(&r, Some(to))?;
        let after = get_rules();
        let want = to.min(after.len().saturating_sub(1));
        if after.get(want).map(|x| &x.raw) != Some(&r.raw) {
            return fail("IPv4 and IPv6 rules are kept in separate groups, so this rule can't move past that one");
        }
        Ok(())
    })
}

pub fn set_policy(which: &str, value: &str) -> Res<()> {
    let word = match which {
        "in" => "incoming",
        "out" => "outgoing",
        "fwd" => "routed",
        _ => return fail("Unknown direction"),
    };
    run(&[UFW, "default", &one_of(value, &POLICIES, "Policy")?, word]).map(drop)
}

pub fn set_enabled(on: bool) -> Res<()> {
    run(&[UFW, "--force", if on { "enable" } else { "disable" }]).map(drop)
}

pub fn set_loglevel(level: &str) -> Res<()> {
    run(&[UFW, "logging", &one_of(level, &LEVELS, "Log level")?]).map(drop)
}

pub fn set_ipv6(on: bool) -> Res<()> {
    let line = format!("IPV6={}", if on { "yes" } else { "no" });
    let mut found = false;
    let mut text: Vec<String> = read(DEFAULTS)
        .unwrap_or_default()
        .lines()
        .map(|l| if l.starts_with("IPV6=") { found = true; line.clone() } else { l.into() })
        .collect();
    if !found {
        text.push(line);
    }
    write_atomic(DEFAULTS, &(text.join("\n") + "\n"), 0o644)?;
    if is_active() {
        run(&[UFW, "reload"])?;
    }
    Ok(())
}

/// Swap the whole rule set. Incoming is closed first so that nothing is open
/// in between, and any failure restores the previous state.
pub fn load(policies: &Policies, rules: &[Rule]) -> Res<()> {
    let rules = rules.iter().map(check_rule).collect::<Res<Vec<_>>>()?;
    transaction(|| {
        set_policy("in", "deny")?;
        for r in get_rules().iter().rev() {
            ufw_rule(&["delete"], r, false)?;
        }
        for r in &rules {
            ufw_rule(&[], r, true)?;
        }
        set_policy("out", &policies.outgoing)?;
        set_policy("fwd", &policies.fwd)?;
        set_policy("in", &policies.incoming)
    })
}

// ---------------------------------------------------------------- evaluating

fn port_in(spec: &str, port: u16) -> bool {
    spec.is_empty()
        || spec.split(',').any(|p| {
            let (lo, hi) = p.split_once(':').unwrap_or((p, p));
            matches!((lo.parse::<u16>(), hi.parse::<u16>()), (Ok(a), Ok(b)) if (a..=b).contains(&port))
        })
}

/// What happens to a new connection from the internet to this port:
/// open, limited, partial or blocked, and for partial, from where.
pub fn verdict(port: u16, proto: &str, v6: bool, rules: &[Rule], policy: &str, active: bool, ipv6_on: bool) -> (&'static str, Vec<String>) {
    if !active || (v6 && !ipv6_on) {
        return ("open", vec![]);
    }
    let mut partial = vec![];
    let mut decided = None;
    for r in rules.iter().filter(|r| r.direction == "in") {
        let ip = if r.from_ip.is_empty() { &r.to_ip } else { &r.from_ip };
        if !ip.is_empty() && is_v6(ip) != v6 {
            continue;
        }
        let hit = if r.app.is_empty() {
            (r.proto == "any" || r.proto == proto) && port_in(&r.to_port, port)
        } else {
            app_ports(&r.app).iter().any(|(s, p)| (p == "any" || p == proto) && port_in(s, port))
        };
        if !hit {
            continue;
        }
        let narrow = [&r.from_ip, &r.iface, &r.from_port, &r.to_ip, &r.from_app].iter().any(|s| !s.is_empty());
        let allows = r.action == "allow" || r.action == "limit";
        if allows && narrow {
            let from = [&r.from_ip, &r.iface, &r.to_ip].into_iter().find(|s| !s.is_empty());
            partial.push(from.cloned().unwrap_or("some sources".into()));
        } else if allows {
            return (if r.action == "limit" { "limited" } else { "open" }, vec![]);
        } else if !narrow {
            decided = Some("blocked");
            break;
        }
    }
    if decided.is_none() && policy == "allow" {
        ("open", vec![])
    } else if partial.is_empty() {
        ("blocked", vec![])
    } else {
        ("partial", partial)
    }
}
