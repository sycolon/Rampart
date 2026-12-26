//! The protection check: looks at the whole system and says what to improve.
use serde_json::{json, Value};

use crate::model::{Audit, Check, Fix, State};

struct Checks(Vec<Check>);
impl Checks {
    /// `good` and `bad` are (title, detail).
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, id: &str, weight: u32, ok: bool, good: (&str, &str), bad: (&str, &str), fix: Option<(&str, Value)>, page: Option<&str>, partial: f64) {
        let (title, detail) = if ok { good } else { bad };
        self.0.push(Check {
            id: id.into(), weight, ok, title: title.into(), detail: detail.into(),
            fix: fix.filter(|_| !ok).map(|(op, args)| Fix { op: op.into(), args }),
            page: page.map(Into::into),
            score: if ok { 1.0 } else { partial },
        });
    }
}

pub fn audit(s: &State) -> Audit {
    let mut c = Checks(vec![]);
    let sh = &s.shield;
    c.add("fw", 25, s.active, ("Firewall is on", "Unwanted connections are filtered."),
          ("Firewall is off", "Every open port on this computer can be reached from your network."),
          Some(("set_enabled", json!({"on": true}))), None, 0.0);
    c.add("in", 15, s.policies.incoming != "allow",
          ("Incoming connections are blocked by default", "Only what your rules allow gets in."),
          ("Incoming connections are allowed by default", "Anything without a rule gets in. It should be the other way round."),
          Some(("set_policy", json!({"which": "in", "value": "deny"}))), None, 0.0);
    let wide = s.rules.iter().any(|r| {
        r.direction == "in" && r.action == "allow"
            && [&r.from_ip, &r.to_port, &r.app, &r.iface, &r.to_ip, &r.from_port, &r.from_app].iter().all(|x| x.is_empty())
            && ["any", "tcp", "udp"].contains(&r.proto.as_str())
    });
    c.add("wide", 10, !wide, ("No rule lets everything in", "Each allow rule is limited to a port or a source."),
          ("A rule lets everything in", "One allow rule has no port and no source, so it switches your protection off."),
          None, Some("rules"), 0.0);
    c.add("shield", 10, s.shield_live, ("Shield is on", "Port scans, password guessing and malformed packets are stopped."),
          ("Shield is off", "The Shield bans port scanners and password guessers automatically."),
          Some(("set_shield", json!({"changes": {"enabled": true}}))), Some("shield"), 0.0);
    c.add("v6", 8, s.ipv6, ("IPv6 is filtered too", "Rules apply to both kinds of internet address."),
          ("IPv6 is not filtered", "The firewall only looks at IPv4. Connections over IPv6 pass unchecked."),
          Some(("set_ipv6", json!({"on": true}))), None, 0.0);

    let open = |st: &str| st == "open" || st == "limited";
    let ssh: Vec<_> = s.listening.iter().filter(|e| e.ssh && open(&e.state)).collect();
    if !ssh.is_empty() {
        let guarded = s.shield_live && sh.brute_guard && ssh.iter().all(|e| sh.brute_ports.contains(&e.port));
        let mut ports: Vec<u16> = sh.brute_ports.iter().copied().chain(ssh.iter().map(|e| e.port)).collect();
        ports.sort_unstable();
        ports.dedup();
        c.add("ssh", 10, guarded || ssh.iter().all(|e| e.state == "limited"),
              ("SSH is guarded against password guessing", "Repeated logins from one address are cut off."),
              ("SSH can be attacked by password guessing", "SSH is reachable and nothing limits how often someone can try."),
              Some(("set_shield", json!({"changes": {"enabled": true, "brute_guard": true, "brute_ports": ports}}))), Some("shield"), 0.0);
    }
    let mut risky: Vec<String> = s.listening.iter().filter(|e| !e.risk.is_empty() && open(&e.state)).map(|e| format!("{} (port {})", e.risk, e.port)).collect();
    risky.sort();
    risky.dedup();
    c.add("risky", 10, risky.is_empty(),
          ("No sensitive service is exposed", "Databases, file sharing and remote desktops are not reachable from outside."),
          ("A sensitive service is exposed", &format!("{}.", risky.join(", "))), None, Some("ports"), 0.0);
    let mut docker: Vec<u16> = s.listening.iter().filter(|e| e.docker && !e.local).map(|e| e.port).collect();
    if !docker.is_empty() {
        docker.sort_unstable();
        docker.dedup();
        let ports = docker.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        c.add("docker", 5, false, ("", ""), ("Docker opens ports past the firewall", &format!(
            "Port {ports}. Firewall rules don't apply to them; the Shield does. To close them, publish the port as \
             127.0.0.1:PORT in Docker.")), None, Some("ports"), 0.5);
    }
    for (group, weight, good, bad) in [("net", 7, "Network settings are hardened", "Network settings can be stronger"),
                                       ("kernel", 5, "Kernel settings are hardened", "Kernel settings can be stronger")] {
        let items: Vec<_> = s.harden.iter().filter(|h| h.group == group && h.recommended && h.supported).collect();
        let todo: Vec<_> = items.iter().filter(|h| !h.ok).collect();
        let done = items.len() - todo.len();
        let detail = format!("{done} of {} recommended settings are in place.", items.len());
        let changes: serde_json::Map<String, Value> = todo.iter().map(|h| (h.id.clone(), json!(true))).collect();
        c.add(group, weight, todo.is_empty(), (good, &detail), (bad, &detail),
              Some(("set_harden", json!({"changes": changes}))), Some("harden"), done as f64 / items.len().max(1) as f64);
    }
    c.add("lists", 5, s.shield_live && s.lists.iter().any(|l| l.enabled && l.count > 0),
          ("Known attackers are blocked", "Public threat lists are in use."),
          ("Known attackers are not blocked", "A threat list blocks networks that are known to belong to criminals."),
          Some(("set_list", json!({"key": "spamhaus", "on": true}))), Some("blocked"), 0.0);
    if s.updates != "missing" {
        c.add("updates", 5, s.updates == "on",
              ("Security updates install automatically", "Known holes are closed without you having to think of it."),
              ("Security updates are not automatic", "Most break-ins use holes that an update has already closed."),
              Some(("set_updates", json!({"on": true}))), Some("harden"), 0.0);
    }
    c.add("log", 3, s.loglevel != "off", ("Blocked traffic is recorded", "You can see who tried to connect."),
          ("Nothing is recorded", "Without a log you can't see who tried to connect, and there are no notifications."),
          Some(("set_loglevel", json!({"level": "low"}))), Some("activity"), 0.0);

    let total: u32 = c.0.iter().map(|x| x.weight).sum();
    let got: f64 = c.0.iter().map(|x| x.weight as f64 * x.score).sum();
    let mut score = (100.0 * got / total as f64).round() as u32;
    if !s.active {
        score = score.min(35);
    }
    Audit { score, checks: c.0 }
}
