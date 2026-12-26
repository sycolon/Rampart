//! Reads profiles that were exported from Gufw.
use std::collections::HashMap;

use crate::common::*;
use crate::model::{Policies, Profile, Rule};
use crate::ufw;

pub fn load(text: &str) -> Res<Profile> {
    let mut sections: Vec<(String, HashMap<String, String>)> = vec![];
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])) {
        if let Some(name) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.into(), HashMap::new()));
        } else if let (Some((k, v)), Some(s)) = (l.split_once('='), sections.last_mut()) {
            s.1.insert(k.trim().into(), v.trim().into());
        }
    }
    let Some((_, basic)) = sections.iter().find(|s| s.0 == "fwBasic") else {
        return fail("This file is not a Rampart or Gufw profile");
    };
    let pol = |k: &str| basic.get(k).filter(|v| POLICIES.contains(&v.as_str())).cloned().unwrap_or("deny".into());
    let mut p = Profile { policies: Policies { incoming: pol("incoming"), outgoing: pol("outgoing"), fwd: pol("routed") }, ..Default::default() };
    for (_, s) in sections.iter().filter(|s| s.0 != "fwBasic") {
        let get = |k: &str| s.get(k).cloned().unwrap_or_default();
        let or = |v: String, d: &str| if v.is_empty() { d.to_string() } else { v };
        let mut proto = get("protocol");
        // ports may carry the protocol: 22/tcp
        let mut port = |k: &str| match get(k).split_once('/') {
            Some((port, pr)) => {
                proto = pr.into();
                port.to_string()
            }
            None => get(k),
        };
        let (from_port, to_port) = (port("from_port"), port("to_port"));
        let mut r = Rule {
            action: get("policy"), direction: or(get("direction"), "in"), proto: or(proto, "any"), iface: get("iface"),
            from_ip: get("from_ip"), to_ip: get("to_ip"), log: get("logging"), comment: get("description"), from_port, to_port,
            ..Default::default()
        };
        let routed = get("routed");
        if !routed.is_empty() {
            let card = std::mem::take(&mut r.iface);
            (r.iface, r.iface_out) = if r.direction == "in" { (card, routed) } else { (routed, card) };
            r.direction = "fwd".into();
        }
        p.rules.push(ufw::check_rule(&r)?);
    }
    Ok(p)
}
