use std::time::{SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use rampart_core::common::check_net;
use rampart_core::model::State;
use rampart_core::{lists, text};
use serde_json::json;

use super::page;
use crate::dialogs::{choose, prompt};
use crate::ui;
use crate::widgets::{button, group, row, row_with, Group, Switch};

pub struct Blocked {
    pub page: adw::PreferencesPage,
    bans: Group,
    manual: Group,
    trusted: Group,
    countries: Group,
    lists: Vec<Switch>,
    out: Switch,
    auto: Switch,
}

fn ask_ip(block: bool) {
    let (title, yes) = if block { ("Block an address", "Block") } else { ("Trust an address", "Trust") };
    prompt(title, "An IP address or network, for example 203.0.113.7 or 203.0.113.0/24.", yes, "", move |ip| match check_net(&ip, "Address") {
        Ok(n) if !n.is_empty() => {
            let (op, word) = if block { ("block_address", "blocked") } else { ("trust_address", "trusted") };
            ui().run(op, json!({"ip": ip}), &format!("{n} is {word}"));
        }
        Ok(_) => ui().toast("Enter an IP address or network"),
        Err(e) => ui().failed(&e.0),
    });
}

fn pick_country() {
    let s = ui().state();
    let have = |cc: &str| s.lists.iter().any(|l| lists::country_of(&l.key) == Some(cc));
    let items = ui().countries.iter().filter(|c| !have(c.0)).map(|c| (c.1.to_string(), c.0.to_uppercase(), c.0)).collect();
    choose("Block a country", "Search", items, |cc: &str| {
        ui().run("set_list", json!({"key": format!("country-{cc}"), "on": true}), "Country blocked");
    });
}

impl Blocked {
    pub fn new() -> Self {
        let bans = Group::new("Banned right now", "Addresses the Shield caught. Bans end by themselves.", None);
        let manual = Group::new("Blocked by you", "No traffic in either direction.", Some(button("Block address…", &[], || ask_ip(true)).upcast_ref()));
        let trusted = Group::new("Always trusted", "The Shield never touches these. Your rules still apply.",
                                 Some(button("Trust address…", &[], || ask_ip(false)).upcast_ref()));
        let threat = group("Threat lists", "Public lists of networks known for attacks.");
        threat.set_header_suffix(Some(&button("Update now", &[], || ui().run("update_lists", json!({}), "Lists updated"))));
        let lists: Vec<Switch> = lists::SOURCES.iter().map(|s| {
            let x = Switch::new(s.title, s.about, move |on| ui().run("set_list", json!({"key": s.key, "on": on}), ""));
            threat.add(&x.row);
            x
        }).collect();
        let countries = Group::new("Countries", "Blocks all addresses registered in a country. Websites hosted there stop working too.",
                                   Some(button("Block country…", &[], pick_country).upcast_ref()));
        let out = Switch::new("Also block connections to listed addresses", "Stops malware on this computer from calling home",
                              |on| ui().run("set_list_options", json!({"out": on}), ""));
        let auto = Switch::new("Update lists every day", "", |on| ui().run("set_list_options", json!({"auto": on}), ""));
        let o = group("", "");
        o.add(&out.row);
        o.add(&auto.row);
        Blocked { page: page(&[&bans.g, &manual.g, &trusted.g, &threat, &countries.g, &o]), bans, manual, trusted, countries, lists, out, auto }
    }

    pub fn update(&self, s: &State) {
        let or_none = |v: Vec<gtk::Widget>, word: &str| if v.is_empty() { vec![row(word, "").upcast()] } else { v };
        let bans: Vec<(String, String)> = s.bans.iter().map(|b| (b.ip.clone(), text::span(b.left))).collect();
        self.bans.fill_if(&bans, || or_none(bans.iter().map(|(ip, left)| {
            let (a, b) = (ip.clone(), ip.clone());
            row_with(ip, &format!("{left} left"), &[
                button("Block for good", &[], move || ui().run("block_address", json!({"ip": a}), &format!("{a} is blocked"))).upcast_ref(),
                button("Release", &[], move || ui().run("unban", json!({"ip": b}), &format!("{b} is released"))).upcast_ref(),
            ]).upcast()
        }).collect(), "Nobody"));
        for (g, items, op) in [(&self.manual, &s.shield.blocked, "block_address"), (&self.trusted, &s.shield.trusted, "trust_address")] {
            g.fill_if(items, || or_none(items.iter().map(|ip| {
                let i = ip.clone();
                row_with(ip, "", &[button("Remove", &["flat"], move || ui().run(op, json!({"ip": i, "on": false}), &format!("{i} removed"))).upcast_ref()]).upcast()
            }).collect(), "None"));
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        for (x, src) in self.lists.iter().zip(&lists::SOURCES) {
            let Some(l) = s.lists.iter().find(|l| l.key == src.key) else { continue };
            x.put(l.enabled);
            x.row.set_subtitle(&if l.enabled && l.count > 0 {
                format!("{}\n{} entries, updated {}", src.about, text::thousands(l.count as u64), text::ago(now.saturating_sub(l.updated) as f64))
            } else {
                src.about.into()
            });
        }
        let cs: Vec<(String, String, usize)> = s.lists.iter().filter_map(|l| {
            let cc = lists::country_of(&l.key)?;
            let name = ui().countries.iter().find(|c| c.0 == cc).map_or(l.title.as_str(), |c| c.1).to_string();
            Some((l.key.clone(), name, l.count))
        }).collect();
        self.countries.fill_if(&cs, || or_none(cs.iter().map(|(key, name, n)| {
            let k = key.clone();
            row_with(name, &format!("{} networks", text::thousands(*n as u64)), &[
                button("Remove", &["flat"], move || ui().run("set_list", json!({"key": k, "on": false}), "")).upcast_ref()]).upcast()
        }).collect(), "None"));
        self.out.put(s.lists_out);
        self.auto.put(s.lists_auto);
    }
}
