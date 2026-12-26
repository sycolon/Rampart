use adw::prelude::*;
use gtk::glib::SignalHandlerId;
use rampart_core::model::State;
use rampart_core::shield;
use serde_json::{json, Value};

use super::page;
use crate::ui;
use crate::widgets::{group, Number, Switch};

const ABOUT: &str = "Filters packets before your rules see them. Also covers ports opened by Docker";

pub struct ShieldPage {
    pub page: adw::PreferencesPage,
    switches: Vec<(&'static str, Switch)>,
    numbers: Vec<(&'static str, Number)>,
    folds: Vec<(&'static str, adw::ExpanderRow, SignalHandlerId)>,
    ports: adw::EntryRow,
    rest: Vec<adw::PreferencesGroup>,
}

fn set(key: &str, value: impl Into<Value>) {
    ui().run("set_shield", json!({"changes": {key: value.into()}}), "");
}

fn save_ports(e: &adw::EntryRow) {
    let ports: Result<Vec<u16>, _> = e.text().split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::parse).collect();
    match ports {
        Ok(p) if !p.contains(&0) => set("brute_ports", p),
        _ => ui().toast("Use port numbers such as 22, 3389"),
    }
}

impl ShieldPage {
    pub fn new() -> Self {
        let (mut switches, mut numbers, mut folds) = (vec![], vec![], vec![]);
        let mut switch = |g: &adw::PreferencesGroup, key: &'static str, title: &str, sub: &str| {
            let s = Switch::new(title, sub, move |on| set(key, on));
            g.add(&s.row);
            switches.push((key, s));
        };
        let mut fold = |g: &adw::PreferencesGroup, key: &'static str, title: &str, sub: &str, nums: &[(&'static str, &str, &str, f64)]| {
            let e = adw::ExpanderRow::builder().title(title).subtitle(sub).show_enable_switch(true).build();
            for (k, t, s, step) in nums {
                let k = *k;
                let n = Number::new(t, s, shield::limits(k), *step, move |v| set(k, v));
                e.add_row(&n.row);
                numbers.push((k, n));
            }
            let id = e.connect_enable_expansion_notify(move |e| set(key, e.enables_expansion()));
            g.add(&e);
            folds.push((key, e.clone(), id));
            e
        };
        let top = group("", "");
        switch(&top, "enabled", "Shield", ABOUT);
        let stop = group("Stop attackers", "");
        fold(&stop, "scan_guard", "Port scans", "Bans addresses that try many different ports", &[
            ("scan_ports", "Different ports per minute", "More than this counts as a scan", 1.0), ("scan_ban", "Ban for minutes", "", 10.0)]);
        let brute = fold(&stop, "brute_guard", "Password guessing", "Bans addresses that connect to a login again and again", &[
            ("brute_tries", "Connections per minute", "More than this leads to a ban", 1.0), ("brute_ban", "Ban for minutes", "", 10.0)]);
        let ports = adw::EntryRow::builder().title("Guarded ports, separated by commas").show_apply_button(true).build();
        ports.connect_apply(save_ports);
        brute.add_row(&ports);
        fold(&stop, "syn_guard", "Connection floods", "Slows down addresses that open connections at machine speed", &[
            ("syn_rate", "New connections per second", "From one address", 5.0)]);
        fold(&stop, "conn_limit", "Too many open connections", "Stops one address from using up all connections of a server", &[
            ("conn_max", "Connections per address", "", 10.0)]);
        switch(&stop, "bad_packets", "Malformed packets", "Drops impossible packets that scanners use to identify your system");
        switch(&stop, "trust_lan", "Never ban devices in my local network", "Turn this off in networks you share with strangers");
        let hide = group("Be harder to find", "");
        switch(&hide, "block_ping", "Don't answer pings", "Pings from this computer still work");
        switch(&hide, "block_discovery", "Ignore device discovery",
               "Blocks mDNS, SSDP and LLMNR. Printers, casting and .local names stop being found automatically");
        let out = group("Watch what leaves", "");
        switch(&out, "block_smb_out", "Keep Windows file sharing at home", "Blocks SMB to the internet, a common way to steal login data");
        switch(&out, "block_smtp_out", "No direct mail delivery", "Blocks port 25, which malware uses to send spam. Mail programs use other ports");
        let log = group("", "");
        switch(&log, "log", "Record what the Shield stops", "Needed for notifications. Shown under Activity");
        ShieldPage { page: page(&[&top, &stop, &hide, &out, &log]), switches, numbers, folds, ports, rest: vec![stop, hide, out, log] }
    }

    pub fn update(&self, s: &State) {
        let v = serde_json::to_value(&s.shield).unwrap_or_default();
        for (k, x) in &self.switches {
            x.put(v[*k] == true);
        }
        for (k, x) in &self.numbers {
            x.put(v[*k].as_u64().unwrap_or(0) as u32);
        }
        for (k, e, id) in &self.folds {
            let on = v[*k] == true;
            if e.enables_expansion() != on {
                e.block_signal(id);
                e.set_enable_expansion(on);
                e.unblock_signal(id);
            }
        }
        let ports = s.shield.brute_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        if self.ports.text() != ports && self.ports.focus_child().is_none() {
            self.ports.set_text(&ports);
        }
        for g in &self.rest {
            g.set_sensitive(s.shield.enabled);
        }
        self.switches[0].1.row.set_subtitle(if s.shield.enabled && !s.active { "The Shield starts as soon as the firewall is on" } else { ABOUT });
    }
}
