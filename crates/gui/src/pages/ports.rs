use adw::prelude::*;
use rampart_core::model::{Listener, Rule, State};
use rampart_core::text::service_name;

use super::page;
use crate::widgets::{button, row, row_with, tag, Group};

pub struct Ports {
    pub page: adw::PreferencesPage,
    out: Group,
    local: Group,
}

fn name(e: &Listener) -> String {
    let service = service_name(&e.port.to_string());
    if !e.name.is_empty() {
        e.name.clone()
    } else if !service.is_empty() {
        service.into()
    } else {
        "Unknown program".into()
    }
}

fn detail(e: &Listener) -> String {
    let service = service_name(&e.port.to_string());
    let mut b = vec![format!("Port {} {}", e.port, e.proto.to_uppercase())];
    if !service.is_empty() && service != e.name {
        b.push(service.into());
    }
    if !e.path.is_empty() {
        b.push(e.path.clone());
    }
    if !e.sources.is_empty() {
        let mut s = e.sources.clone();
        s.dedup();
        b.push(format!("allowed from {}", s.join(", ")));
    }
    if e.docker {
        b.push("Docker bypasses firewall rules".into());
    }
    b.join(" · ")
}

impl Ports {
    pub fn new() -> Self {
        let out = Group::new("Waiting for connections", "Programs that other devices could talk to, and whether the firewall lets them.", None);
        let local = Group::new("Only for this computer", "These can't be reached from the network.", None);
        Ports { page: page(&[&out.g, &local.g]), out, local }
    }

    pub fn update(&self, s: &State) {
        let (local, out): (Vec<_>, Vec<_>) = s.listening.iter().partition(|e| e.local);
        self.out.fill_if(&out, || {
            if out.is_empty() {
                return vec![row("Nothing is waiting", "No program accepts connections from outside.").upcast()];
            }
            out.iter().map(|e| Self::row(e)).collect()
        });
        self.local.fill_if(&local, || local.iter().map(|e| row(&name(e), &detail(e)).upcast()).collect());
        self.local.g.set_visible(!local.is_empty());
    }

    fn row(e: &Listener) -> gtk::Widget {
        let (label, kind) = match e.state.as_str() {
            "open" => ("Reachable", if e.risk.is_empty() { "warn" } else { "bad" }),
            "limited" => ("Limited", "warn"),
            "partial" => ("Some sources", "warn"),
            _ => ("Blocked", "good"),
        };
        let rule = Rule {
            action: if e.state == "open" { "deny" } else { "allow" }.into(), proto: e.proto.clone(), to_port: e.port.to_string(),
            comment: e.name.clone(), ..Default::default()
        };
        row_with(&name(e), &detail(e), &[tag(label, kind).upcast_ref(),
                 button("Rule…", &[], move || super::rules::new_rule(Some(rule.clone()))).upcast_ref()]).upcast()
    }
}
