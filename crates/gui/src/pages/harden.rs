use std::cell::RefCell;

use adw::prelude::*;
use rampart_core::model::{Setting, State};
use serde_json::{json, Map, Value};

use super::page;
use crate::ui;
use crate::widgets::{button, group, row_with, Group, Switch};

pub struct Harden {
    pub page: adw::PreferencesPage,
    all: adw::PreferencesGroup,
    groups: [Group; 3],
    switches: RefCell<Vec<(String, Switch)>>,
    upd: adw::PreferencesGroup,
    updates: Switch,
}

fn todo(s: &State) -> Map<String, Value> {
    s.harden.iter().filter(|h| h.recommended && h.supported && !h.managed).map(|h| (h.id.clone(), json!(true))).collect()
}

impl Harden {
    pub fn new() -> Self {
        let all = group("", "");
        all.add(&row_with("Turn on all recommended settings", "Safe for everyday use. The old values are kept, so you can go back.", &[
            button("Turn on", &["suggested-action"], || ui().run("set_harden", json!({"changes": todo(&ui().state())}), "Recommended settings are on")).upcast_ref()]));
        let groups = [
            Group::new("Network", "", None),
            Group::new("Kernel", "Makes it harder for a malicious program to take over the system.", None),
            Group::new("SSH server", "Remote login to this computer.", None),
        ];
        let upd = group("Updates", "");
        let updates = Switch::new("Install security updates automatically", "Uses Ubuntu's own unattended-upgrades",
                                  |on| ui().run("set_updates", json!({"on": on}), ""));
        upd.add(&updates.row);
        Harden { page: page(&[&all, &groups[0].g, &groups[1].g, &groups[2].g, &upd]), all, groups, switches: Default::default(), upd, updates }
    }

    pub fn update(&self, s: &State) {
        let items: Vec<&Setting> = s.harden.iter().filter(|h| h.supported).chain(&s.ssh).collect();
        let key = |h: &Setting| format!("{}/{}", h.group, h.id);
        let names: Vec<String> = items.iter().map(|h| key(h)).collect();
        if self.switches.borrow().iter().map(|x| &x.0).ne(&names) {
            let new: Vec<(String, Switch)> = items.iter().map(|h| {
                let (id, ssh) = (h.id.clone(), h.group == "ssh");
                (key(h), Switch::new(&h.title, "", move |on| {
                    if ssh {
                        ui().run("set_ssh", json!({"key": id, "on": on}), "");
                    } else {
                        ui().run("set_harden", json!({"changes": {id.as_str(): on}}), "");
                    }
                }))
            }).collect();
            for (g, name) in self.groups.iter().zip(["net/", "kernel/", "ssh/"]) {
                g.fill(new.iter().filter(|x| x.0.starts_with(name)).map(|x| x.1.row.clone().upcast()).collect());
            }
            self.switches.replace(new);
        }
        for (h, (_, x)) in items.iter().zip(self.switches.borrow().iter()) {
            let already = h.ok && !h.managed;
            x.put(h.managed || h.ok);
            x.row.set_sensitive(!already);
            x.row.set_subtitle(&format!("{}{}", h.about, if already {
                "\nAlready set by your system"
            } else if h.managed && !h.ok {
                "\nTakes effect after a restart"
            } else {
                ""
            }));
        }
        self.groups[2].g.set_visible(!s.ssh.is_empty());
        self.all.set_visible(s.harden.iter().any(|h| h.recommended && h.supported && !h.ok));
        self.upd.set_visible(s.updates != "missing");
        self.updates.put(s.updates == "on");
    }
}
