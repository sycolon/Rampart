use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use rampart_core::model::{BackupInfo, State};
use rampart_core::text;
use serde_json::json;

use super::page;
use crate::dialogs::confirm;
use crate::ui;
use crate::widgets::{button, group, local_time, row, row_with, Choice, Group, Switch};

pub struct Settings {
    pub page: adw::PreferencesPage,
    v6: Switch,
    level: Rc<Choice>,
    tray: Switch,
    notify: Rc<Choice>,
    ask: Switch,
    backups: Group,
}

impl Settings {
    pub fn new() -> Self {
        let v6 = Switch::new("Filter IPv6", "Leave this on. Most networks use IPv6 alongside IPv4", |on| ui().run("set_ipv6", json!({"on": on}), ""));
        let level = Choice::new("Logging", "Low records blocked connections. High and Everything fill the disk quickly",
                                &[("off", "Off"), ("low", "Low"), ("medium", "Medium"), ("high", "High"), ("full", "Everything")],
                                |v| ui().run("set_loglevel", json!({"level": v}), ""));
        let g = group("Firewall", "");
        g.add(&v6.row);
        g.add(&level.row);

        let tray = Switch::new("Icon in the top bar", "Starts when you log in and shows whether you are protected. Also needed for notifications",
                               |on| ui().set_prefs(|p| p.tray = on));
        let notify = Choice::new("Notifications", "Ordinary ones are grouped, at most one a minute",
                                 &[("all", "Everything"), ("attacks", "Only attacks"), ("off", "None")],
                                 |v| ui().set_prefs(|p| p.notify = v.into()));
        let ask = Switch::new("Ask before deleting a rule", "", |on| ui().set_prefs(|p| p.confirm_delete = on));
        let a = group("App", "");
        a.add(&tray.row);
        a.add(&notify.row);
        a.add(&ask.row);
        let backups = Group::new("Backups", "Made automatically before larger changes.", None);
        let r = group("", "");
        r.add(&row_with("Remove all rules", "In the current profile. A backup is made first.", &[button("Remove…", &["destructive-action"], || {
            confirm("Remove all rules?", "The defaults for incoming and outgoing traffic stay as they are.", "Remove", true,
                    || ui().run("reset_rules", json!({}), "All rules removed"));
        }).upcast_ref()]));
        Settings { page: page(&[&g, &a, &backups.g, &r]), v6, level, tray, notify, ask, backups }
    }

    pub fn update(&self, s: &State) {
        self.v6.put(s.ipv6);
        self.level.put(&s.loglevel);
        let p = ui().prefs.borrow().clone();
        self.tray.put(p.tray);
        self.notify.put(&p.notify);
        self.notify.row.set_sensitive(p.tray);
        self.ask.put(p.confirm_delete);
    }

    pub fn show_backups(&self, bs: &[BackupInfo]) {
        self.backups.fill_if(bs, || {
            if bs.is_empty() {
                return vec![row("None yet", "").upcast()];
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            bs.iter().map(|b| {
                let id = b.id.clone();
                let detail = format!("{} ({}) · {} · {} rule{}", local_time(b.time as f64, "%d.%m.%Y %H:%M"), text::ago(now - b.time as f64), b.profile,
                                     b.rules, if b.rules == 1 { "" } else { "s" });
                row_with(&b.why, &detail, &[button("Restore…", &[], move || {
                    let id = id.clone();
                    confirm("Go back to this backup?",
                            "Rules, profiles, Shield settings and lists return to how they were. Today's state is backed up first.", "Restore", false,
                            move || ui().run("restore_backup", json!({"id": id}), "Backup restored"));
                }).upcast_ref()]).upcast()
            }).collect()
        });
    }
}
