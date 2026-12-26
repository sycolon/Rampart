//! The pages of the window. Each builds its widgets once and is then updated.
mod activity;
mod blocked;
mod harden;
mod overview;
mod ports;
mod profiles;
pub mod rules;
mod settings;
mod shield;

use adw::prelude::*;
use rampart_core::model::{Activity, State};

pub struct Pages {
    overview: overview::Overview,
    rules: rules::Rules,
    ports: ports::Ports,
    shield: shield::ShieldPage,
    blocked: blocked::Blocked,
    harden: harden::Harden,
    activity: activity::ActivityPage,
    profiles: profiles::Profiles,
    pub settings: settings::Settings,
}

/// (name, title) in the order of the sidebar.
pub const NAV: [(&str, &str); 9] = [
    ("overview", "Overview"), ("rules", "Rules"), ("ports", "Open ports"), ("shield", "Shield"), ("blocked", "Blocked addresses"),
    ("harden", "Hardening"), ("activity", "Activity"), ("profiles", "Profiles"), ("settings", "Settings"),
];

impl Pages {
    pub fn new() -> Self {
        Pages {
            overview: overview::Overview::new(), rules: rules::Rules::new(), ports: ports::Ports::new(), shield: shield::ShieldPage::new(),
            blocked: blocked::Blocked::new(), harden: harden::Harden::new(), activity: activity::ActivityPage::new(),
            profiles: profiles::Profiles::new(), settings: settings::Settings::new(),
        }
    }
    pub fn widget(&self, name: &str) -> &adw::PreferencesPage {
        match name {
            "rules" => &self.rules.page,
            "ports" => &self.ports.page,
            "shield" => &self.shield.page,
            "blocked" => &self.blocked.page,
            "harden" => &self.harden.page,
            "activity" => &self.activity.page,
            "profiles" => &self.profiles.page,
            "settings" => &self.settings.page,
            _ => &self.overview.page,
        }
    }
    pub fn update(&self, s: &State) {
        self.overview.update(s);
        self.rules.update(s);
        self.ports.update(s);
        self.shield.update(s);
        self.blocked.update(s);
        self.harden.update(s);
        self.profiles.update(s);
        self.settings.update(s);
    }
    pub fn activity(&self, a: Activity) {
        self.overview.activity(&a);
        self.activity.show(a);
    }
}

fn page(groups: &[&adw::PreferencesGroup]) -> adw::PreferencesPage {
    let p = adw::PreferencesPage::new();
    for g in groups {
        p.add(*g);
    }
    p
}

/// Two buttons side by side in a group's header.
fn pair(a: gtk::Button, b: gtk::Button) -> gtk::Widget {
    let x = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    x.append(&a);
    x.append(&b);
    x.upcast()
}
