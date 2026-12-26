use adw::prelude::*;
use rampart_core::model::State;
use serde_json::json;

use super::{page, pair};
use crate::dialogs::{confirm, prompt};
use crate::ui;
use crate::widgets::{button, group, menu_button, row_with, tag, Group};

pub struct Profiles {
    pub page: adw::PreferencesPage,
    list: Group,
}

impl Profiles {
    pub fn new() -> Self {
        let new = || prompt("New profile", "It starts as a copy of the current one.", "Create", "",
                            |n| ui().run("add_profile", json!({"name": n}), "Profile created"));
        let list = Group::new("Profiles", "", Some(&pair(button("Import…", &[], || ui().open_profile()), button("New profile…", &["suggested-action"], new))));
        let about = group("", "Each profile keeps its own rules, defaults and Shield settings. Hardening and threat lists apply to all of them.");
        Profiles { page: page(&[&list.g, &about]), list }
    }

    pub fn update(&self, s: &State) {
        self.list.fill_if((&s.profiles, &s.profile), || s.profiles.iter().map(|n| Self::row(n, *n == s.profile)).collect());
    }

    fn row(name: &str, active: bool) -> gtk::Widget {
        let (a, b, c, d) = (name.to_string(), name.to_string(), name.to_string(), name.to_string());
        let menu = menu_button(vec![
            ("Rename…", true, Box::new(move || {
                let old = a.clone();
                prompt("Rename profile", "", "Rename", &a, move |new| ui().run("rename_profile", json!({"name": old, "new": new}), ""));
            })),
            ("Export…", true, Box::new(move || ui().save_profile(&b))),
            ("Delete", !active, Box::new(move || {
                let n = c.clone();
                confirm(&format!("Delete “{c}”?"), "Its rules are deleted with it. A backup is made first.", "Delete", true,
                        move || ui().run("delete_profile", json!({"name": n}), "Profile deleted"));
            })),
        ]);
        let first: gtk::Widget = if active {
            tag("In use", "good").upcast()
        } else {
            button("Use", &[], move || ui().run("switch_profile", json!({"name": d}), &format!("Switched to {d}"))).upcast()
        };
        row_with(name, "", &[&first, menu.upcast_ref()]).upcast()
    }
}
