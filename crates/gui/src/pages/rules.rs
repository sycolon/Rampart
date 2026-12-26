use std::rc::Rc;

use adw::prelude::*;
use rampart_core::model::{Rule, State};
use rampart_core::text;
use serde_json::{json, Value};

use super::{page, pair};
use crate::dialogs::{add_app, choose, confirm, RuleDialog};
use crate::ui;
use crate::widgets::{button, group, menu_button, row, rule_row, Action, Choice, Group};

pub struct Rules {
    pub page: adw::PreferencesPage,
    list: Group,
    policies: [Rc<Choice>; 3],
}

pub fn new_rule(start: Option<Rule>) {
    RuleDialog::open(start, false, save);
}

fn save(rules: Vec<Rule>, first: bool) {
    let toast = if rules.len() == 1 { "Rule added" } else { "Rules added" };
    ui().run("add_rules", json!({"rules": rules, "first": first}), toast);
}

fn pick_app() {
    let items = ui().apps.iter().map(|a| (a.title.to_string(), a.about.to_string(), a)).collect();
    choose("Applications", "Search, for example Samba or Minecraft", items, |a| add_app(a, save));
}

fn delete(r: &Rule, op: &'static str, args: Value) {
    let go = move || ui().run(op, args.clone(), "Rule deleted");
    if ui().prefs.borrow().confirm_delete {
        confirm("Delete this rule?", &format!("{}\n{}", text::rule_title(r), text::rule_subtitle(r)), "Delete", true, go);
    } else {
        go();
    }
}

fn policy(which: &'static str, value: &str) {
    let value = value.to_string();
    let go = {
        let v = value.clone();
        move || ui().run("set_policy", json!({"which": which, "value": v}), "")
    };
    if which == "out" && value != "allow" {
        ui().update_now(); // shows the old value again until this is confirmed
        confirm("Block outgoing connections?", "Browsing, updates and name lookups stop until you add rules for them, for example ports 53, 80 and 443.",
                "Block", true, go);
    } else if which == "in" && value == "allow" {
        ui().update_now();
        confirm("Let every incoming connection in?", "Anything that listens on this computer can then be reached.", "Allow all", true, go);
    } else {
        go();
    }
}

impl Rules {
    pub fn new() -> Self {
        let options = [("deny", "Deny"), ("reject", "Reject"), ("allow", "Allow")];
        let policies = [
            Choice::new("Incoming", "Connections other devices start", &options, |v| policy("in", v)),
            Choice::new("Outgoing", "Connections this computer starts", &options, |v| policy("out", v)),
            Choice::new("Routed", "Traffic passing through, for example to virtual machines", &options, |v| policy("fwd", v)),
        ];
        let base = group("Without a matching rule", "Rules are checked from top to bottom and the first match decides. Everything else is decided here.");
        for p in &policies {
            base.add(&p.row);
        }
        let list = Group::new("Rules", "", Some(&pair(button("From application…", &[], pick_app), button("New rule…", &["suggested-action"], || new_rule(None)))));
        Rules { page: page(&[&list.g, &base]), list, policies }
    }

    pub fn update(&self, s: &State) {
        self.policies[0].put(&s.policies.incoming);
        self.policies[1].put(&s.policies.outgoing);
        self.policies[2].put(&s.policies.fwd);
        self.list.fill_if((&s.rules, &s.parked, ui().epoch.get()), || {
            let n = s.rules.len();
            let mut rows: Vec<gtk::Widget> = s.rules.iter().enumerate().map(|(i, r)| Self::live(r, i, n)).collect();
            rows.extend(s.parked.iter().enumerate().map(|(i, r)| Self::parked(r, i)));
            if rows.is_empty() {
                rows.push(row("No rules yet", "Add one for each service that others should reach, such as file sharing, a game or SSH.").upcast());
            }
            rows
        });
    }

    fn row(r: &Rule, on: bool, menu: Vec<Action>, switched: impl Fn() + 'static) -> gtk::Widget {
        let sw = gtk::Switch::builder().active(on).valign(gtk::Align::Center).tooltip_text("Use this rule").build();
        sw.update_property(&[gtk::accessible::Property::Label("Use this rule")]);
        sw.connect_active_notify(move |_| switched());
        let x = rule_row(r);
        x.add_suffix(&sw);
        x.add_suffix(&menu_button(menu));
        if !on {
            x.add_css_class("parked");
        }
        x.upcast()
    }

    fn live(r: &Rule, i: usize, n: usize) -> gtk::Widget {
        let to = |to: usize| {
            let raw = r.raw.clone();
            Box::new(move || ui().run("move_rule", json!({"raw": raw, "to": to}), "")) as Box<dyn Fn()>
        };
        let (edit, copy, del, raw) = (r.clone(), Rule { raw: String::new(), ..r.clone() }, r.clone(), r.raw.clone());
        let menu: Vec<Action> = vec![
            ("Edit…", true, Box::new(move || {
                let raw = edit.raw.clone();
                RuleDialog::open(Some(edit.clone()), true, move |v, _| ui().run("replace_rule", json!({"raw": raw, "rule": v[0]}), "Rule saved"));
            })),
            ("Copy as new rule…", true, Box::new(move || new_rule(Some(copy.clone())))),
            ("Move up", i > 0, to(i.saturating_sub(1))),
            ("Move down", i + 1 < n, to(i + 1)),
            ("Move to top", i > 0, to(0)),
            ("Delete", true, Box::new(move || delete(&del, "delete_rule", json!({"raw": del.raw})))),
        ];
        Self::row(r, true, menu, move || ui().run("park_rule", json!({"raw": raw}), "Rule switched off"))
    }

    fn parked(r: &Rule, i: usize) -> gtk::Widget {
        let del = r.clone();
        let menu: Vec<Action> = vec![("Delete", true, Box::new(move || delete(&del, "drop_parked", json!({"index": i}))))];
        Self::row(r, false, menu, move || ui().run("unpark_rule", json!({"index": i}), "Rule switched on"))
    }
}
