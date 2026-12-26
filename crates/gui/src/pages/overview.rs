use std::rc::Rc;

use adw::prelude::*;
use gtk::glib::SignalHandlerId;
use rampart_core::model::{Activity, Check, State};
use rampart_core::{text, ufw};
use serde_json::json;

use super::page;
use crate::dialogs::{ask, confirm, Ask};
use crate::ui;
use crate::widgets::{button, group, icon, row, row_with, Group, Switch, Wall};

pub struct Overview {
    pub page: adw::PreferencesPage,
    title: gtk::Label,
    sub: gtk::Label,
    score: gtk::Label,
    power: Rc<(gtk::Switch, std::cell::OnceCell<SignalHandlerId>)>,
    wall: Wall,
    caption: gtk::Label,
    one: adw::PreferencesGroup,
    todo: Group,
    done: Group,
    lock: Rc<std::cell::OnceCell<Switch>>,
}

fn put_power(p: &(gtk::Switch, std::cell::OnceCell<SignalHandlerId>), on: bool) {
    if let (Some(id), true) = (p.1.get(), p.0.is_active() != on) {
        p.0.block_signal(id);
        p.0.set_active(on);
        p.0.unblock_signal(id);
    }
}

fn protect() {
    let s = ui().state();
    let ssh = s.listening.iter().any(|e| e.ssh && !e.local);
    let keep = gtk::CheckButton::builder().label("Keep SSH reachable, with a limit on tries").active(s.ssh_session).build();
    let k = keep.clone();
    ask(Ask {
        title: "Set up the recommended protection?",
        body: "Connections from outside are blocked unless a rule allows them. If you share files or a printer from this computer, \
               add a rule for it afterwards.",
        yes: "Protect", danger: false, extra: ssh.then(|| keep.upcast_ref()),
    }, move || ui().run("protect", json!({"keep_ssh": ssh && k.is_active()}), "Protection is set up"));
}

impl Overview {
    pub fn new() -> Self {
        let label = |classes: &[&str]| gtk::Label::builder().xalign(0.0).wrap(true).css_classes(classes.to_vec()).build();
        let (title, sub, score) = (label(&["hero-title"]), label(&["dim-label"]), label(&["score"]));
        let words = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(4).hexpand(true).build();
        for l in [&title, &sub, &score] {
            words.append(l);
        }
        let power = Rc::new((gtk::Switch::builder().valign(gtk::Align::Start).tooltip_text("Turn the firewall on or off").build(), Default::default()));
        power.0.update_property(&[gtk::accessible::Property::Label("Firewall")]);
        let p = power.clone();
        let id = power.0.connect_active_notify(move |sw| {
            let (on, s) = (sw.is_active(), ui().state());
            let locked_out = s.listening.iter().any(|e| {
                e.ssh && !e.local && ufw::verdict(e.port, "tcp", false, &s.rules, &s.policies.incoming, true, s.ipv6).0 == "blocked"
            });
            if on && s.ssh_session && locked_out {
                put_power(&p, false);
                return confirm("Someone is connected over SSH",
                               "No rule allows SSH, so new SSH logins will stop working when the firewall is on.", "Turn on anyway", false,
                               || ui().run("set_enabled", json!({"on": true}), "Firewall is on"));
            }
            ui().run("set_enabled", json!({"on": on}), if on { "Firewall is on" } else { "Firewall is off" });
        });
        let _ = power.1.set(id);
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 18);
        top.append(&words);
        top.append(&power.0);
        let wall = Wall::new();
        let caption = label(&["dim-label", "caption"]);
        let card = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(14).css_classes(["card", "hero"]).build();
        card.append(&top);
        card.append(&wall);
        card.append(&caption);
        let hero = group("", "");
        hero.add(&card);

        let one = group("", "");
        one.add(&row_with("Set up everything recommended",
                          "Turns on the firewall, the Shield, hardening and a threat list. Your rules stay, and a backup is made first.",
                          &[button("Protect", &["suggested-action", "pill"], protect).upcast_ref()]));
        let lock: Rc<std::cell::OnceCell<Switch>> = Default::default();
        let l = lock.clone();
        let sw = Switch::new("Lockdown", "Cuts every network connection at once. Ends when you switch it off or restart", move |on| {
            if !on {
                return ui().run("set_lockdown", json!({"on": false}), "Network is back");
            }
            if let Some(l) = l.get() {
                l.put(false);
            }
            confirm("Cut all network connections?", "Downloads, calls and remote sessions stop immediately.", "Lock down", true,
                    || ui().run("set_lockdown", json!({"on": true}), "Lockdown is on"));
        });
        let quick = group("Quick actions", "");
        quick.add(&sw.row);
        let _ = lock.set(sw);
        let (todo, done) = (Group::new("What to improve", "", None), Group::new("", "", None));
        Overview { page: page(&[&hero, &one, &todo.g, &quick, &done.g]), title, sub, score, power, wall, caption, one, todo, done, lock }
    }

    pub fn update(&self, s: &State) {
        let score = s.audit.score;
        let kind = if score >= 85 { "good" } else if score >= 60 { "warn" } else { "bad" };
        let (title, sub) = if s.lockdown {
            ("Locked down", "This computer is cut off from every network.".to_string())
        } else if !s.active {
            ("Not protected", "The firewall is off.".into())
        } else if s.policies.incoming == "allow" {
            ("Barely protected", "The firewall is on, but lets incoming connections through by default.".into())
        } else {
            let n = s.rules.iter().filter(|r| r.direction == "in" && (r.action == "allow" || r.action == "limit")).count();
            (if score >= 85 { "Protected" } else { "Partly protected" }, match n {
                0 => "Incoming connections are blocked.".into(),
                1 => "Incoming connections are blocked, except for 1 rule.".into(),
                n => format!("Incoming connections are blocked, except for {n} rules."),
            })
        };
        self.title.set_label(title);
        self.sub.set_label(&sub);
        self.score.set_label(&format!("Protection {score} of 100"));
        self.score.set_css_classes(&["score", kind]);
        put_power(&self.power, s.active);
        if let Some(l) = self.lock.get() {
            l.put(s.lockdown);
        }
        self.wall.set_css_classes(if s.active { &["wall"] } else { &["wall", "off"] });
        let (good, mut bad): (Vec<&Check>, Vec<&Check>) = s.audit.checks.iter().partition(|c| c.ok);
        bad.sort_by_key(|c| std::cmp::Reverse(c.weight));
        self.one.set_visible(bad.iter().filter(|c| c.fix.is_some()).count() >= 2);
        self.todo.g.set_visible(!bad.is_empty());
        self.todo.fill_if(&bad, || bad.iter().map(|c| Self::check(c)).collect());
        self.done.g.set_visible(!good.is_empty());
        self.done.fill_if(&good, || {
            let e = adw::ExpanderRow::builder().title(format!("{} checks passed", good.len())).build();
            for c in &good {
                let r = row(&c.title, &c.detail);
                r.add_prefix(&icon("rampart-check-symbolic", "dot-good"));
                e.add_row(&r);
            }
            vec![e.upcast()]
        });
    }

    fn check(c: &Check) -> gtk::Widget {
        let r = row(&c.title, &c.detail);
        r.add_prefix(&icon("rampart-warn-symbolic", if c.weight >= 10 { "dot-bad" } else { "dot-warn" }));
        if let Some(f) = c.fix.clone() {
            r.add_suffix(&button("Fix", &[], move || ui().run(&f.op, f.args.clone(), "")));
        } else if let Some(p) = c.page.clone() {
            r.add_suffix(&button("Show", &[], move || ui().go(&p)));
        }
        r.upcast()
    }

    pub fn activity(&self, a: &Activity) {
        self.wall.set_hours(&a.hours);
        let n: u32 = a.hours.iter().sum();
        self.caption.set_label(&match n {
            0 => "Nothing blocked in the last 24 hours".to_string(),
            1 => "1 connection blocked in the last 24 hours".into(),
            n => format!("{} connections blocked in the last 24 hours", text::thousands(n as u64)),
        });
    }
}
