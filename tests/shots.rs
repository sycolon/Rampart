//! Walks through the window and saves screenshots. Started by tests/shots.sh.
use std::cell::RefCell;
use std::collections::VecDeque;
use std::process::Command;
use std::time::Duration;

use adw::prelude::*;
use gtk::glib;
use rampart_core::model::Rule;
use serde_json::json;

use crate::ui;

type Step = Box<dyn Fn()>;
thread_local!(static STEPS: RefCell<VecDeque<Step>> = const { RefCell::new(VecDeque::new()) });

fn snap(name: &str) {
    let (dir, mode) = (std::env::var("SHOTS").unwrap(), std::env::var("MODE").unwrap_or_default());
    let _ = Command::new("import").args(["-window", "root", &format!("{dir}/{name}{mode}.png")]).status();
}

pub fn begin() {
    let mode = std::env::var("MODE").unwrap_or_default();
    if mode == "-dark" {
        adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    }
    if mode == "-narrow" {
        ui().win.set_default_size(400, 760);
    } else {
        ui().win.maximize();
    }
    let mut s: Vec<Step> = vec![Box::new(|| snap("0-off"))];
    if mode != "-narrow" {
        s.push(Box::new(|| ui().run("add_rules", json!({"rules": [
            {"action": "allow", "proto": "tcp", "to_port": "22", "from_ip": "192.168.1.0/24", "comment": "SSH from home"},
            {"action": "allow", "proto": "tcp", "to_port": "80,443", "comment": "Web server"},
            {"action": "deny", "from_ip": "203.0.113.50"},
            {"action": "allow", "proto": "udp", "to_port": "51820"},
            {"action": "allow", "direction": "out", "to_port": "53", "log": "log"}]}), "")));
        s.push(Box::new(|| ui().run("protect", json!({"keep_ssh": true}), "Protection is set up")));
        s.push(Box::new(|| ui().run("block_address", json!({"ip": "203.0.113.7"}), "")));
        s.push(Box::new(|| {
            let st = ui().state();
            let r = st.rules.iter().find(|r| r.to_port == "51820").expect("rule was added");
            ui().run("park_rule", json!({"raw": r.raw}), "");
        }));
        s.push(Box::new(|| ui().run("set_list", json!({"key": "country-kp", "on": true}), "")));
    }
    for (i, (key, _)) in crate::pages::NAV.iter().enumerate() {
        s.push(Box::new(move || ui().go(key)));
        s.push(Box::new(move || snap(&format!("{}-{key}", i + 1))));
    }
    if mode.is_empty() {
        s.push(Box::new(|| ui().go("rules")));
        s.push(Box::new(|| crate::pages::rules::new_rule(Some(Rule { action: "limit".into(), to_port: "22".into(), proto: "tcp".into(), ..Default::default() }))));
        s.push(Box::new(|| snap("d1-rule")));
        let close = || { ui().win.visible_dialog().expect("a dialog is open").close(); };
        s.push(Box::new(close));
        s.push(Box::new(|| crate::dialogs::choose("Applications", "Search", ui().apps.iter().map(|a| (a.title.into(), a.about.into(), a)).collect(), |_| {})));
        s.push(Box::new(|| snap("d2-apps")));
        s.push(Box::new(close));
        s.push(Box::new(|| crate::dialogs::add_app(ui().apps.iter().find(|a| a.title == "Samba").expect("Samba is listed"), |_, _| {})));
        s.push(Box::new(|| snap("d3-app")));
        s.push(Box::new(close));
        s.push(Box::new(|| { crate::about(&ui().win); }));
        s.push(Box::new(|| snap("d4-about")));
    }
    STEPS.with(|x| x.replace(s.into()));
    glib::timeout_add_local(Duration::from_millis(700), || {
        if ui().client.busy() || ui().state().profile.is_empty() {
            return glib::ControlFlow::Continue;
        }
        match STEPS.with(|s| s.borrow_mut().pop_front()) {
            Some(f) => {
                f();
                glib::ControlFlow::Continue
            }
            None => std::process::exit(0),
        }
    });
}
