use std::cell::RefCell;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use rampart_core::model::{Activity, Event};
use rampart_core::text;
use serde_json::json;

use super::page;
use crate::ui;
use crate::widgets::{button, local_time, row, row_with, tag, Group};

pub struct ActivityPage {
    pub page: adw::PreferencesPage,
    inner: Rc<Inner>,
}
struct Inner {
    top: Group,
    log: Group,
    only: gtk::CheckButton,
    data: RefCell<Activity>,
}

impl ActivityPage {
    pub fn new() -> Self {
        let only = gtk::CheckButton::builder().label("Only blocked").active(true).build();
        let inner = Rc::new(Inner {
            top: Group::new("Most persistent", "Addresses blocked most often in the last 24 hours.", None),
            log: Group::new("Latest", "", Some(only.upcast_ref())),
            only, data: Default::default(),
        });
        let i = inner.clone();
        inner.only.connect_toggled(move |_| i.draw());
        ActivityPage { page: page(&[&inner.top.g, &inner.log.g]), inner }
    }
    pub fn show(&self, a: Activity) {
        self.inner.data.replace(a);
        self.inner.draw();
    }
}

impl Inner {
    fn draw(&self) {
        let a = self.data.borrow();
        let known = ui().state().shield.blocked.clone();
        self.top.fill_if((&a.top, &known), || a.top.iter().map(|(ip, n)| {
            let end: gtk::Widget = if known.contains(ip) {
                tag("Blocked by you", "plain").upcast()
            } else {
                let i = ip.clone();
                button("Block", &[], move || ui().run("block_address", json!({"ip": i}), &format!("{i} is blocked"))).upcast()
            };
            row_with(ip, &if *n == 1 { "once".into() } else { format!("{} times", text::thousands(*n as u64)) }, &[&end]).upcast()
        }).collect());
        self.top.g.set_visible(!a.top.is_empty());

        // the same visitor at the same door several times in a row is one line
        let mut rows: Vec<(&Event, u32)> = vec![];
        for e in a.events.iter().filter(|e| e.blocked || !self.only.is_active()) {
            let same = |x: &Event| (&x.kind, &x.src, &x.dst, x.port, &x.proto) == (&e.kind, &e.src, &e.dst, e.port, &e.proto);
            let full = rows.len() >= 150;
            match rows.last_mut() {
                Some((x, n)) if same(x) => *n += 1,
                _ if full => break,
                _ => rows.push((e, 1)),
            }
        }
        self.log.fill_if(&rows, || {
            if rows.is_empty() {
                return vec![row("Nothing yet", "Blocked connections appear here. Logging must be on in Settings.").upcast()];
            }
            rows.iter().map(|(e, n)| Self::row(e, *n)).collect()
        });
    }

    fn row(e: &Event, n: u32) -> gtk::Widget {
        let port = e.port.to_string();
        let name = text::service_name(&port);
        let mut what = e.proto.clone();
        if e.port > 0 {
            what += &format!(" {port}");
        }
        let mut b = vec![what, name.into(), e.iface.clone()];
        if n > 1 {
            b.push(format!("{n} times"));
        }
        b.retain(|x| !x.is_empty());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let when = local_time(e.time, if now - e.time < 72000.0 { "%H:%M" } else { "%a %H:%M" });
        let clock = gtk::Label::builder().label(when).css_classes(["dim-label", "numeric"]).build();
        let title = if e.out { format!("To {}", e.dst) } else { e.src.clone() };
        let r = row_with(&title, &b.join(" · "), &[clock.upcast_ref()]);
        let bad = ["Port scan", "Password guessing", "Threat list", "Outgoing"].contains(&e.kind.as_str());
        r.add_prefix(&tag(&e.kind, if bad { "bad" } else { "plain" }));
        r.upcast()
    }
}
