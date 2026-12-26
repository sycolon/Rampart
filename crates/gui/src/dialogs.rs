//! Dialogs: rule editor, searchable lists, questions.
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use rampart_core::common::{Error, Res};
use rampart_core::model::Rule;
use rampart_core::{text, ufw};

use crate::widgets::{group, icon, row, Choice};
use crate::{ui, App};

const LAN: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

/// A dialog with Cancel on the left.
fn shell(title: &str, width: i32, height: i32) -> (adw::Dialog, adw::ToolbarView, adw::HeaderBar) {
    let d = adw::Dialog::builder().title(title).content_width(width).content_height(height).build();
    let bar = adw::HeaderBar::builder().show_end_title_buttons(false).show_start_title_buttons(false).build();
    let cancel = gtk::Button::with_label("Cancel");
    let weak = d.downgrade();
    cancel.connect_clicked(move |_| {
        if let Some(d) = weak.upgrade() {
            d.close();
        }
    });
    bar.pack_start(&cancel);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&bar);
    d.set_child(Some(&view));
    (d, view, bar)
}

pub struct Ask<'a> {
    pub title: &'a str,
    pub body: &'a str,
    pub yes: &'a str,
    pub danger: bool,
    pub extra: Option<&'a gtk::Widget>,
}

pub fn ask(q: Ask, done: impl Fn() + 'static) -> adw::AlertDialog {
    let d = adw::AlertDialog::new(Some(q.title), Some(q.body));
    d.add_responses(&[("no", "Cancel"), ("yes", q.yes)]);
    d.set_response_appearance("yes", if q.danger { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested });
    d.set_default_response(Some(if q.danger { "no" } else { "yes" }));
    d.set_close_response("no");
    d.set_extra_child(q.extra);
    d.connect_response(Some("yes"), move |_, _| done());
    d.present(Some(&ui().win));
    d
}

pub fn confirm(title: &str, body: &str, yes: &str, danger: bool, done: impl Fn() + 'static) {
    ask(Ask { title, body, yes, danger, extra: None }, done);
}

pub fn prompt(title: &str, body: &str, yes: &str, text: &str, done: impl Fn(String) + 'static) {
    let e = gtk::Entry::builder().text(text).activates_default(true).build();
    let e2 = e.clone();
    let d = ask(Ask { title, body, yes, danger: false, extra: Some(e.upcast_ref()) }, move || done(e2.text().trim().to_string()));
    let check = move |e: &gtk::Entry| d.set_response_enabled("yes", !e.text().trim().is_empty());
    check(&e);
    e.connect_changed(check);
    e.grab_focus();
}

// ---------------------------------------------------------------- rule editor

/// Create or edit a rule. Shows the matching ufw command while you type.
pub struct RuleDialog {
    editing: bool,
    app: (String, String),
    action: Rc<Choice>,
    direction: Rc<Choice>,
    port: adw::EntryRow,
    proto: Rc<Choice>,
    source: Rc<Choice>,
    from_ip: adw::EntryRow,
    iface: Rc<Choice>,
    iface_out: Rc<Choice>,
    from_port: adw::EntryRow,
    to_ip: adw::EntryRow,
    log: Rc<Choice>,
    comment: adw::EntryRow,
    first: adw::SwitchRow,
    preview: gtk::Label,
    ok: gtk::Button,
}

impl RuleDialog {
    /// `save` gets the rules and whether they go to the top.
    pub fn open(start: Option<Rule>, editing: bool, save: impl Fn(Vec<Rule>, bool) + 'static) {
        let r = start.unwrap_or_default();
        let (d, view, bar) = shell(if editing { "Edit rule" } else { "New rule" }, 520, 640);
        let ok = gtk::Button::builder().label(if editing { "Save" } else { "Add" }).css_classes(["suggested-action"]).build();
        bar.pack_end(&ok);

        // every field calls this once the dialog is complete
        let refresh: Rc<RefCell<Option<Box<dyn Fn()>>>> = Default::default();
        let changed = {
            let refresh = refresh.clone();
            move || {
                if let Some(f) = &*refresh.borrow() {
                    f();
                }
            }
        };
        let choice = |title: &str, options: &[(&str, &str)]| {
            let c = changed.clone();
            Choice::new(title, "", options, move |_| c())
        };
        let entry = |title: &str, text: &str| {
            let e = adw::EntryRow::builder().title(title).text(text).build();
            let c = changed.clone();
            e.connect_changed(move |_| c());
            e
        };
        let state = ui().state();
        let mut cards: Vec<(&str, &str)> = vec![("", "Any")];
        cards.extend(state.ifaces.iter().map(|i| (i.as_str(), i.as_str())));
        for v in [&r.iface, &r.iface_out] {
            if !v.is_empty() && !cards.iter().any(|c| c.0 == v) {
                cards.push((v, v));
            }
        }
        let mut sources = vec![("any", "Anywhere"), ("own", "A specific address")];
        if !editing {
            // one rule can't turn into three, so this shortcut is for new rules
            sources.insert(1, ("lan", "Only my local network"));
        }
        let me = Rc::new(RuleDialog {
            editing,
            app: (r.app.clone(), r.from_app.clone()),
            action: choice("Action", &[("allow", "Allow"), ("deny", "Deny"), ("reject", "Reject"), ("limit", "Limit")]),
            direction: choice("Direction", &[("in", "Incoming"), ("out", "Outgoing"), ("fwd", "Routed through this computer")]),
            port: entry("Port", &r.to_port),
            proto: choice("Protocol", &[("both", "TCP and UDP"), ("tcp", "TCP"), ("udp", "UDP"), ("gre", "GRE"), ("esp", "ESP"), ("ah", "AH"), ("igmp", "IGMP")]),
            source: choice("From", &sources),
            from_ip: entry("Source address", &r.from_ip),
            iface: choice("Network card", &cards),
            iface_out: choice("Leaving on", &cards),
            from_port: entry("Source port", &r.from_port),
            to_ip: entry("Destination address", &r.to_ip),
            log: choice("Record in the log", &[("", "No"), ("log", "New connections"), ("log-all", "Every packet")]),
            comment: entry("Description", &r.comment),
            first: adw::SwitchRow::builder().title("Check this rule first").subtitle("Rules are checked from top to bottom; the first match decides").build(),
            preview: gtk::Label::builder().xalign(0.0).wrap(true).selectable(true).css_classes(["command"])
                .margin_top(12).margin_bottom(12).margin_start(12).margin_end(12).build(),
            ok,
        });
        me.port.set_tooltip_text(Some("22, 80,443 or 6000:6010. Empty means every port"));

        let main = group("", "");
        for w in [me.action.row.upcast_ref::<gtk::Widget>(), me.direction.row.upcast_ref(), me.port.upcast_ref(), me.proto.row.upcast_ref(),
                  me.source.row.upcast_ref(), me.from_ip.upcast_ref()] {
            main.add(w);
        }
        if me.uses_app() {
            let name = if me.app.0.is_empty() { &me.app.1 } else { &me.app.0 };
            main.set_description(Some(&glib::markup_escape_text(&format!("This rule uses the ufw application “{name}”, which sets the ports."))));
            me.port.set_visible(false);
            me.proto.row.set_visible(false);
        }
        let more = group("", "");
        more.add(&me.comment);
        if !editing {
            more.add(&me.first);
        }
        let exp = adw::ExpanderRow::builder().title("More options").build();
        for w in [me.iface.row.upcast_ref::<gtk::Widget>(), me.iface_out.row.upcast_ref(), me.to_ip.upcast_ref(), me.from_port.upcast_ref(), me.log.row.upcast_ref()] {
            exp.add_row(w);
        }
        exp.set_expanded([&r.iface, &r.iface_out, &r.from_port, &r.to_ip, &r.log].iter().any(|v| !v.is_empty()));
        more.add(&exp);
        let shown = group("Same rule in a terminal", "");
        let card = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
        card.append(&gtk::ListBoxRow::builder().child(&me.preview).activatable(false).build());
        shown.add(&card);
        let page = adw::PreferencesPage::new();
        for g in [&main, &more, &shown] {
            page.add(g);
        }
        view.set_content(Some(&page));

        me.action.put(&r.action);
        me.direction.put(&r.direction);
        me.proto.put(if r.proto == "any" { "both" } else { &r.proto });
        me.source.put(if r.from_ip.is_empty() { "any" } else { "own" });
        me.iface.put(&r.iface);
        me.iface_out.put(&r.iface_out);
        me.log.put(&r.log);

        let weak = Rc::downgrade(&me);
        refresh.replace(Some(Box::new(move || {
            if let Some(me) = weak.upgrade() {
                me.refresh();
            }
        })));
        let c = changed.clone();
        me.first.connect_active_notify(move |_| c());
        me.refresh();
        let (weak, dialog) = (d.downgrade(), me.clone());
        me.ok.connect_clicked(move |_| {
            if let (Some(d), Ok(rules)) = (weak.upgrade(), dialog.rules()) {
                d.close();
                save(rules, dialog.first.is_active());
            }
        });
        // the button's handler keeps the dialog's parts alive; let go at the end
        d.connect_closed(move |_| {
            refresh.replace(None);
        });
        let focus = !editing && r.to_port.is_empty();
        d.present(Some(&ui().win));
        if focus {
            me.port.grab_focus();
        }
    }

    fn uses_app(&self) -> bool {
        !self.app.0.is_empty() || !self.app.1.is_empty()
    }

    fn rules(&self) -> Res<Vec<Rule>> {
        let src = self.source.value();
        let own = if src == "own" { self.from_ip.text().trim().to_string() } else { String::new() };
        if src == "own" && own.is_empty() {
            return Err(Error("Enter the source address".into()));
        }
        let mut r = Rule {
            action: self.action.value(), direction: self.direction.value(), to_port: self.port.text().into(), proto: self.proto.value(),
            from_ip: own, from_port: self.from_port.text().into(), to_ip: self.to_ip.text().into(), iface: self.iface.value(),
            iface_out: self.iface_out.value(), log: self.log.value(), comment: self.comment.text().into(), app: self.app.0.clone(),
            from_app: self.app.1.clone(), raw: String::new(),
        };
        if r.direction != "fwd" {
            r.iface_out.clear();
        }
        if self.uses_app() {
            r.proto = "any".into();
            r.to_port.clear();
        }
        Ok(if src == "lan" { LAN.iter().map(|n| Rule { from_ip: n.to_string(), ..r.clone() }).collect() } else { vec![r] })
    }

    fn refresh(&self) {
        self.action.row.set_subtitle(match self.action.value().as_str() {
            "allow" => "Let it through",
            "deny" => "Drop it without an answer",
            "reject" => "Refuse it and say so",
            _ => "Allow, but at most 6 connections in 30 seconds",
        });
        self.from_ip.set_visible(self.source.value() == "own");
        self.iface_out.row.set_visible(self.direction.value() == "fwd");
        let first = !self.editing && self.first.is_active();
        let lines = self.rules().and_then(|v| {
            v.iter().flat_map(ufw::split).map(|r| Ok(ufw::command(&ufw::check_rule(&r)?, first))).collect::<Res<Vec<_>>>()
        });
        self.ok.set_sensitive(lines.is_ok());
        match lines {
            Ok(l) => {
                self.preview.remove_css_class("dot-bad");
                self.preview.set_text(&l.join("\n"));
            }
            Err(e) => {
                self.preview.add_css_class("dot-bad");
                self.preview.set_text(&e.0);
            }
        }
    }
}

// ---------------------------------------------------------------- lists

/// A searchable list of (title, subtitle, value).
pub fn choose<T: Clone + 'static>(title: &str, hint: &str, items: Vec<(String, String, T)>, chosen: impl Fn(T) + 'static) {
    let (d, view, _) = shell(title, 460, 620);
    let search = gtk::SearchEntry::builder().placeholder_text(hint).margin_start(12).margin_end(12).margin_top(6).margin_bottom(6).build();
    view.add_top_bar(&search);
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).valign(gtk::Align::Start).css_classes(["boxed-list"])
        .margin_start(12).margin_end(12).margin_top(6).margin_bottom(18).build();
    let none = adw::StatusPage::builder().title("Nothing found").description("Try a shorter word.").vexpand(true).css_classes(["compact"]).build();
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    column.append(&list);
    column.append(&none);
    view.set_content(Some(&gtk::ScrolledWindow::builder().child(&column).vexpand(true).hscrollbar_policy(gtk::PolicyType::Never).build()));

    let chosen = Rc::new(chosen);
    let weak = d.downgrade();
    let fill = move |words: &str| {
        let words = words.to_lowercase();
        let words: Vec<&str> = words.split_whitespace().collect();
        list.remove_all();
        let mut hits: Vec<_> = items.iter().filter(|i| {
            let all = format!("{} {}", i.0, i.1).to_lowercase();
            words.iter().all(|w| all.contains(w))
        }).collect();
        // titles that start with the search come first
        if let Some(w) = words.first() {
            hits.sort_by_key(|i| !i.0.to_lowercase().starts_with(w));
        }
        for (title, sub, value) in hits.iter().take(80) {
            let r = row(title, sub);
            r.add_suffix(&icon("go-next-symbolic", ""));
            r.set_activatable(true);
            let (weak, chosen, value) = (weak.clone(), chosen.clone(), value.clone());
            r.connect_activated(move |_| {
                if let Some(d) = weak.upgrade() {
                    d.close();
                }
                chosen(value.clone());
            });
            list.append(&r);
        }
        list.set_visible(!hits.is_empty());
        none.set_visible(hits.is_empty());
    };
    fill("");
    search.connect_search_changed(move |s| fill(&s.text()));
    d.present(Some(&ui().win));
    search.grab_focus();
}

/// Confirm the ports of a chosen application.
pub fn add_app(app: &'static App, save: impl Fn(Vec<Rule>, bool) + 'static) {
    let (d, view, bar) = shell(app.title, 460, 460);
    let g = group("", app.about);
    let action = Choice::new("Action", "", &[("allow", "Allow"), ("limit", "Limit"), ("deny", "Deny"), ("reject", "Reject")], |_| {});
    let source = Choice::new("From", "", &[("lan", "Only my local network"), ("any", "Anywhere")], |_| {});
    g.add(&action.row);
    g.add(&source.row);
    let page = adw::PreferencesPage::new();
    page.add(&g);
    if !app.advice.is_empty() {
        let n = group("", "");
        let r = row(app.advice, "");
        r.set_title_lines(0);
        r.add_prefix(&icon("rampart-warn-symbolic", "dot-warn"));
        n.add(&r);
        page.add(&n);
    }
    let p = group("Ports", "");
    for (ports, proto) in &app.ports {
        let name = text::service_name(ports);
        let proto = if *proto == "both" { "TCP and UDP".to_string() } else { proto.to_uppercase() };
        p.add(&row(&ports.replace(':', "–"), &if name.is_empty() { proto } else { format!("{proto} · {name}") }));
    }
    page.add(&p);
    view.set_content(Some(&page));
    let ok = gtk::Button::builder().label("Add").css_classes(["suggested-action"]).build();
    let weak = d.downgrade();
    let done = Cell::new(false);
    ok.connect_clicked(move |_| {
        if done.replace(true) {
            return;
        }
        if let Some(d) = weak.upgrade() {
            d.close();
        }
        let nets: Vec<&str> = if source.value() == "lan" { LAN.to_vec() } else { vec![""] };
        let rules = app.ports.iter().flat_map(|(ports, proto)| nets.iter().map(|n| Rule {
            action: action.value(), proto: proto.to_string(), to_port: ports.to_string(), from_ip: n.to_string(), comment: app.title.into(),
            ..Default::default()
        })).collect();
        save(rules, false);
    });
    bar.pack_end(&ok);
    d.present(Some(&ui().win));
}
