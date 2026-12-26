//! Small building blocks shared by all pages.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::glib::{self, SignalHandlerId};
use rampart_core::model::Rule;
use rampart_core::text;

pub use wall::Wall;

pub fn tag(label: &str, kind: &str) -> gtk::Label {
    gtk::Label::builder().label(label).valign(gtk::Align::Center).css_classes(["tag", kind]).build()
}

pub fn button(label: &str, classes: &[&str], clicked: impl Fn() + 'static) -> gtk::Button {
    let b = gtk::Button::builder().label(label).valign(gtk::Align::Center).css_classes(classes.to_vec()).build();
    b.connect_clicked(move |_| clicked());
    b
}

pub fn icon(name: &str, class: &str) -> gtk::Image {
    let i = gtk::Image::from_icon_name(name);
    if !class.is_empty() {
        i.add_css_class(class);
    }
    i
}

/// A plain row. `use_markup` goes first because texts may contain “&”.
pub fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    let r = adw::ActionRow::builder().use_markup(false).build();
    r.set_title(title);
    r.set_subtitle(subtitle);
    r.set_subtitle_lines(0);
    r
}

/// A row with something at its end.
pub fn row_with(title: &str, subtitle: &str, end: &[&gtk::Widget]) -> adw::ActionRow {
    let r = row(title, subtitle);
    for w in end {
        r.add_suffix(*w);
    }
    r
}

pub fn group(title: &str, about: &str) -> adw::PreferencesGroup {
    adw::PreferencesGroup::builder().title(glib::markup_escape_text(title)).description(glib::markup_escape_text(about)).build()
}

pub type Action = (&'static str, bool, Box<dyn Fn()>);

/// A ⋮ button. Items are (label, can be used, what it does).
pub fn menu_button(items: Vec<Action>) -> gtk::MenuButton {
    let pop = gtk::Popover::builder().has_arrow(false).halign(gtk::Align::End).css_classes(["menu"]).build();
    let list = gtk::Box::new(gtk::Orientation::Vertical, 0);
    for (label, usable, act) in items {
        let b = gtk::Button::builder().sensitive(usable).css_classes(["flat"]).child(&gtk::Label::builder().label(label).xalign(0.0).build()).build();
        let p = pop.downgrade();
        b.connect_clicked(move |_| {
            if let Some(p) = p.upgrade() {
                p.popdown();
            }
            act();
        });
        list.append(&b);
    }
    pop.set_child(Some(&list));
    gtk::MenuButton::builder().icon_name("view-more-symbolic").popover(&pop).valign(gtk::Align::Center).tooltip_text("More actions").css_classes(["flat"]).build()
}

/// A settings group whose rows are replaced only when the data behind them has
/// changed, so focus and open menus survive the regular refresh.
pub struct Group {
    pub g: adw::PreferencesGroup,
    rows: RefCell<Vec<gtk::Widget>>,
    key: RefCell<Option<String>>,
}
impl Group {
    pub fn new(title: &str, about: &str, end: Option<&gtk::Widget>) -> Self {
        let g = group(title, about);
        g.set_header_suffix(end);
        Group { g, rows: Default::default(), key: Default::default() }
    }
    pub fn fill(&self, rows: Vec<gtk::Widget>) {
        for r in self.rows.take() {
            self.g.remove(&r);
        }
        for r in &rows {
            self.g.add(r);
        }
        self.rows.replace(rows);
    }
    pub fn fill_if(&self, key: impl std::fmt::Debug, make: impl FnOnce() -> Vec<gtk::Widget>) {
        let key = Some(format!("{key:?}"));
        if *self.key.borrow() != key {
            self.key.replace(key);
            self.fill(make());
        }
    }
}

/// A switch that only reports changes made by the person; put() sets it.
pub struct Switch {
    pub row: adw::SwitchRow,
    id: SignalHandlerId,
}
impl Switch {
    pub fn new(title: &str, subtitle: &str, changed: impl Fn(bool) + 'static) -> Self {
        let row = adw::SwitchRow::builder().use_markup(false).build();
        row.set_title(title);
        row.set_subtitle(subtitle);
        row.set_subtitle_lines(0);
        let id = row.connect_active_notify(move |r| changed(r.is_active()));
        Switch { row, id }
    }
    pub fn put(&self, on: bool) {
        if self.row.is_active() != on {
            self.row.block_signal(&self.id);
            self.row.set_active(on);
            self.row.unblock_signal(&self.id);
        }
    }
}

/// A drop-down over (value, label) pairs.
pub struct Choice {
    pub row: adw::ComboRow,
    values: RefCell<Vec<String>>,
    id: SignalHandlerId,
}
impl Choice {
    pub fn new<S: AsRef<str>>(title: &str, subtitle: &str, options: &[(S, S)], changed: impl Fn(&str) + 'static) -> Rc<Self> {
        let row = adw::ComboRow::builder().use_markup(false).build();
        row.set_title(title);
        row.set_subtitle(subtitle);
        let labels: Vec<&str> = options.iter().map(|o| o.1.as_ref()).collect();
        row.set_model(Some(&gtk::StringList::new(&labels)));
        let values: Vec<String> = options.iter().map(|o| o.0.as_ref().to_string()).collect();
        let v = values.clone();
        let id = row.connect_selected_notify(move |r| {
            if let Some(x) = v.get(r.selected() as usize) {
                changed(x);
            }
        });
        Rc::new(Choice { row, values: RefCell::new(values), id })
    }
    pub fn value(&self) -> String {
        self.values.borrow().get(self.row.selected() as usize).cloned().unwrap_or_default()
    }
    pub fn put(&self, value: &str) {
        let i = self.values.borrow().iter().position(|v| v == value);
        if let Some(i) = i.filter(|i| *i as u32 != self.row.selected()) {
            self.row.block_signal(&self.id);
            self.row.set_selected(i as u32);
            self.row.unblock_signal(&self.id);
        }
    }
}

/// A number that is saved shortly after the person stops changing it.
pub struct Number {
    pub row: adw::SpinRow,
    id: SignalHandlerId,
    timer: Rc<Cell<Option<glib::SourceId>>>,
}
impl Number {
    pub fn new(title: &str, subtitle: &str, (lo, hi): (u32, u32), step: f64, changed: impl Fn(u32) + 'static) -> Self {
        let adj = gtk::Adjustment::new(lo as f64, lo as f64, hi as f64, step, step * 10.0, 0.0);
        let row = adw::SpinRow::builder().adjustment(&adj).title(title).subtitle(subtitle).build();
        let timer: Rc<Cell<Option<glib::SourceId>>> = Default::default();
        let (t, changed) = (timer.clone(), Rc::new(changed));
        let id = row.connect_value_notify(move |r| {
            if let Some(old) = t.take() {
                old.remove();
            }
            let (r, t2, changed) = (r.clone(), t.clone(), changed.clone());
            t.set(Some(glib::timeout_add_local_once(Duration::from_millis(700), move || {
                t2.take();
                changed(r.value() as u32);
            })));
        });
        Number { row, id, timer }
    }
    pub fn put(&self, v: u32) {
        let pending = self.timer.take();
        let editing = pending.is_some();
        self.timer.set(pending);
        if !editing && self.row.value() as u32 != v {
            self.row.block_signal(&self.id);
            self.row.set_value(v as f64);
            self.row.unblock_signal(&self.id);
        }
    }
}

pub fn rule_tag(action: &str) -> gtk::Label {
    match action {
        "allow" => tag("Allow", "good"),
        "limit" => tag("Limit", "warn"),
        "reject" => tag("Reject", "bad"),
        _ => tag("Deny", "bad"),
    }
}

pub fn rule_row(r: &Rule) -> adw::ActionRow {
    let x = row(&text::rule_title(r), &text::rule_subtitle(r));
    x.add_prefix(&rule_tag(&r.action));
    x
}

/// "26.12.2026 00:21", or in the person's own format.
pub fn local_time(t: f64, format: &str) -> String {
    glib::DateTime::from_unix_local(t as i64).and_then(|d| d.format(format)).map(Into::into).unwrap_or_default()
}

mod wall {
    //! The last 24 hours as a battlement: one merlon per hour, taller the more
    //! was blocked.
    use std::cell::RefCell;

    use gtk::glib;
    use gtk::graphene::{Rect, Size};
    use gtk::prelude::*;
    use gtk::subclass::prelude::*;
    use rampart_core::text::thousands;

    const STONE: f32 = 9.0;
    const GAP: f32 = 2.0;

    mod imp {
        use super::*;

        #[derive(Default)]
        pub struct Wall {
            pub hours: RefCell<Vec<u32>>,
        }

        #[glib::object_subclass]
        impl ObjectSubclass for Wall {
            const NAME: &'static str = "RampartWall";
            type Type = super::Wall;
            type ParentType = gtk::Widget;
        }

        impl ObjectImpl for Wall {
            fn constructed(&self) {
                self.parent_constructed();
                let o = self.obj();
                o.set_hexpand(true);
                o.set_has_tooltip(true);
                o.set_size_request(-1, 104);
                o.add_css_class("wall");
                o.connect_query_tooltip(|w, x, _, _, tip| {
                    let i = ((x as f32 / w.width().max(1) as f32 * 24.0) as usize).min(23);
                    let n = w.imp().hours.borrow().get(i).copied().unwrap_or(0);
                    let when = if i == 23 { "This hour".into() } else { format!("{} h ago", 23 - i) };
                    tip.set_text(Some(&format!("{when}: {} blocked", thousands(n as u64))));
                    true
                });
            }
        }

        impl WidgetImpl for Wall {
            fn snapshot(&self, s: &gtk::Snapshot) {
                let o = self.obj();
                let (w, h) = (o.width() as f32, o.height() as f32);
                let color = o.color();
                let faint = color.with_alpha(color.alpha() * 0.28);
                let stone = |x: f32, y: f32, sw: f32, c| {
                    let r = Rect::new(x, y, sw, STONE);
                    let corner = Size::new(1.5, 1.5);
                    s.push_rounded_clip(&gtk::gsk::RoundedRect::new(r, corner, corner, corner, corner));
                    s.append_color(c, &r);
                    s.pop();
                };
                let slot = w / 24.0;
                // two courses of wall, bricks laid in running bond
                for k in 0..2 {
                    let y = h - (k + 1) as f32 * (STONE + GAP) + GAP;
                    let shift = k as f32 * 0.5;
                    for i in -1..24 {
                        let x0 = ((i as f32 + shift) * slot).max(0.0);
                        let x1 = ((i as f32 + 1.0 + shift) * slot - GAP).min(w);
                        if x1 - x0 > 1.0 {
                            stone(x0, y, x1 - x0, &faint);
                        }
                    }
                }
                let base = h - 2.0 * (STONE + GAP);
                let hours = self.hours.borrow();
                let most = hours.iter().copied().max().unwrap_or(0).max(1) as f32;
                let room = ((base - 2.0) / (STONE + GAP)).floor();
                for i in 0..24 {
                    let n = hours.get(i).copied().unwrap_or(0);
                    let stones = if n == 0 { 1 } else { ((n as f32 / most).sqrt() * room).round().max(2.0) as i32 };
                    for k in 0..stones {
                        let y = base - (k + 1) as f32 * (STONE + GAP) + GAP;
                        stone(i as f32 * slot + 1.0, y, slot * 0.72, if n > 0 { &color } else { &faint });
                    }
                }
            }
        }
    }

    glib::wrapper! {
        pub struct Wall(ObjectSubclass<imp::Wall>) @extends gtk::Widget, @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
    }

    impl Wall {
        pub fn new() -> Self {
            glib::Object::new()
        }
        pub fn set_hours(&self, hours: &[u32]) {
            let n: u32 = hours.iter().sum();
            self.imp().hours.replace(hours.to_vec());
            self.update_property(&[gtk::accessible::Property::Label(&format!("Blocked connections in the last 24 hours: {n}"))]);
            self.queue_draw();
        }
    }
}
