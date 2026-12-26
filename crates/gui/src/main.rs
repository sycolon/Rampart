//! Rampart's window. It runs as the ordinary user and has no special rights.
mod client;
mod dialogs;
mod pages;
mod widgets;

use std::cell::{Cell, OnceCell, RefCell};
use std::process::Command;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib::{self, clone, ExitCode, SignalHandlerId};
use gtk::{gdk, gio};
use rampart_core::common::{fail, Error, Res};
use rampart_core::model::{Profile, State};
use rampart_core::prefs::Prefs;
use rampart_core::{gufwfile, APP_ID, TRAY_ID, VERSION, WEBSITE};
use serde_json::{json, Value};

use client::Client;
use pages::{Pages, NAV};

/// An application from data/apps.txt.
pub struct App {
    pub title: &'static str,
    pub about: &'static str,
    /// (ports, tcp | udp | both)
    pub ports: Vec<(&'static str, &'static str)>,
    pub advice: &'static str,
}

fn read_apps(text: &'static str) -> Vec<App> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split('|').map(str::trim);
            let (title, about, ports) = (f.next()?, f.next()?, f.next()?);
            let ports = ports.split(',').map(str::trim).map(|p| p.split_once('/').unwrap_or((p, "both"))).collect();
            Some(App { title, about, ports, advice: f.next().unwrap_or("") })
        })
        .collect()
}

pub struct Ui {
    pub win: adw::ApplicationWindow,
    pub client: Client,
    pub prefs: RefCell<Prefs>,
    pub apps: &'static [App],
    pub countries: Vec<(&'static str, &'static str)>,
    /// counts failed changes, so that rows are redrawn with their real state
    pub epoch: Cell<u32>,
    state: RefCell<Option<Rc<State>>>,
    pages: OnceCell<Pages>,
    root: gtk::Stack,
    stack: gtk::Stack,
    nav: gtk::ListBox,
    heading: adw::WindowTitle,
    split: adw::NavigationSplitView,
    banner: adw::Banner,
    spin: gtk::Spinner,
    toasts: adw::ToastOverlay,
    wait: adw::StatusPage,
    retry: gtk::Button,
    profile: gtk::DropDown,
    profile_id: OnceCell<SignalHandlerId>,
}

thread_local!(static UI: OnceCell<Rc<Ui>> = const { OnceCell::new() });

/// The one window. Only used after it was built.
pub fn ui() -> Rc<Ui> {
    UI.with(|u| u.get().expect("the window is not built yet").clone())
}

impl Ui {
    fn build(app: &adw::Application) {
        let nav = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::Single).css_classes(["navigation-sidebar"]).build();
        for (key, title) in NAV {
            let b = gtk::Box::builder().spacing(12).margin_start(6).build();
            b.append(&gtk::Image::from_icon_name(&format!("rampart-{key}-symbolic")));
            b.append(&gtk::Label::builder().label(title).xalign(0.0).build());
            let r = gtk::ListBoxRow::builder().child(&b).build();
            r.update_property(&[gtk::accessible::Property::Label(title)]);
            nav.append(&r);
        }
        let profile = gtk::DropDown::builder().tooltip_text("Active profile").margin_start(12).margin_end(12).margin_bottom(12).build();
        let side = adw::ToolbarView::builder().content(&gtk::ScrolledWindow::builder().child(&nav).vexpand(true).build()).build();
        side.add_top_bar(&adw::HeaderBar::new());
        side.add_bottom_bar(&profile);

        let heading = adw::WindowTitle::new("Overview", "");
        let menu = gio::Menu::new();
        menu.append(Some("Website"), Some("app.website"));
        menu.append(Some("About Rampart"), Some("app.about"));
        let spin = gtk::Spinner::new();
        let bar = adw::HeaderBar::builder().title_widget(&heading).build();
        bar.pack_end(&gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).tooltip_text("Main menu").primary(true).build());
        bar.pack_end(&spin);
        let banner = adw::Banner::builder().title("Lockdown is on. This computer has no network").button_label("End lockdown").build();
        banner.connect_button_clicked(|_| ui().run("set_lockdown", json!({"on": false}), "Network is back"));
        let stack = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).transition_duration(120).build();
        let content = adw::ToolbarView::builder().content(&stack).build();
        content.add_top_bar(&bar);
        content.add_top_bar(&banner);
        let split = adw::NavigationSplitView::builder()
            .sidebar(&adw::NavigationPage::new(&side, "Rampart"))
            .content(&adw::NavigationPage::new(&content, "Content"))
            .min_sidebar_width(210.0).max_sidebar_width(250.0).build();

        let retry = widgets::button("Unlock", &["pill", "suggested-action"], || ui().connect_helper());
        retry.set_halign(gtk::Align::Center);
        let wait = adw::StatusPage::builder().icon_name(APP_ID).title("Rampart").child(&retry).build();
        let locked = adw::ToolbarView::builder().content(&wait).build();
        locked.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
        let root = gtk::Stack::new();
        root.add_named(&locked, Some("wait"));
        root.add_named(&split, Some("main"));
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&root));
        let win = adw::ApplicationWindow::builder().application(app).title("Rampart").default_width(980).default_height(760)
            .width_request(360).height_request(420).content(&toasts).build();
        let narrow = adw::Breakpoint::new(adw::BreakpointCondition::new_length(adw::BreakpointConditionLengthType::MaxWidth, 680.0, adw::LengthUnit::Sp));
        narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
        win.add_breakpoint(narrow);

        let me = Rc::new(Ui {
            win, client: Client::new(), prefs: RefCell::new(Prefs::load()),
            apps: Box::leak(read_apps(include_str!("../../../data/apps.txt")).into_boxed_slice()),
            countries: include_str!("../../../data/countries.txt").lines().filter_map(|l| l.split_once(' ')).collect(),
            epoch: Cell::new(0), state: RefCell::new(None), pages: OnceCell::new(), root, stack, nav, heading, split, banner, spin, toasts, wait,
            retry, profile, profile_id: OnceCell::new(),
        });
        let _ = UI.with(|u| u.set(me.clone()));
        let pages = Pages::new();
        for (key, _) in NAV {
            me.stack.add_named(pages.widget(key), Some(key));
        }
        let _ = me.pages.set(pages);
        me.nav.connect_row_activated(|_, r| ui().go(NAV[r.index().clamp(0, NAV.len() as i32 - 1) as usize].0));
        let _ = me.profile_id.set(me.profile.connect_selected_notify(|d| {
            let s = ui().state();
            if let Some(n) = s.profiles.get(d.selected() as usize).filter(|n| **n != s.profile) {
                ui().run("switch_profile", json!({"name": n}), &format!("Switched to {n}"));
            }
        }));
        me.start_tray();
        me.connect_helper();
        glib::timeout_add_seconds_local(5, || {
            let u = ui();
            if u.state.borrow().is_some() && u.win.is_active() && !u.client.busy() {
                u.refresh(false);
            }
            glib::ControlFlow::Continue
        });
    }

    // ------------------------------------------------------------ helper

    pub fn state(&self) -> Rc<State> {
        self.state.borrow().clone().unwrap_or_default()
    }

    fn connect_helper(&self) {
        self.wait.set_description(Some("Changing the firewall needs your administrator password."));
        self.retry.set_visible(false);
        self.refresh(true);
    }

    pub fn lost(&self, code: i32) {
        self.state.replace(None);
        self.root.set_visible_child_name("wait");
        self.spin.stop();
        self.wait.set_description(Some(if code == 126 || code == 127 {
            "Rampart needs your password to read and change the firewall."
        } else {
            "The connection to the firewall was interrupted."
        }));
        self.retry.set_visible(true);
    }

    fn refresh(&self, all: bool) {
        self.client.call("state", json!({}), |r| match r.and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string())) {
            Ok(s) => ui().show(s),
            Err(e) => ui().failed(&e),
        });
        let page = self.page();
        if all || page == "overview" || page == "activity" {
            self.client.call("activity", json!({}), |r| {
                if let (Some(a), Some(p)) = (r.ok().and_then(|v| serde_json::from_value(v).ok()), ui().pages.get()) {
                    p.activity(a);
                }
            });
        }
        if all || page == "settings" {
            self.client.call("backups", json!({}), |r| {
                if let (Some(b), Some(p)) = (r.ok().and_then(|v| serde_json::from_value::<Vec<_>>(v).ok()), ui().pages.get()) {
                    p.settings.show_backups(&b);
                }
            });
        }
    }

    /// Ask the helper for a change, then show the new state.
    pub fn run(&self, op: &str, args: Value, toast: &str) {
        self.spin.start();
        let toast = toast.to_string();
        self.client.call(op, args, move |r| {
            let u = ui();
            u.spin.stop();
            match r {
                Ok(v) => match v["note"].as_str() {
                    Some(note) => u.failed_with("Almost done", note),
                    None if !toast.is_empty() => u.toast(&toast),
                    None => {}
                },
                Err(e) => {
                    u.epoch.set(u.epoch.get() + 1);
                    u.failed(&e);
                }
            }
            u.refresh(false);
        });
    }

    fn show(&self, s: State) {
        let names: Vec<&str> = s.profiles.iter().map(String::as_str).collect();
        if let Some(id) = self.profile_id.get() {
            self.profile.block_signal(id);
            if self.state.borrow().as_ref().is_none_or(|old| old.profiles != s.profiles) {
                self.profile.set_model(Some(&gtk::StringList::new(&names)));
            }
            self.profile.set_selected(names.iter().position(|n| *n == s.profile).unwrap_or(0) as u32);
            self.profile.unblock_signal(id);
        }
        self.banner.set_revealed(s.lockdown);
        self.state.replace(Some(Rc::new(s)));
        self.update_now();
        if self.root.visible_child_name().as_deref() == Some("wait") {
            self.root.set_visible_child_name("main");
            self.go(&self.page());
        }
    }

    /// Redraw the pages from the state we already have.
    pub fn update_now(&self) {
        if let Some(p) = self.pages.get() {
            p.update(&self.state());
        }
    }

    // ------------------------------------------------------------ messages

    pub fn failed(&self, text: &str) {
        if text.chars().count() > 90 { self.failed_with("That didn't work", text) } else { self.toast(text) }
    }
    fn failed_with(&self, title: &str, text: &str) {
        let d = adw::AlertDialog::new(Some(title), Some(text));
        d.add_response("ok", "OK");
        d.present(Some(&self.win));
    }
    pub fn toast(&self, text: &str) {
        self.toasts.add_toast(adw::Toast::builder().use_markup(false).title(text).timeout(4).build());
    }

    // ------------------------------------------------------------ navigation

    fn page(&self) -> String {
        self.stack.visible_child_name().map_or("overview".into(), Into::into)
    }

    pub fn go(&self, page: &str) {
        let Some(i) = NAV.iter().position(|n| n.0 == page) else { return };
        self.nav.select_row(self.nav.row_at_index(i as i32).as_ref());
        self.heading.set_title(NAV[i].1);
        self.stack.set_visible_child_name(page);
        self.split.set_show_content(true);
        if self.state.borrow().is_some() && (page == "activity" || page == "settings") && !self.client.busy() {
            self.refresh(false);
        }
    }

    // ------------------------------------------------------------ preferences and tray

    pub fn set_prefs(&self, change: impl FnOnce(&mut Prefs)) {
        // the tray menu can change them too, so start from what is saved
        let mut p = Prefs::load();
        change(&mut p);
        if let Err(e) = p.save() {
            self.failed(&e.0);
        }
        self.prefs.replace(p);
        self.update_now();
        self.tell_tray();
        self.start_tray();
    }

    /// Start the icon; if it is already there, the new one ends by itself.
    fn start_tray(&self) {
        if self.prefs.borrow().tray && std::env::var_os("RAMPART_NO_TRAY").is_none() {
            let beside = std::env::current_exe().ok().map(|p| p.with_file_name("rampart-tray")).filter(|p| p.exists());
            if let Ok(mut c) = Command::new(beside.unwrap_or("rampart-tray".into())).spawn() {
                std::thread::spawn(move || c.wait());
            }
        }
    }
    fn tell_tray(&self) {
        gio::bus_get(gio::BusType::Session, gio::Cancellable::NONE, |bus| {
            if let Ok(bus) = bus {
                bus.call(Some(TRAY_ID), "/io/rampart/Tray", "io.rampart.Tray1", "Reload", None, None, gio::DBusCallFlags::NO_AUTO_START, 2000,
                         gio::Cancellable::NONE, |_| {});
            }
        });
    }

    // ------------------------------------------------------------ files

    pub fn save_profile(&self, name: &str) {
        let file = format!("{name}.rampart.json");
        self.client.call("get_profile", json!({"name": name}), move |r| {
            let data = match r {
                Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                Err(e) => return ui().failed(&e),
            };
            let d = gtk::FileDialog::builder().initial_name(file).build();
            d.save(Some(&ui().win), gio::Cancellable::NONE, move |f| {
                let Ok(f) = f else { return };
                match f.replace_contents(data.as_bytes(), None, false, gio::FileCreateFlags::PRIVATE, gio::Cancellable::NONE) {
                    Ok(_) => ui().toast("Profile exported"),
                    Err(e) => ui().failed(&format!("Could not save the file: {}", e.message())),
                }
            });
        });
    }

    pub fn open_profile(&self) {
        let d = gtk::FileDialog::builder().title("Import a Rampart or Gufw profile").build();
        d.open(Some(&self.win), gio::Cancellable::NONE, |f| {
            let Ok(f) = f else { return };
            let read = || -> Res<Profile> {
                let info = f.query_info("standard::size", gio::FileQueryInfoFlags::NONE, gio::Cancellable::NONE).map_err(|e| Error(e.message().into()))?;
                if info.size() > 5_000_000 {
                    return fail("This file is too large to be a profile");
                }
                let (bytes, _) = f.load_contents(gio::Cancellable::NONE).map_err(|e| Error(e.message().into()))?;
                let text = std::str::from_utf8(&bytes).map_err(|_| Error("This file is not a Rampart or Gufw profile".into()))?;
                serde_json::from_str(text).or_else(|_| gufwfile::load(text))
            };
            match read() {
                Ok(p) => {
                    let name: String = f.basename().and_then(|b| b.to_str().map(|b| b.split('.').next().unwrap_or("").chars().take(30).collect())).unwrap_or_default();
                    let name = if name.is_empty() { "Imported".into() } else { name };
                    ui().run("import_profile", json!({"name": name, "data": p}), "Profile imported. Choose “Use” to switch to it");
                }
                Err(e) => ui().failed(&e.0),
            }
        });
    }
}

fn about(win: &impl IsA<gtk::Widget>) -> adw::AboutDialog {
    let d = adw::AboutDialog::builder()
        .application_name("Rampart")
        .application_icon(APP_ID)
        .version(VERSION)
        .comments("Advanced Ubuntu Linux Firewall GUI Application")
        .developer_name("Abdullah Alkhatib")
        .developers(["Abdullah Alkhatib https://github.com/sycolon"])
        .copyright("© 2026 Abdullah Alkhatib")
        .license_type(gtk::License::MitX11)
        .website(WEBSITE)
        .issue_url(format!("{WEBSITE}/issues"))
        .build();
    d.add_link("Source code", WEBSITE);
    d.add_acknowledgement_section(Some("Built on"), &["ufw https://launchpad.net/ufw", "nftables https://netfilter.org/projects/nftables/",
                                                      "GTK and libadwaita https://www.gtk.org"]);
    d.add_acknowledgement_section(Some("Inspired by"), &["Gufw https://github.com/costales/gufw"]);
    d.present(Some(win));
    d
}

fn main() -> ExitCode {
    if unsafe { libc::geteuid() } == 0 && std::env::var_os("RAMPART_HELPER").is_none() {
        eprintln!("Start Rampart as your normal user, without sudo. It asks for your password when needed.");
        return ExitCode::FAILURE;
    }
    let app = adw::Application::builder().application_id(APP_ID).flags(gio::ApplicationFlags::HANDLES_COMMAND_LINE).build();
    app.add_main_option("page", b'p'.into(), glib::OptionFlags::NONE, glib::OptionArg::String, "Open a page, for example rules or activity", Some("PAGE"));
    app.add_main_option("version", b'v'.into(), glib::OptionFlags::NONE, glib::OptionArg::None, "Show the version", None);
    app.connect_handle_local_options(|_, o| {
        if o.contains("version") {
            println!("Rampart {VERSION}");
            return std::ops::ControlFlow::Break(ExitCode::SUCCESS);
        }
        std::ops::ControlFlow::Continue(())
    });
    app.connect_startup(|app| {
        let css = gtk::CssProvider::new();
        css.load_from_string(include_str!("style.css"));
        if let Some(d) = gdk::Display::default() {
            gtk::style_context_add_provider_for_display(&d, &css, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
            if let Ok(dir) = std::env::var("RAMPART_ICONS") {
                gtk::IconTheme::for_display(&d).add_search_path(dir);
            }
        }
        let act = |name: &str, f: fn(&adw::Application)| {
            let a = gio::SimpleAction::new(name, None);
            a.connect_activate(clone!(#[weak] app, move |_, _| f(&app)));
            app.add_action(&a);
        };
        act("about", |_| { about(&ui().win); });
        act("website", |_| gtk::UriLauncher::new(WEBSITE).launch(Some(&ui().win), gio::Cancellable::NONE, |_| {}));
        act("quit", |app| app.quit());
        app.set_accels_for_action("app.quit", &["<Control>q"]);
    });
    app.connect_command_line(|app, line| {
        if app.active_window().is_none() {
            Ui::build(app);
        }
        if let Ok(Some(page)) = line.options_dict().lookup::<String>("page") {
            ui().go(&page);
        }
        ui().win.present();
        #[cfg(feature = "shots")]
        shots::begin();
        ExitCode::SUCCESS
    });
    app.run()
}

#[cfg(feature = "shots")]
#[path = "../../../tests/shots.rs"]
mod shots;

#[cfg(test)]
mod tests {
    use rampart_core::model::Rule;
    use rampart_core::ufw;

    #[test]
    fn every_application_makes_valid_rules() {
        let apps = super::read_apps(include_str!("../../../data/apps.txt"));
        assert!(apps.len() > 150);
        for a in &apps {
            assert!(!a.title.is_empty() && !a.about.is_empty() && !a.ports.is_empty(), "{}", a.title);
            for (ports, proto) in &a.ports {
                let r = Rule { proto: proto.to_string(), to_port: ports.to_string(), comment: a.title.into(), ..Default::default() };
                for x in ufw::split(&r) {
                    ufw::check_rule(&x).unwrap_or_else(|e| panic!("{}: {e}", a.title));
                }
            }
        }
    }
}
