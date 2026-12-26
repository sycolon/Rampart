//! Rampart's icon in the top bar, and its notifications.
//!
//! Runs as the ordinary user and has no rights of its own. It listens to
//! rampart-watch.service; changes go through pkexec, which asks for the
//! password.
mod digest;
mod notify;

use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::LazyLock;
use std::thread;
use std::time::{Duration, Instant};

use ksni::menu::{CheckmarkItem, RadioGroup, RadioItem, StandardItem, Submenu};
use ksni::{MenuItem, TrayMethods};
use rampart_core::model::{Notice, Status};
use rampart_core::prefs::Prefs;
use rampart_core::text::thousands;
use rampart_core::{HELPER, TRAY_ID, WATCH_SOCKET};
use serde_json::{json, Value};

use digest::{Digest, Note};

/// D-Bus runs on this one background thread; the rest of the program waits
/// on ordinary channels.
pub static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().expect("no background thread")
});

/// Everything that can wake the main loop.
pub enum Msg {
    Notice(Notice),
    Lost,
    /// the preferences were changed, here or in the window
    Reload,
    /// a button in a notification: (address to block or "", action, window token)
    Button(String, String, Option<String>),
    Quit,
}

const NOTIFY: [(&str, &str); 3] = [("all", "Everything"), ("attacks", "Only attacks"), ("off", "None")];

struct Icon {
    tx: Sender<Msg>,
    status: Option<Status>,
    notify: String,
    alert: bool,
}

/// Open the window, or bring it to the front.
pub fn open(page: &str, token: Option<String>) {
    let mut c = Command::new("rampart");
    c.args(["--page", page]);
    if let Some(t) = token {
        c.env("XDG_ACTIVATION_TOKEN", &t).env("DESKTOP_STARTUP_ID", t);
    }
    thread::spawn(move || c.status());
}

/// One change as administrator. Runs beside the tray because the password
/// dialog can stay open for a while.
pub fn change(tx: &Sender<Msg>, op: &'static str, args: Value) {
    let tx = tx.clone();
    thread::spawn(move || {
        let done = Command::new("pkexec").args([HELPER, "do", op, &args.to_string()]).output();
        if op == "block_address" && done.as_ref().is_ok_and(|o| o.status.success()) {
            let body = format!("No traffic from or to {} any more. You can undo this in Rampart.", args["ip"].as_str().unwrap_or(""));
            notify::send(&Note { title: "Address blocked".into(), body, block: None, attack: false }, "state");
        }
        let text = match done {
            // 126 and 127: the password dialog was closed or refused
            Ok(o) if o.status.success() || matches!(o.status.code(), Some(126 | 127)) => String::new(),
            Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
            Err(e) => e.to_string(),
        };
        if !text.is_empty() {
            notify::send(&Note { title: "That didn't work".into(), body: text, block: None, attack: false }, "error");
        }
        // puts a check mark back that was only clicked, not confirmed
        let _ = tx.send(Msg::Reload);
    });
}

fn state_words(s: &Option<Status>) -> String {
    match s {
        None => "Not connected to the firewall".into(),
        Some(s) if s.lockdown => "Locked down: no network".into(),
        Some(s) if !s.active => "Firewall is off".into(),
        Some(s) if !s.shield => "Firewall is on, Shield is off".into(),
        Some(_) => "Protected".into(),
    }
}

impl ksni::Tray for Icon {
    // GNOME opens the menu on a click, like every other icon there
    const MENU_ON_ACTIVATE: bool = false;

    fn id(&self) -> String {
        "rampart".into()
    }
    fn title(&self) -> String {
        "Rampart".into()
    }
    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }
    fn activate(&mut self, _x: i32, _y: i32, token: Option<String>) {
        open("overview", token);
    }
    fn icon_name(&self) -> String {
        match &self.status {
            Some(s) if s.lockdown => "rampart-tray-lock-symbolic",
            Some(s) if s.active && self.alert => "rampart-tray-alert-symbolic",
            Some(s) if s.active => "rampart-tray-symbolic",
            _ => "rampart-tray-off-symbolic",
        }
        .into()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "Rampart".into(), description: state_words(&self.status), ..Default::default() }
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        let label = |text: String| -> MenuItem<Self> { StandardItem { label: text, enabled: false, ..Default::default() }.into() };
        let mut m = vec![label(state_words(&self.status))];
        if let Some(s) = &self.status {
            m.push(label(match s.blocked {
                0 => "Nothing blocked since start-up".into(),
                n => format!("{} blocked since start-up", thousands(n)),
            }));
        }
        m.push(MenuItem::Separator);
        m.push(StandardItem { label: "Open Rampart".into(), activate: Box::new(|_, t| open("overview", t)), ..Default::default() }.into());
        m.push(StandardItem { label: "Show activity".into(), activate: Box::new(|_, t| open("activity", t)), ..Default::default() }.into());
        m.push(MenuItem::Separator);
        if let Some(s) = &self.status {
            let (on, lock) = (s.active, s.lockdown);
            m.push(CheckmarkItem {
                label: "Firewall".into(), checked: on,
                activate: Box::new(move |t: &mut Self, _| change(&t.tx, "set_enabled", json!({"on": !on}))),
                ..Default::default()
            }.into());
            m.push(CheckmarkItem {
                label: "Lockdown (no network)".into(), checked: lock,
                activate: Box::new(move |t: &mut Self, _| change(&t.tx, "set_lockdown", json!({"on": !lock}))),
                ..Default::default()
            }.into());
            let names = s.profiles.clone();
            m.push(Submenu {
                // underscores would be read as keyboard shortcuts
                label: format!("Profile: {}", s.profile.replace('_', "__")),
                submenu: vec![RadioGroup {
                    selected: s.profiles.iter().position(|p| *p == s.profile).unwrap_or(0),
                    select: Box::new(move |t: &mut Self, i, _| {
                        if let Some(n) = names.get(i) {
                            change(&t.tx, "switch_profile", json!({"name": n}));
                        }
                    }),
                    options: s.profiles.iter().map(|p| RadioItem { label: p.replace('_', "__"), ..Default::default() }).collect(),
                }.into()],
                ..Default::default()
            }.into());
        }
        m.push(Submenu {
            label: "Notifications".into(),
            submenu: vec![RadioGroup {
                selected: NOTIFY.iter().position(|n| n.0 == self.notify).unwrap_or(0),
                select: Box::new(|t: &mut Self, i, _| {
                    let _ = Prefs { notify: NOTIFY[i.min(2)].0.into(), ..Prefs::load() }.save();
                    let _ = t.tx.send(Msg::Reload);
                }),
                options: NOTIFY.iter().map(|n| RadioItem { label: n.1.into(), ..Default::default() }).collect(),
            }.into()],
            ..Default::default()
        }.into());
        m.push(MenuItem::Separator);
        m.push(StandardItem {
            label: "Quit icon and notifications".into(),
            activate: Box::new(|t: &mut Self, _| { let _ = t.tx.send(Msg::Quit); }),
            ..Default::default()
        }.into());
        m
    }
}

/// Lets the window tell us about changed preferences.
struct Service(std::sync::Mutex<Sender<Msg>>);
impl Service {
    fn say(&self, m: Msg) {
        let _ = self.0.lock().unwrap_or_else(|e| e.into_inner()).send(m);
    }
}
#[zbus::interface(name = "io.rampart.Tray1")]
impl Service {
    fn reload(&self) {
        self.say(Msg::Reload);
    }
    fn quit(&self) {
        self.say(Msg::Quit);
    }
}

/// Follow the watcher, and come back when it restarts.
fn listen(tx: Sender<Msg>) {
    loop {
        if let Ok(s) = UnixStream::connect(WATCH_SOCKET) {
            for line in BufReader::new(s).lines() {
                let Ok(line) = line else { break };
                if let Ok(n) = serde_json::from_str(&line) {
                    if tx.send(Msg::Notice(n)).is_err() {
                        return;
                    }
                }
            }
            if tx.send(Msg::Lost).is_err() {
                return;
            }
        }
        thread::sleep(Duration::from_secs(5));
    }
}

fn main() {
    let mut prefs = Prefs::load();
    if !prefs.tray {
        return;
    }
    let (tx, rx) = mpsc::channel();
    // the name also makes sure that there is only one icon
    let service = Service(std::sync::Mutex::new(tx.clone()));
    let bus = RT.block_on(
        zbus::connection::Builder::session()
            .serve_at("/io/rampart/Tray", service)
            .name(TRAY_ID)
            .allow_name_replacements(false)
            .replace_existing_names(false)
            .build(),
    );
    let bus = match bus {
        Ok(b) => b,
        Err(zbus::Error::NameTaken) => return,
        Err(e) => {
            eprintln!("rampart-tray: {e}");
            std::process::exit(1);
        }
    };
    // the session ended: without this, the program would outlive a logout
    let t = tx.clone();
    RT.spawn(async move {
        bus.closed().await;
        let _ = t.send(Msg::Quit);
    });
    notify::listen(tx.clone());
    let t = tx.clone();
    thread::spawn(move || listen(t));
    let icon = Icon { tx: tx.clone(), status: None, notify: prefs.notify.clone(), alert: false };
    // at login the top bar may not be ready yet; the icon appears when it is
    let handle = match RT.block_on(icon.assume_sni_available(true).spawn()) {
        Ok(h) => Some(h),
        Err(e) => {
            eprintln!("rampart-tray: no icon: {e}"); // notifications still work
            None
        }
    };
    let update = |f: &mut dyn FnMut(&mut Icon)| {
        if let Some(h) = &handle {
            RT.block_on(h.update(f));
        }
    };

    let mut digest = Digest::default();
    let mut calm: Option<Instant> = None; // when the alert icon goes back to normal
    let mut was_on: Option<bool> = None;
    loop {
        let wake = [digest.due(), calm].into_iter().flatten().min();
        let msg = match wake {
            Some(t) => match rx.recv_timeout(t.saturating_duration_since(Instant::now())) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(_) => return,
            },
            None => match rx.recv() {
                Ok(m) => Some(m),
                Err(_) => return,
            },
        };
        let now = Instant::now();
        if calm.is_some_and(|t| t <= now) {
            calm = None;
            update(&mut |i| i.alert = false);
        }
        let level = prefs.notify.clone();
        let tell = |n: &Note, tag: &str| match level.as_str() {
            "off" => {}
            "attacks" if !n.attack => {}
            _ => notify::send(n, tag),
        };
        match msg {
            Some(Msg::Notice(Notice::Status(s))) => {
                if was_on == Some(true) && !s.active {
                    tell(&Note { title: "The firewall was turned off".into(), body: "This computer accepts connections from the network.".into(),
                                 block: None, attack: true }, "state");
                }
                was_on = Some(s.active);
                update(&mut |i| i.status = Some(s.clone()));
            }
            Some(Msg::Notice(Notice::Event { event, ban })) => {
                update(&mut |i| if let Some(s) = &mut i.status { s.blocked += 1 });
                if let Some(n) = digest.push(event, ban, now) {
                    tell(&n, "attack");
                    calm = Some(now + Duration::from_secs(120));
                    update(&mut |i| i.alert = true);
                }
            }
            Some(Msg::Notice(Notice::Port { name, port })) => {
                let who = if name.is_empty() { "A program".into() } else { name };
                tell(&Note { title: "New open port".into(), body: format!("{who} now accepts connections from the network on port {port}."),
                             block: None, attack: true }, "port");
            }
            Some(Msg::Lost) => update(&mut |i| i.status = None),
            Some(Msg::Reload) => {
                prefs = Prefs::load();
                if !prefs.tray {
                    return;
                }
                update(&mut |i| i.notify = prefs.notify.clone());
            }
            Some(Msg::Button(ip, action, token)) => match action.as_str() {
                "block" => change(&tx, "block_address", json!({"ip": ip})),
                _ => open("activity", token),
            },
            Some(Msg::Quit) => return,
            None => {}
        }
        if let Some(n) = digest.take(now) {
            tell(&n, "blocked");
        }
    }
}
