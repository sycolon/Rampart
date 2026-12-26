//! Desktop notifications.
use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::{LazyLock, Mutex};
use std::thread;

use rampart_core::APP_ID;
use futures_util::StreamExt;
use zbus::{Connection, MatchRule, MessageStream, Variant};

use crate::digest::Note;
use crate::{Msg, RT};

const NAME: &str = "org.freedesktop.Notifications";

struct Sent {
    /// last notification of each sort, which the next one replaces
    by_tag: HashMap<String, u32>,
    /// address behind each “Block for good” button
    blocks: HashMap<u32, String>,
    tokens: HashMap<u32, String>,
    /// last notification whose button was used; GNOME reports a click twice
    clicked: u32,
}
static SENT: LazyLock<Mutex<Sent>> =
    LazyLock::new(|| Mutex::new(Sent { by_tag: HashMap::new(), blocks: HashMap::new(), tokens: HashMap::new(), clicked: 0 }));
static BUS: LazyLock<Option<Connection>> = LazyLock::new(|| RT.block_on(Connection::session()).ok());

/// Show a note. Ordinary ones replace the previous ordinary one; attacks stay.
pub fn send(n: &Note, tag: &str) {
    let Some(bus) = &*BUS else { return };
    let mut sent = SENT.lock().unwrap_or_else(|e| e.into_inner());
    let old = if tag == "attack" { 0 } else { sent.by_tag.get(tag).copied().unwrap_or(0) };
    let mut actions = vec!["default", "Open", "open", "Show activity"];
    if n.block.is_some() {
        actions.extend(["block", "Block for good"]);
    }
    let mut hints: HashMap<&str, Variant> = HashMap::new();
    hints.insert("desktop-entry", APP_ID.into());
    hints.insert("urgency", Variant::U8(1));
    hints.insert("category", "network".into());
    // the body allows simple markup, so the text must not look like it
    let body = n.body.replace('&', "&amp;").replace('<', "&lt;");
    let done = RT.block_on(bus.call_method(Some(NAME), "/org/freedesktop/Notifications", Some(NAME), "Notify",
                                           &("Rampart", old, APP_ID, n.title.as_str(), body.as_str(), actions, hints, -1i32)));
    let id = done.ok().and_then(|m| m.body().deserialize::<u32>().ok());
    if let Some(id) = id {
        sent.by_tag.insert(tag.into(), id);
        if sent.clicked == id {
            sent.clicked = 0; // a replaced notification can be used again
        }
        match &n.block {
            Some(ip) => sent.blocks.insert(id, ip.clone()),
            None => sent.blocks.remove(&id),
        };
    }
}

/// Wait for clicks on our notifications.
pub fn listen(tx: Sender<Msg>) {
    thread::spawn(move || {
        let Some(bus) = &*BUS else { return };
        let Ok(rule) = MatchRule::builder().msg_type(zbus::message::Type::Signal).interface(NAME).build() else { return };
        let Ok(mut all) = RT.block_on(MessageStream::for_match_rule(rule, bus, None)) else { return };
        while let Some(m) = RT.block_on(all.next()) {
            let Ok(m) = m else { continue };
            let head = m.header();
            let member = head.member().map(|m| m.to_string()).unwrap_or_default();
            let mut sent = SENT.lock().unwrap_or_else(|e| e.into_inner());
            let ours = |s: &Sent, id: &u32| s.by_tag.values().any(|x| x == id) || s.blocks.contains_key(id);
            match member.as_str() {
                "ActivationToken" => {
                    if let Ok((id, token)) = m.body().deserialize::<(u32, String)>() {
                        if ours(&sent, &id) {
                            sent.tokens.insert(id, token);
                        }
                    }
                }
                "ActionInvoked" => {
                    if let Ok((id, action)) = m.body().deserialize::<(u32, String)>() {
                        if ours(&sent, &id) && sent.clicked != id {
                            sent.clicked = id;
                            let ip = sent.blocks.get(&id).cloned().unwrap_or_default();
                            let token = sent.tokens.remove(&id);
                            let _ = tx.send(Msg::Button(ip, action, token));
                        }
                    }
                }
                "NotificationClosed" => {
                    if let Ok((id, _)) = m.body().deserialize::<(u32, u32)>() {
                        sent.blocks.remove(&id);
                        sent.tokens.remove(&id);
                    }
                }
                _ => {}
            }
        }
    });
}
