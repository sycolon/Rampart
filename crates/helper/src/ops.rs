//! The operations the window and the tray can ask for.
use std::fs;

use indexmap::IndexMap;
use rampart_core::common::*;
use rampart_core::model::*;
use rampart_core::{audit, harden, lists, shield, ufw, watch};
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};

use crate::backup;

pub const READ_ONLY: [&str; 3] = ["activity", "backups", "get_profile"];

/// The arguments of one call. Missing, mistyped and extra ones are refused.
struct Args(Map<String, Value>);
impl Args {
    fn opt<T: DeserializeOwned>(&mut self, key: &str) -> Res<Option<T>> {
        match self.0.shift_remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v).map(Some).map_err(|_| Error(format!("The value for “{key}” can't be used"))),
        }
    }
    fn get<T: DeserializeOwned>(&mut self, key: &str) -> Res<T> {
        self.opt(key)?.ok_or(Error("Something is missing in this request".into()))
    }
    fn end(self) -> Res<()> {
        if self.0.is_empty() { Ok(()) } else { fail("Unknown operation") }
    }
}

macro_rules! args {
    ($a:ident) => { $a.end()?; };
    ($a:ident, $($name:ident : $t:ty),+) => { $(let $name: $t = $a.get(stringify!($name))?;)+ $a.end()?; };
}

pub fn call(cfg: &mut Config, name: &str, args: Value) -> Res<Value> {
    let Value::Object(map) = args else { return fail("Unknown operation") };
    let mut a = Args(map);
    match name {
        "state" => {
            args!(a);
            return json_of(&state(cfg));
        }
        "activity" => {
            args!(a);
            return json_of(&watch::summary(watch::events(2000), backup::now() as f64));
        }
        "backups" => {
            args!(a);
            return json_of(&backup::list());
        }
        "restore_backup" => {
            args!(a, id: String);
            backup::restore(cfg, &id)?;
            refresh(cfg)?;
        }
        "set_enabled" => {
            args!(a, on: bool);
            ufw::set_enabled(on)?;
            refresh(cfg)?;
        }
        "set_policy" => {
            args!(a, which: String, value: String);
            ufw::set_policy(&which, &value)?;
        }
        "set_ipv6" => {
            args!(a, on: bool);
            ufw::set_ipv6(on)?;
            harden::reapply(&cfg.harden);
        }
        "set_loglevel" => {
            args!(a, level: String);
            ufw::set_loglevel(&level)?;
        }
        "set_lockdown" => {
            args!(a, on: bool);
            shield::set_lockdown(on)?;
        }

        "add_rules" => {
            let first = a.opt::<bool>("first")?.unwrap_or(false);
            args!(a, rules: Vec<Rule>);
            if rules.is_empty() || rules.len() > 100 {
                return fail("Nothing to add");
            }
            let mut checked = rules.iter().flat_map(ufw::split).map(|r| ufw::check_rule(&r)).collect::<Res<Vec<_>>>()?;
            if first {
                checked.reverse();
            }
            // of several rules, those that exist already are simply skipped
            checked.retain(|r| !ufw::exists(r));
            if checked.is_empty() {
                return fail("This rule already exists");
            }
            ufw::transaction(|| checked.iter().try_for_each(|r| ufw::add_rule(r, first.then_some(0))))?;
        }
        "delete_rule" => {
            args!(a, raw: String);
            backup::save(cfg, "Before deleting a rule")?;
            ufw::delete_rule(&raw)?;
        }
        "replace_rule" => {
            args!(a, raw: String, rule: Rule);
            let new = ufw::split(&rule).iter().map(ufw::check_rule).collect::<Res<Vec<_>>>()?;
            ufw::transaction(|| {
                ufw::replace_rule(&raw, &new[0])?;
                new[1..].iter().try_for_each(|r| ufw::add_rule(r, None))
            })?;
        }
        "move_rule" => {
            args!(a, raw: String, to: usize);
            ufw::move_rule(&raw, to)?;
        }
        // switch a rule off without losing it
        "park_rule" => {
            args!(a, raw: String);
            let (_, mut r) = ufw::delete_rule(&raw)?;
            r.raw.clear();
            profile(cfg).parked.push(r);
        }
        "unpark_rule" => {
            args!(a, index: usize);
            let Some(r) = profile(cfg).parked.get(index).cloned() else { return fail("That rule is gone") };
            ufw::add_rule(&ufw::check_rule(&r)?, None)?;
            profile(cfg).parked.remove(index);
        }
        "drop_parked" => {
            args!(a, index: usize);
            if index >= profile(cfg).parked.len() {
                return fail("That rule is gone");
            }
            backup::save(cfg, "Before deleting a rule")?;
            profile(cfg).parked.remove(index);
        }
        "reset_rules" => {
            args!(a);
            backup::save(cfg, "Before removing all rules")?;
            ufw::load(&ufw::get_policies(), &[])?;
            profile(cfg).parked.clear();
        }

        "set_shield" => {
            args!(a, changes: Value);
            let new = shield::merge(&profile(cfg).shield, &changes)?;
            profile(cfg).shield = new;
            refresh(cfg)?;
        }
        "block_address" | "trust_address" => {
            let on = a.opt::<bool>("on")?.unwrap_or(true);
            args!(a, ip: String);
            address(cfg, name == "block_address", &ip, on)?;
        }
        "unban" => {
            args!(a, ip: String);
            shield::unban(&ip)?;
        }
        "set_list" => {
            args!(a, key: String, on: bool);
            set_list(cfg, &key, on)?;
        }
        "set_list_options" => {
            let (out, auto) = (a.opt::<bool>("out")?, a.opt::<bool>("auto")?);
            args!(a);
            cfg.lists_auto = auto.unwrap_or(cfg.lists_auto);
            if let Some(on) = out {
                cfg.lists_out = on;
                refresh(cfg)?;
            }
        }
        "update_lists" => {
            args!(a);
            update_lists(cfg)?;
        }

        "set_harden" => {
            args!(a, changes: IndexMap<String, bool>);
            if let Some(note) = set_harden(cfg, &changes)? {
                return Ok(json!({"note": note}));
            }
        }
        "set_ssh" => {
            args!(a, key: String, on: bool);
            harden::set_ssh(&key, on, &mut cfg.ssh)?;
        }
        "set_updates" => {
            args!(a, on: bool);
            harden::set_updates(on)?;
        }
        "protect" => {
            let keep = a.opt::<bool>("keep_ssh")?.unwrap_or(false);
            args!(a);
            let notes = protect(cfg, keep)?;
            if !notes.is_empty() {
                return Ok(json!({"note": notes.join("\n")}));
            }
        }

        "switch_profile" => {
            args!(a, name: String);
            let Some(p) = cfg.profiles.get(&name).cloned() else { return fail("That profile is gone") };
            if name != cfg.profile {
                sync(cfg);
                crate::save_config(cfg)?;
                ufw::load(&p.policies, &p.rules)?;
                cfg.profile = name;
                refresh(cfg)?;
            }
        }
        "add_profile" => {
            let copy = a.opt::<bool>("copy")?.unwrap_or(true);
            args!(a, name: String);
            let name = check_profile_name(&name)?;
            if taken(cfg, &name, None) {
                return fail("A profile with this name already exists");
            }
            room(cfg)?;
            sync(cfg);
            let p = if copy {
                profile(cfg).clone()
            } else {
                Profile { shield: Shield { enabled: true, ..Default::default() }, ..Default::default() }
            };
            cfg.profiles.insert(name, p);
        }
        "rename_profile" => {
            args!(a, name: String, new: String);
            let new = check_profile_name(&new)?;
            if !cfg.profiles.contains_key(&name) {
                return fail("That profile is gone");
            }
            if taken(cfg, &new, Some(&name)) {
                return fail("A profile with this name already exists");
            }
            cfg.profiles = std::mem::take(&mut cfg.profiles).into_iter().map(|(k, v)| (if k == name { new.clone() } else { k }, v)).collect();
            if cfg.profile == name {
                cfg.profile = new;
            }
        }
        "delete_profile" => {
            args!(a, name: String);
            if name == cfg.profile {
                return fail("Switch to another profile before deleting this one");
            }
            if !cfg.profiles.contains_key(&name) {
                return fail("That profile is gone");
            }
            backup::save(cfg, &format!("Before deleting the profile {name}"))?;
            cfg.profiles.shift_remove(&name);
        }
        "get_profile" => {
            args!(a, name: String);
            sync(cfg);
            return cfg.profiles.get(&name).ok_or(Error("That profile is gone".into())).and_then(json_of);
        }
        "import_profile" => {
            args!(a, name: String, data: Profile);
            return import(cfg, &name, data);
        }
        _ => return fail("Unknown operation"),
    }
    Ok(Value::Null)
}

fn json_of<T: serde::Serialize>(v: &T) -> Res<Value> {
    serde_json::to_value(v).map_err(|e| Error(e.to_string()))
}

// ---------------------------------------------------------------- shared steps

fn profile(cfg: &mut Config) -> &mut Profile {
    let name = cfg.profile.clone();
    cfg.profiles.entry(name).or_default()
}

pub fn list_keys(cfg: &Config) -> Vec<String> {
    cfg.lists.iter().cloned().chain(cfg.countries.iter().map(|c| format!("country-{c}"))).collect()
}

/// Record ufw's live rules in the current profile (they may have been changed
/// in a terminal).
pub fn sync(cfg: &mut Config) {
    let p = profile(cfg);
    p.policies = ufw::get_policies();
    p.rules = ufw::get_rules().into_iter().map(|r| Rule { raw: String::new(), ..r }).collect();
}

/// Bring the live Shield in line with the settings.
pub fn refresh(cfg: &mut Config) -> Res<()> {
    let s = profile(cfg).shield.clone();
    if ufw::is_active() && s.enabled {
        shield::apply(&s, &lists::load(&list_keys(cfg))?, cfg.lists_out)?;
    } else {
        shield::remove()?;
    }
    harden::reapply(&cfg.harden);
    Ok(())
}

fn state(cfg: &mut Config) -> State {
    sync(cfg);
    let active = ufw::is_active();
    let p = profile(cfg).clone();
    let rules = ufw::get_rules();
    let ipv6 = ufw::get_ipv6();
    let on = list_keys(cfg);
    let info = |key: String, title: String, about: &str| {
        let (count, updated) = lists::info(&key);
        ListInfo { enabled: on.contains(&key), key, title, about: about.into(), count, updated }
    };
    let mut all: Vec<ListInfo> = lists::SOURCES.iter().map(|s| info(s.key.into(), s.title.into(), s.about)).collect();
    all.extend(cfg.countries.iter().map(|c| info(format!("country-{c}"), c.to_uppercase(), "")));
    let (shield_live, lockdown) = shield::tables();
    let ssh = harden::ssh_live();
    let mut ifaces: Vec<String> =
        fs::read_dir("/sys/class/net").into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n != "lo").collect();
    ifaces.sort();
    let mut s = State {
        active,
        listening: watch::listening(&rules, &p.policies.incoming, active, ipv6, &harden::ssh_ports(&ssh)),
        policies: p.policies,
        ipv6,
        loglevel: ufw::get_loglevel(),
        rules,
        parked: p.parked,
        profile: cfg.profile.clone(),
        profiles: cfg.profiles.keys().cloned().collect(),
        shield: p.shield,
        shield_live,
        counts: if shield_live { shield::get_counts().into_iter().map(|(k, v)| (k, v.0)).collect() } else { IndexMap::new() },
        bans: if shield_live { shield::get_bans() } else { vec![] },
        lockdown,
        lists: all,
        lists_out: cfg.lists_out,
        lists_auto: cfg.lists_auto,
        harden: harden::status(&cfg.harden),
        ssh: harden::ssh_status(&cfg.ssh, &ssh),
        updates: harden::updates_status().into(),
        ifaces,
        ssh_session: output(&["/usr/bin/ss", "-H", "-tnp", "state", "established"]).contains("\"sshd"),
        audit: Audit::default(),
    };
    s.audit = audit::audit(&s);
    s
}

fn address(cfg: &mut Config, block: bool, ip: &str, on: bool) -> Res<()> {
    let ip = check_net(ip, "Address")?;
    if ip.is_empty() {
        return fail("Enter an IP address or network");
    }
    let mut s = profile(cfg).shield.clone();
    let (list, other) = if block { (&mut s.blocked, &mut s.trusted) } else { (&mut s.trusted, &mut s.blocked) };
    if on && list.contains(&ip) {
        return fail(format!("{ip} is already on this list"));
    }
    list.retain(|x| *x != ip);
    if on {
        other.retain(|x| *x != ip);
        list.push(ip);
    }
    profile(cfg).shield = shield::check(s)?;
    refresh(cfg)
}

fn set_list(cfg: &mut Config, key: &str, on: bool) -> Res<()> {
    lists::urls_for(key)?;
    if on && lists::stale(key) {
        lists::update(key)?;
    }
    let (store, name) = match lists::country_of(key) {
        Some(cc) => (&mut cfg.countries, cc),
        None => (&mut cfg.lists, key),
    };
    store.retain(|k| k != name);
    if on {
        store.push(name.into());
        profile(cfg).shield.enabled = true;
    } else {
        lists::forget(key)?;
    }
    refresh(cfg)
}

pub fn update_lists(cfg: &mut Config) -> Res<()> {
    let errors: Vec<String> = list_keys(cfg).iter().filter_map(|k| lists::update(k).err()).map(|e| e.0).collect();
    refresh(cfg)?;
    if errors.is_empty() { Ok(()) } else { fail(errors.join("\n")) }
}

fn set_harden(cfg: &mut Config, changes: &IndexMap<String, bool>) -> Res<Option<String>> {
    let stuck = harden::set_items(changes, &mut cfg.harden, &mut cfg.originals)?;
    Ok((!stuck.is_empty()).then(|| {
        format!("Restart to finish. These can't change while the system runs: {}", stuck[..stuck.len().min(3)].join(", "))
    }))
}

/// Everything recommended, in one go.
fn protect(cfg: &mut Config, keep_ssh: bool) -> Res<Vec<String>> {
    backup::save(cfg, "Before the recommended protection")?;
    let mut notes = vec![];
    let s = state(cfg);
    let ssh: Vec<u16> = s.listening.iter().filter(|e| e.ssh && !e.local).map(|e| e.port).collect();
    if keep_ssh {
        for port in if ssh.is_empty() { &[22][..] } else { &ssh } {
            if ufw::verdict(*port, "tcp", false, &s.rules, "deny", true, true).0 == "blocked" {
                let r = Rule { action: "limit".into(), proto: "tcp".into(), to_port: port.to_string(), comment: "SSH".into(), ..Default::default() };
                ufw::add_rule(&ufw::check_rule(&r)?, None)?;
            }
        }
    }
    if s.policies.incoming == "allow" {
        ufw::set_policy("in", "deny")?;
    }
    if !s.ipv6 {
        ufw::set_ipv6(true)?;
    }
    if s.loglevel == "off" {
        ufw::set_loglevel("low")?;
    }
    ufw::set_enabled(true)?;
    // also those that are fine right now: something may have set them only until the next restart
    let todo: IndexMap<String, bool> = s.harden.iter().filter(|h| h.recommended && h.supported && !h.managed).map(|h| (h.id.clone(), true)).collect();
    if !todo.is_empty() {
        notes.extend(set_harden(cfg, &todo)?);
    }
    if s.updates == "off" {
        harden::set_updates(true)?;
    }
    let sh = &mut profile(cfg).shield;
    (sh.enabled, sh.bad_packets, sh.scan_guard, sh.brute_guard, sh.syn_guard, sh.log) = (true, true, true, true, true, true);
    sh.brute_ports.extend(ssh);
    sh.brute_ports.sort_unstable();
    sh.brute_ports.dedup();
    sh.brute_ports.truncate(30);
    refresh(cfg)?;
    if !s.lists.iter().any(|l| l.enabled) {
        if let Err(e) = set_list(cfg, "spamhaus", true) {
            notes.push(e.0);
        }
    }
    Ok(notes)
}

fn taken(cfg: &Config, name: &str, except: Option<&str>) -> bool {
    cfg.profiles.keys().any(|k| k.to_lowercase() == name.to_lowercase() && Some(k.as_str()) != except)
}
fn room(cfg: &Config) -> Res<()> {
    if cfg.profiles.len() >= 30 { fail("That is the most profiles Rampart can keep") } else { Ok(()) }
}

fn import(cfg: &mut Config, name: &str, d: Profile) -> Res<Value> {
    let base = check_profile_name(name)?;
    room(cfg)?;
    if d.rules.len() + d.parked.len() > 1000 {
        return fail("This file has too many rules");
    }
    let clean = |v: &[Rule]| v.iter().map(ufw::check_rule).collect::<Res<Vec<_>>>();
    let p = Profile {
        policies: Policies {
            incoming: one_of(&d.policies.incoming, &POLICIES, "Policy")?,
            outgoing: one_of(&d.policies.outgoing, &POLICIES, "Policy")?,
            fwd: one_of(&d.policies.fwd, &POLICIES, "Policy")?,
        },
        rules: clean(&d.rules)?,
        parked: clean(&d.parked)?,
        shield: shield::check(d.shield)?,
    };
    let short: String = base.chars().take(26).collect();
    let name = std::iter::once(base).chain((2..).map(|n| format!("{short} {n}"))).find(|n| !taken(cfg, n, None)).unwrap_or(short);
    cfg.profiles.insert(name.clone(), p);
    Ok(json!({"name": name}))
}
