//! What the helper, the window and the tray say to each other.
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn any() -> String {
    "any".into()
}
fn is_any(s: &str) -> bool {
    s == "any"
}
fn incoming() -> String {
    "in".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub action: String,
    #[serde(default = "incoming")]
    pub direction: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub iface: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub iface_out: String,
    #[serde(default = "any", skip_serializing_if = "is_any")]
    pub proto: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_port: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to_ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to_port: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub log: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// ufw application profile for the destination and the source
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_app: String,
    /// identifies a live rule; never stored
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw: String,
}
impl Default for Rule {
    fn default() -> Self {
        let e = String::new;
        Rule {
            action: "allow".into(), direction: incoming(), iface: e(), iface_out: e(), proto: any(), from_ip: e(),
            from_port: e(), to_ip: e(), to_port: e(), log: e(), comment: e(), app: e(), from_app: e(), raw: e(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policies {
    #[serde(rename = "in")]
    pub incoming: String,
    #[serde(rename = "out")]
    pub outgoing: String,
    pub fwd: String,
}
impl Default for Policies {
    fn default() -> Self {
        Policies { incoming: "deny".into(), outgoing: "allow".into(), fwd: "deny".into() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Shield {
    pub enabled: bool,
    pub bad_packets: bool,
    pub scan_guard: bool,
    pub scan_ports: u32,
    pub scan_ban: u32,
    pub brute_guard: bool,
    pub brute_ports: Vec<u16>,
    pub brute_tries: u32,
    pub brute_ban: u32,
    pub syn_guard: bool,
    pub syn_rate: u32,
    pub conn_limit: bool,
    pub conn_max: u32,
    pub block_ping: bool,
    pub block_discovery: bool,
    pub trust_lan: bool,
    pub trusted: Vec<String>,
    pub blocked: Vec<String>,
    pub block_smb_out: bool,
    pub block_smtp_out: bool,
    pub log: bool,
}
impl Default for Shield {
    fn default() -> Self {
        Shield {
            enabled: false, bad_packets: true, scan_guard: true, scan_ports: 10, scan_ban: 60, brute_guard: true,
            brute_ports: vec![22], brute_tries: 6, brute_ban: 60, syn_guard: true, syn_rate: 50, conn_limit: false,
            conn_max: 100, block_ping: false, block_discovery: false, trust_lan: true, trusted: vec![],
            blocked: vec![], block_smb_out: true, block_smtp_out: false, log: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Profile {
    pub policies: Policies,
    pub rules: Vec<Rule>,
    /// rules that are switched off but not forgotten
    pub parked: Vec<Rule>,
    pub shield: Shield,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub profile: String,
    pub profiles: IndexMap<String, Profile>,
    pub lists: Vec<String>,
    pub countries: Vec<String>,
    pub lists_out: bool,
    pub lists_auto: bool,
    pub harden: Vec<String>,
    pub originals: IndexMap<String, String>,
    pub ssh: Vec<String>,
}
impl Default for Config {
    fn default() -> Self {
        Config {
            profile: String::new(), profiles: IndexMap::new(), lists: vec![], countries: vec![], lists_out: true,
            lists_auto: true, harden: vec![], originals: IndexMap::new(), ssh: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ban {
    pub ip: String,
    pub left: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListInfo {
    pub key: String,
    pub title: String,
    pub about: String,
    pub enabled: bool,
    pub count: usize,
    pub updated: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    pub id: String,
    pub group: String,
    pub recommended: bool,
    pub title: String,
    pub about: String,
    pub managed: bool,
    pub supported: bool,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Listener {
    pub proto: String,
    pub port: u16,
    pub name: String,
    pub pid: u32,
    pub path: String,
    pub local: bool,
    pub v4: bool,
    pub v6: bool,
    pub ssh: bool,
    pub docker: bool,
    /// open | limited | partial | blocked | local
    pub state: String,
    pub sources: Vec<String>,
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fix {
    pub op: String,
    pub args: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub weight: u32,
    pub ok: bool,
    pub title: String,
    pub detail: String,
    pub fix: Option<Fix>,
    pub page: Option<String>,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Audit {
    pub score: u32,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct State {
    pub active: bool,
    pub policies: Policies,
    pub ipv6: bool,
    pub loglevel: String,
    pub rules: Vec<Rule>,
    pub parked: Vec<Rule>,
    pub profile: String,
    pub profiles: Vec<String>,
    pub shield: Shield,
    pub shield_live: bool,
    pub counts: IndexMap<String, u64>,
    pub bans: Vec<Ban>,
    pub lockdown: bool,
    pub lists: Vec<ListInfo>,
    pub lists_out: bool,
    pub lists_auto: bool,
    pub harden: Vec<Setting>,
    pub ssh: Vec<Setting>,
    /// on | off | missing
    pub updates: String,
    pub listening: Vec<Listener>,
    pub ifaces: Vec<String>,
    pub ssh_session: bool,
    pub audit: Audit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Event {
    pub time: f64,
    pub kind: String,
    pub blocked: bool,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub port: u16,
    pub iface: String,
    pub out: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Activity {
    pub hours: Vec<u32>,
    pub top: Vec<(String, u32)>,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupInfo {
    pub id: String,
    pub why: String,
    pub time: u64,
    pub rules: usize,
    pub profile: String,
}

/// What the watcher tells the tray.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Notice {
    Status(Status),
    /// something was blocked; `ban` is the length of the ban in minutes
    Event { event: Event, ban: u32 },
    /// a program started to accept connections that the firewall lets through
    Port { name: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Status {
    pub active: bool,
    pub shield: bool,
    pub lockdown: bool,
    pub profile: String,
    pub profiles: Vec<String>,
    /// blocked since the computer started
    pub blocked: u64,
}
