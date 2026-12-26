//! Validation and small helpers. Everything the root helper accepts goes
//! through the checks in this file first.
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use ipnet::IpNet;
use wait_timeout::ChildExt;

/// An error whose text is safe and useful to show to the person.
#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);
pub type Res<T> = Result<T, Error>;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string())
    }
}
pub fn fail<T>(text: impl Into<String>) -> Res<T> {
    Err(Error(text.into()))
}

/// Run a program without a shell and with a clean environment.
/// Returns (exit code, stdout, stderr).
pub fn run_raw(cmd: &[&str], stdin: Option<&str>) -> Res<(i32, String, String)> {
    let name = cmd[0].rsplit('/').next().unwrap_or(cmd[0]).to_string();
    let mut child = Command::new(cmd[0])
        .args(&cmd[1..])
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error(format!("{name} is not installed")))?;
    if let (Some(text), Some(mut pipe)) = (stdin.map(str::to_owned), child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    fn reader(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = r.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        })
    }
    let out = reader(child.stdout.take().unwrap());
    let err = reader(child.stderr.take().unwrap());
    let Some(status) = child.wait_timeout(Duration::from_secs(60))? else {
        let _ = child.kill();
        let _ = child.wait();
        return fail(format!("{name} did not answer in time"));
    };
    Ok((status.code().unwrap_or(-1), out.join().unwrap_or_default(), err.join().unwrap_or_default()))
}

pub fn run_in(cmd: &[&str], stdin: Option<&str>) -> Res<String> {
    let (code, out, err) = run_raw(cmd, stdin)?;
    if code != 0 {
        let text = if err.trim().is_empty() { &out } else { &err };
        let lines: Vec<_> = text.trim().lines().filter(|l| !l.starts_with("WARN")).take(6).collect();
        return fail(if lines.is_empty() { format!("{} failed", cmd[0]) } else { lines.join("\n") });
    }
    Ok(out)
}
pub fn run(cmd: &[&str]) -> Res<String> {
    run_in(cmd, None)
}
/// Output of a program whose failure doesn't matter.
pub fn output(cmd: &[&str]) -> String {
    run_raw(cmd, None).map(|r| r.1).unwrap_or_default()
}

pub fn read(path: impl AsRef<Path>) -> Option<String> {
    fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Replace a file in one step, so a crash never leaves half a file.
pub fn write_atomic(path: impl AsRef<Path>, text: &str, mode: u32) -> Res<()> {
    let path = path.as_ref();
    let dir = path.parent().unwrap_or(Path::new("/"));
    if !dir.is_dir() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    }
    let tmp = dir.join(format!(".rampart-{}", std::process::id()));
    let done = (|| -> std::io::Result<()> {
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, path)
    })();
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done.map_err(|e| Error(format!("Could not write {}: {e}", path.display())))
}

pub fn remove_file(path: impl AsRef<Path>) {
    let _ = fs::remove_file(path);
}

// ------------------------------------------------------------- validators

pub const POLICIES: [&str; 3] = ["allow", "deny", "reject"];

pub fn one_of(value: &str, choices: &[&str], what: &str) -> Res<String> {
    if choices.contains(&value) {
        Ok(value.into())
    } else {
        fail(format!("{what} must be one of: {}", choices.join(", ")))
    }
}

fn short(s: &str) -> String {
    s.chars().take(60).collect()
}

/// A normalised address or network; '' means anywhere.
pub fn check_net(value: &str, what: &str) -> Res<String> {
    let v = value.trim();
    if v.is_empty() || v == "any" || v == "Anywhere" {
        return Ok(String::new());
    }
    let net = parse_net(v).ok_or_else(|| {
        Error(format!(
            "{what} “{}” is not a valid IP address or network (for example 192.168.1.20 or 192.168.1.0/24)",
            short(v)
        ))
    })?;
    Ok(if net.prefix_len() == 0 { String::new() } else { show_net(&net) })
}

pub fn parse_net(v: &str) -> Option<IpNet> {
    v.parse::<IpNet>().ok().map(|n| n.trunc()).or_else(|| v.parse::<IpAddr>().ok().map(IpNet::from))
}

/// Single addresses are written without /32 or /128.
pub fn show_net(n: &IpNet) -> String {
    if n.prefix_len() == n.max_prefix_len() {
        n.addr().to_string()
    } else {
        n.to_string()
    }
}

/// '22', '80,443', '6000:6010' without spaces; '' means any.
pub fn check_ports(value: &str, what: &str) -> Res<String> {
    let v: String = value.chars().filter(|c| *c != ' ').map(|c| if c == '-' { ':' } else { c }).collect();
    if v.is_empty() || v == "any" {
        return Ok(String::new());
    }
    let mut count = 0;
    for part in v.split(',') {
        let nums: Vec<Option<u32>> = part
            .split(':')
            .map(|n| if n.len() <= 5 && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) { n.parse().ok() } else { None })
            .collect();
        if nums.len() > 2 || nums.iter().any(Option::is_none) {
            return fail(format!("{what} “{}” is not valid. Use 22, 80,443 or 6000:6010", short(value)));
        }
        let nums: Vec<u32> = nums.into_iter().flatten().collect();
        if nums.iter().any(|n| !(1..=65535).contains(n)) {
            return fail(format!("{what} numbers go from 1 to 65535"));
        }
        if nums.len() == 2 && nums[0] >= nums[1] {
            return fail(format!("{what} range {part} must go from low to high"));
        }
        count += nums.len();
    }
    if count > 15 {
        return fail(format!("{what}: at most 15 ports fit in one rule (a range counts as two)"));
    }
    Ok(v)
}

pub fn check_iface(value: &str) -> Res<String> {
    let v = value.trim();
    let name = v.strip_suffix('+').unwrap_or(v);
    let ok = v.is_empty()
        || (!name.is_empty()
            && name.len() <= 15
            && name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)));
    if ok {
        Ok(v.into())
    } else {
        fail(format!("“{}” is not a valid network interface name", short(v)))
    }
}

pub fn check_text(value: &str, limit: usize, what: &str) -> Res<String> {
    let v = value.split_whitespace().collect::<Vec<_>>().join(" ").replace('\'', "’");
    if v.chars().any(char::is_control) {
        return fail(format!("{what} contains characters that can't be used"));
    }
    if v.chars().count() > limit {
        return fail(format!("{what} is too long (at most {limit} characters)"));
    }
    Ok(v)
}

pub fn check_profile_name(value: &str) -> Res<String> {
    let v = check_text(value, 30, "Profile name")?;
    if v.is_empty() {
        return fail("Give the profile a name");
    }
    Ok(v)
}

pub fn is_v6(net: &str) -> bool {
    net.contains(':')
}

const PRIVATE: [&str; 14] = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8",
];

/// True if a network overlaps home, VPN, loopback or multicast ranges.
pub fn touches_private(net: &IpNet) -> bool {
    PRIVATE.iter().any(|p| {
        let p: IpNet = p.parse().unwrap();
        p.contains(net) || net.contains(&p)
    })
}
