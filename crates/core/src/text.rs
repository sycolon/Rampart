//! Words for rules, ports and times, shared by the window and the tray.
use crate::model::Rule;

pub fn service_name(port: &str) -> &'static str {
    match port {
        "21" => "FTP", "22" => "SSH", "23" => "Telnet", "25" => "Mail (SMTP)", "53" => "DNS", "67" | "68" => "DHCP",
        "80" => "Web (HTTP)", "110" => "Mail (POP3)", "111" => "Port mapper", "123" => "Time (NTP)",
        "137" | "138" | "139" | "445" => "Windows file sharing", "143" => "Mail (IMAP)", "161" => "SNMP",
        "443" => "Web (HTTPS)", "465" | "587" => "Mail (sending)", "548" => "Apple file sharing", "631" => "Printing",
        "853" => "Encrypted DNS", "873" => "rsync", "993" => "Mail (IMAP)", "995" => "Mail (POP3)", "1194" => "OpenVPN",
        "1433" => "SQL Server", "1883" => "MQTT", "1900" | "3702" | "5353" | "5355" => "Device discovery",
        "2049" => "NFS", "2375" | "2376" => "Docker", "3000" => "Web (development)", "3306" => "MySQL",
        "3389" => "Remote desktop", "5060" => "Internet calls (SIP)", "5432" => "PostgreSQL",
        "5900" | "5901" => "VNC", "6379" => "Redis", "8000" | "8080" | "8443" | "8888" => "Web (alternative)",
        "8096" => "Jellyfin", "8123" => "Home Assistant", "9100" => "Network printer", "9200" => "Elasticsearch",
        "22000" => "Syncthing", "25565" => "Minecraft", "27017" => "MongoDB", "32400" => "Plex", "51820" => "WireGuard",
        _ => "",
    }
}

fn nice(ports: &str) -> String {
    ports.replace(':', "–").replace(',', ", ")
}

pub fn rule_title(r: &Rule) -> String {
    if !r.comment.is_empty() {
        r.comment.clone()
    } else if !r.app.is_empty() {
        r.app.clone()
    } else if !r.to_port.is_empty() {
        let many = r.to_port.contains([',', ':']);
        match service_name(&r.to_port) {
            "" => format!("{} {}", if many { "Ports" } else { "Port" }, nice(&r.to_port)),
            s => s.into(),
        }
    } else if !["", "any"].contains(&r.proto.as_str()) {
        format!("{} traffic", r.proto.to_uppercase())
    } else {
        "All traffic".into()
    }
}

pub fn rule_subtitle(r: &Rule) -> String {
    let mut b = vec![match r.direction.as_str() {
        "out" => "Outgoing",
        "fwd" => "Routed",
        _ => "Incoming",
    }
    .to_string()];
    if !r.to_port.is_empty() {
        let word = if r.to_port.contains([',', ':']) { "ports" } else { "port" };
        let proto = if r.proto == "any" { String::new() } else { format!(" {}", r.proto.to_uppercase()) };
        b.push(format!("{word} {}{proto}", nice(&r.to_port)));
    }
    let or = |s: &str| if s.is_empty() { "anywhere".to_string() } else { s.to_string() };
    if r.direction != "out" || !r.from_ip.is_empty() || !r.from_port.is_empty() {
        let port = if r.from_port.is_empty() { String::new() } else { format!(" port {}", nice(&r.from_port)) };
        b.push(format!("from {}{port}", or(&r.from_ip)));
    }
    if r.direction == "out" || !r.to_ip.is_empty() {
        b.push(format!("to {}", or(&r.to_ip)));
    }
    if !r.iface.is_empty() {
        b.push(format!("on {}", r.iface));
    }
    if !r.iface_out.is_empty() {
        b.push(format!("leaving on {}", r.iface_out));
    }
    if !r.log.is_empty() {
        b.push("logged".into());
    }
    b.join(" · ")
}

pub fn ago(seconds: f64) -> String {
    let s = seconds.max(0.0);
    if s < 90.0 {
        "just now".into()
    } else if s < 5400.0 {
        format!("{} min ago", (s / 60.0).round())
    } else if s < 129600.0 {
        format!("{} h ago", (s / 3600.0).round())
    } else {
        format!("{} days ago", (s / 86400.0).round())
    }
}

pub fn span(seconds: u64) -> String {
    let n = |v: u64, w: &str| format!("{v} {w}{}", if v == 1 { "" } else { "s" });
    if seconds < 90 {
        n(seconds, "second")
    } else if seconds < 5400 {
        n((seconds + 30) / 60, "minute")
    } else if seconds < 172_800 {
        n((seconds + 1800) / 3600, "hour")
    } else {
        n((seconds + 43200) / 86400, "day")
    }
}

/// 12345 -> 12,345
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}
