use rampart_core::common::*;
use rampart_core::model::*;
use rampart_core::*;
use serde_json::json;

fn rule(f: impl FnOnce(&mut Rule)) -> Rule {
    let mut r = Rule::default();
    f(&mut r);
    r
}

#[test]
fn reads_ufw_files() {
    let r = ufw::parse_rules(
        "*filter\n### RULES ###\n\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n\
         ### tuple ### limit_log tcp 22 0.0.0.0/0 any 192.168.1.0/24 in_eth0 comment=6d7920737368\n\
         ### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in\n\
         ### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in\n\
         ### tuple ### route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_wg0!out_eth0\n\
         ### tuple ### deny any any 1.2.3.4 any 0.0.0.0/0 out\n\
         ### tuple ### allow tcp 22 ::/0 any ::/0 in\n### tuple ### deny any any ::/0 any 2001:db8::/32 in\n\
         ### tuple ### explode tcp 22 ::/0 any ::/0 in\n### tuple ### short\n### END RULES ###\n",
    );
    let raw: Vec<_> = r.iter().map(|r| r.raw.as_str()).collect();
    assert_eq!(raw, [
        "in allow in proto tcp from any to any port 22",
        "in limit in on eth0 log proto tcp from 192.168.1.0/24 to any port 22 comment 'my ssh'",
        "in allow in from any to any app 'Nginx Full'",
        "fwd allow in on wg0 out on eth0 from any to any",
        "out deny out from any to 1.2.3.4",
        "in deny in from 2001:db8::/32 to any",
    ]);
    for x in &r {
        ufw::check_rule(x).unwrap();
    }
}

#[test]
fn refuses_bad_rules() {
    let bad: Vec<Rule> = vec![
        rule(|r| r.action = "allow; reboot".into()), rule(|r| r.to_port = "22; ls".into()), rule(|r| r.from_ip = "--force".into()),
        rule(|r| r.iface = "-x".into()), rule(|r| r.iface = "eth0:1".into()), rule(|r| r.to_port = "0".into()),
        rule(|r| r.to_port = "70000".into()), rule(|r| (r.to_port, r.proto) = ("90:80".into(), "tcp".into())),
        rule(|r| r.to_port = "80,443".into()), rule(|r| r.app = "--dry-run".into()), rule(|r| r.comment = "a\0b".into()),
        rule(|r| (r.to_port, r.proto) = ("1".into(), "gre".into())), rule(|r| (r.from_ip, r.to_ip) = ("1.1.1.1".into(), "::1".into())),
        rule(|r| r.to_port = "1:2:3".into()), rule(|r| r.to_port = "80,,81".into()), rule(|r| r.direction = "up".into()),
    ];
    for b in bad {
        assert!(ufw::check_rule(&b).is_err(), "{b:?}");
    }
    let c = ufw::check_rule(&rule(|r| r.comment = "Abi's\nPC".into())).unwrap().comment;
    assert_eq!(c, "Abi’s PC");
    assert_eq!(check_net("192.168.1.77/24", "x").unwrap(), "192.168.1.0/24");
    assert_eq!(check_net("0.0.0.0/0", "x").unwrap(), "");
    assert_eq!(check_ports("6000-6010, 7000", "x").unwrap(), "6000:6010,7000");
}

#[test]
fn both_protocols() {
    let r = |p: &str| ufw::split(&rule(|r| (r.to_port, r.proto) = (p.into(), "both".into()))).iter().map(|r| r.proto.clone()).collect::<Vec<_>>();
    assert_eq!(r("80"), ["any"]);
    assert_eq!(r("80,443"), ["tcp", "udp"]);
}

#[test]
fn lists_keep_your_own_network() {
    let n = lists::parse(
        "# comment\n0.0.0.0/0\n10.0.0.0/8\n192.168.1.5\n100.64.0.0/10\n127.0.0.1\n224.0.0.0/3\n128.0.0.0/2\n1.10.16.0/20 ; SBL\n\
         {\"cidr\":\"2.26.75.0/24\",\"sblid\":\"x\"}\n{\"type\":\"metadata\"}\n{\"cidr\":\"2001:678:254::/48\"}\nfe80::/10\nnonsense\n5.5.5.5",
    );
    let mut n: Vec<_> = n.iter().map(|n| n.to_string()).collect();
    n.sort();
    assert_eq!(n, ["1.10.16.0/20", "2.26.75.0/24", "2001:678:254::/48", "5.5.5.5/32"]);
    for bad in ["country-../", "../../etc/passwd", "country-USA", "http://x", "country-US"] {
        assert!(lists::urls_for(bad).is_err());
    }
    let joined = lists::collapse(["1.0.0.0/25", "1.0.0.128/25", "1.0.0.7/32"].map(|n| n.parse().unwrap()));
    assert_eq!(joined.len(), 1);
}

#[test]
fn shield_settings() {
    let d = Shield::default();
    let c = shield::merge(&d, &json!({"brute_ports": [22, 22, 2222], "junk": 1})).unwrap();
    assert_eq!(c.brute_ports, [22, 2222]);
    for bad in [json!({"scan_ports": 0}), json!({"scan_ports": "5"}), json!({"blocked": ["0.0.0.0/0"]}), json!({"blocked": ["1.1.1.1 } drop"]}),
                json!({"log": 1}), json!({"brute_ports": ["22 } accept"]}), json!({"brute_ports": [0]}), json!({"brute_ports": [70000]}), json!([])] {
        assert!(shield::merge(&d, &bad).is_err(), "{bad}");
    }
}

#[test]
fn settings_of_version_1_still_load() {
    let c: Config = serde_json::from_value(json!({"profile": "Home", "profiles": {"Home": {"policies": {"in": "deny", "out": "allow", "fwd": "deny"},
        "rules": [{"action": "allow", "direction": "in", "proto": "tcp", "to_port": "22", "comment": "x"}], "parked": [],
        "shield": {"enabled": true, "scan_ban": 5}}}, "lists": ["spamhaus"], "originals": {"/proc/sys/a": "1"}})).unwrap();
    assert!(c.lists_auto && c.profiles["Home"].shield.scan_ban == 5 && c.profiles["Home"].shield.brute_guard);
}

#[test]
fn verdicts() {
    let v = |rules: &[Rule], pol: &str, v6: bool| ufw::verdict(22, "tcp", v6, rules, pol, true, true).0;
    let tcp = |p: &str| rule(|r| (r.to_port, r.proto) = (p.into(), "tcp".into()));
    assert_eq!(v(&[], "deny", false), "blocked");
    assert_eq!(v(&[], "allow", false), "open");
    assert_eq!(v(&[tcp("22")], "deny", true), "open");
    assert_eq!(v(&[rule(|r| (r.action, r.to_port, r.proto) = ("limit".into(), "20:25".into(), "tcp".into()))], "deny", false), "limited");
    assert_eq!(v(&[rule(|r| (r.to_port, r.proto) = ("22".into(), "udp".into()))], "deny", false), "blocked");
    let lan = rule(|r| (r.to_port, r.from_ip) = ("22".into(), "10.0.0.0/8".into()));
    assert_eq!(v(&[lan.clone()], "deny", false), "partial");
    assert_eq!(v(&[lan], "deny", true), "blocked");
    let deny = rule(|r| (r.to_port, r.action) = ("22".into(), "deny".into()));
    assert_eq!(v(&[deny, tcp("22")], "deny", false), "blocked");
    assert_eq!(ufw::verdict(22, "tcp", false, &[], "deny", false, true).0, "open");
    assert_eq!(ufw::verdict(22, "tcp", true, &[], "deny", true, false).0, "open");
}

#[test]
fn sockets_and_events() {
    let e = watch::parse_ss(
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\ntcp LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=1,fd=4))\n\
         udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=2,fd=1))\ntcp LISTEN 0 5 *:8080 *:*\n\
         udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:*",
    );
    let got: Vec<_> = e.iter().map(|x| (x.port, x.v4, x.v6, x.local)).collect();
    assert_eq!(got, [(22, true, true, false), (546, false, true, false), (8080, true, true, false), (53, true, false, true)]);
    let p = |m: &str| watch::parse_event(m, 1000.0);
    let x = p("[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=1.2.3.4 DST=5.6.7.8 LEN=60 PROTO=TCP SPT=1 DPT=23 SYN").unwrap();
    assert_eq!((x.kind.as_str(), x.src.as_str(), x.port, x.blocked, x.out), ("Blocked", "1.2.3.4", 23, true, false));
    assert!(!watch::is_chatter(&x));
    let late = |m: &str| p(m).unwrap().kind == "Stray packet";
    assert!(late("[UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=443 DPT=50122 ACK FIN URGP=0"));
    assert!(late("[UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=UDP SPT=443 DPT=50122"));
    assert!(watch::is_chatter(&p("[UFW BLOCK] IN=eth0 OUT= SRC=192.168.1.1 DST=224.0.0.1 PROTO=2").unwrap()));
    assert!(watch::is_chatter(&p("[UFW BLOCK] IN=eth0 OUT= SRC=192.168.1.9 DST=192.168.1.255 PROTO=UDP DPT=137").unwrap()));
    assert!(p("[RAMPART OUT] IN= OUT=eth0 SRC=192.168.1.9 DST=9.9.9.9 PROTO=TCP DPT=25").unwrap().out);
    let s = p("[RAMPART SCAN] IN=eth0 OUT= SRC=9.9.9.9 DST=5.6.7.8 PROTO=TCP DPT=99").unwrap();
    assert_eq!(s.kind, "Port scan");
    assert_eq!(watch::summary(vec![s], 4700.0).hours[22], 1);
    assert!(p("usb 1-1: new device").is_none() && p("[RAMPART").is_none());
}

#[test]
fn words() {
    assert_eq!(text::thousands(1234567), "1,234,567");
    assert_eq!(text::thousands(999), "999");
    assert_eq!(text::rule_subtitle(&rule(|r| (r.to_port, r.proto) = ("80,443".into(), "tcp".into()))), "Incoming · ports 80, 443 TCP · from anywhere");
}

#[test]
fn gufw_profiles() {
    let p = gufwfile::load("[fwBasic]\nstatus = enabled\nincoming = reject\noutgoing = allow\nrouted = disabled\n\n[Rule0]\nufw_rule = x\n\
        description = ssh = login\npolicy = allow\ndirection = in\nprotocol =\nfrom_ip =\nto_port = 22/tcp\niface =\nrouted =\nlogging =\n\n\
        [Rule1]\npolicy = allow\ndirection = out\niface = eth0\nrouted = wg0\n").unwrap();
    assert_eq!((p.policies.incoming.as_str(), p.policies.fwd.as_str()), ("reject", "deny"));
    assert_eq!((p.rules[0].to_port.as_str(), p.rules[0].proto.as_str(), p.rules[0].comment.as_str()), ("22", "tcp", "ssh = login"));
    assert_eq!((p.rules[1].direction.as_str(), p.rules[1].iface.as_str(), p.rules[1].iface_out.as_str()), ("fwd", "wg0", "eth0"));
    assert!(gufwfile::load("hello").is_err());
}
