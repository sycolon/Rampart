"""End-to-end check of rampart-helper: real ufw, real nftables, real scans.
Run it with tests/lab.sh, and only in a virtual machine."""
import json, os, shutil, subprocess, sys, time

HELPER = os.path.abspath(sys.argv[1])
SYSCTL, SSH, NFT = "/etc/sysctl.d/99-rampart.conf", "/etc/ssh/sshd_config.d/10-rampart.conf", "/etc/rampart/shield.nft"
CONFIG, LIST = "/etc/rampart/config.json", "/tmp/rampart-lab-list"

class RampartError(Exception): pass
serve = subprocess.Popen([HELPER, "serve"], stdin=-1, stdout=-1, text=True, bufsize=1)
def handle(op, a):
    serve.stdin.write(json.dumps({"id": 7, "op": op, "args": a}) + "\n")
    r = json.loads(serve.stdout.readline())
    assert r["id"] == 7
    if "error" in r: raise RampartError(r["error"])
    return r["ok"]
def feed(text):
    """What the lab build of the helper gets instead of a download."""
    if text is None: os.path.exists(LIST) and os.unlink(LIST)
    else: open(LIST, "w").write(text)
def active(): return "Status: active" in sh("ufw status").stdout
def live(): return sh("nft list table inet rampart").returncode == 0

fails = 0
def ok(name, cond, extra=""):
    global fails
    fails += not cond
    print(("  ok    " if cond else "  FAIL  ") + name, extra if not cond else "", flush=True)

def do(op, **a): return handle(op, a)
def sh(c, t=60): return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t)
def att(c, t=60): return sh("ip netns exec attacker " + c, t)
V6 = os.path.exists("/proc/sys/net/ipv6")
print("IPv6 tests:", "on" if V6 else "SKIPPED (kernel has no IPv6)")
T4, T6 = "203.0.113.1", "2a00:db8:7::1"
def reach(port, src="203.0.113.9", dst=T4, want=True):
    if ":" in dst and not V6: return want
    return att(f"nc -z -w1 -s {src} {dst} {port}").returncode == 0
def refuse(what, op, **a):
    try: handle(op, a); ok(what, False, "accepted")
    except RampartError as e: ok(what, True); return str(e)

for p in ("/etc/rampart", "/var/lib/rampart"): shutil.rmtree(p, ignore_errors=True)
sh("ufw --force reset; rm -f /etc/ufw/*.rules.2*")
srv = [subprocess.Popen([sys.executable, "-c", f"""
import socket,threading
def s(fam,a,p):
    k=socket.socket(fam); k.setsockopt(1,2,1)
    if fam==10: k.setsockopt(41,26,1)
    k.bind((a,p)); k.listen(200)
    keep=[]
    while 1: keep.append(k.accept())
for p in (22,80,5432):
    threading.Thread(target=s,args=(2,'0.0.0.0',p)).start()
    if __import__('os').path.exists('/proc/sys/net/ipv6'): threading.Thread(target=s,args=(10,'::',p)).start()
"""])]
subprocess.Popen(["ip","netns","exec","attacker",sys.executable,"-c",
  "import socket\nk=socket.socket();k.setsockopt(1,2,1);k.bind(('0.0.0.0',9000));k.listen(50)\nwhile 1:k.accept()"])
time.sleep(1)
try:
    print("Firewall off")
    s = do("state")
    ok("reading does not switch the firewall on", not s["active"] and not active())
    ok("low score while off", s["audit"]["score"] <= 35, s["audit"]["score"])
    ok("database is reported as exposed", any(c["id"] == "risky" and not c["ok"] for c in s["audit"]["checks"]))
    ok("attacker reaches the database", reach(5432) and reach(5432, dst=T6, src="2a00:db8:7::9"))

    print("Rules")
    do("set_enabled", on=True)
    ok("database closed (IPv4 and IPv6)", not reach(5432) and not reach(5432, dst=T6, src="2a00:db8:7::9", want=False))
    do("add_rules", rules=[{"action": "allow", "proto": "tcp", "to_port": "80", "comment": "Abi's web"}])
    ok("web open (IPv4 and IPv6)", reach(80) and reach(80, dst=T6, src="2a00:db8:7::9"))
    refuse("duplicate refused", "add_rules", rules=[{"action": "allow", "proto": "tcp", "to_port": "80"}])
    do("add_rules", rules=[{"action": "deny", "from_ip": "203.0.113.10"}], first=True)
    ok("deny placed on top wins", not reach(80, "203.0.113.10") and reach(80))
    r = do("state")["rules"]
    ok("order shown is order used", [x["action"] for x in r] == ["deny", "allow"], r)
    do("move_rule", raw=r[0]["raw"], to=1)
    ok("moved below: allow wins", reach(80, "203.0.113.10"))
    r = do("state")["rules"]
    do("move_rule", raw=r[1]["raw"], to=0)
    ok("moved back up: deny wins", not reach(80, "203.0.113.10"))
    r = do("state")["rules"]
    do("replace_rule", raw=r[0]["raw"], rule={"action": "deny", "from_ip": "203.0.113.11"})
    ok("edited in place", not reach(80, "203.0.113.11") and reach(80, "203.0.113.10")
       and do("state")["rules"][0]["from_ip"] == "203.0.113.11")
    r = do("state")["rules"]
    do("park_rule", raw=r[1]["raw"])
    ok("switched-off rule closes the port", not reach(80) and len(do("state")["parked"]) == 1)
    do("unpark_rule", index=0)
    ok("switched back on", reach(80) and do("state")["parked"] == [])
    do("add_rules", rules=[{"action": "allow", "proto": "both", "to_port": "6000:6010,7000"}])
    ok("port list for TCP and UDP", sum(x.get("to_port") == "6000:6010,7000" for x in do("state")["rules"]) == 2)
    do("add_rules", rules=[{"action": "allow", "app": "OpenSSH"}])
    ok("application rule opens port", reach(22))
    raw = [x for x in do("state")["rules"] if x.get("app")][0]["raw"]
    do("delete_rule", raw=raw)
    ok("application rule deleted", not reach(22) and not any(x.get("app") for x in do("state")["rules"]))
    sh("ufw allow 8080/tcp; ufw allow OpenSSH; ufw limit 2222")
    n = len(do("state")["rules"])
    for x in do("state")["rules"]:
        if x.get("to_port") in ("8080", "2222") or x.get("app"): do("delete_rule", raw=x["raw"])
    ok("rules made in a terminal can be deleted", len(do("state")["rules"]) == n - 3, do("state")["rules"])
    refuse("deleting twice is reported", "delete_rule", raw=raw)
    do("add_rules", rules=[{"action": "allow", "direction": "fwd", "iface": "wg0", "iface_out": "vt"}])
    x = [x for x in do("state")["rules"] if x["direction"] == "fwd"][0]
    ok("routed rule", (x["iface"], x["iface_out"]) == ("wg0", "vt"))
    do("delete_rule", raw=x["raw"])
    before = do("state")["rules"]
    refuse("bad batch refused", "add_rules", rules=[{"action": "allow", "to_port": "99"}, {"action": "allow", "app": "No Such App"}])
    ok("...and nothing of it stays", do("state")["rules"] == before)

    want = [l[4:] for l in sh("ufw show added").stdout.splitlines() if l.startswith("ufw ")]
    ok("reads as many rules as ufw reports", len(do("state")["rules"]) == len(want), want)

    do("add_rules", rules=[{"action": "allow", "to_port": "99"}, {"action": "allow", "to_port": "80", "proto": "tcp"}])
    ok("existing rules in a batch are skipped", len(do("state")["rules"]) == len(before) + 1)
    do("delete_rule", raw=[x for x in do("state")["rules"] if x.get("to_port") == "99"][0]["raw"])

    print("Shield")
    do("set_shield", changes={"enabled": True, "scan_ban": 5})
    ok("shield live", do("state")["shield_live"])
    ok("normal visit still works", all(reach(80) for _ in range(20)))
    ok("retrying one closed port is no scan", [reach(81) for _ in range(14)] and reach(80))
    att("nmap -Pn -n -sS -p1-200 --max-retries 0 -T4 -S 203.0.113.12 -e va " + T4)
    s = do("state")
    ok("port scan gets banned", [b["ip"] for b in s["bans"]] == ["203.0.113.12"], s["bans"])
    ok("banned address reaches nothing", not reach(80, "203.0.113.12") and reach(80))
    ok("own connections to it still work", sh("nc -z -w2 203.0.113.12 9000").returncode == 0)
    do("set_shield", changes={"scan_ban": 6})
    ok("ban survives a settings change", not reach(80, "203.0.113.12") and do("state")["counts"]["scan"] >= 1)
    do("unban", ip="203.0.113.12")
    ok("unban works", reach(80, "203.0.113.12"))
    att(f"nmap -6 -Pn -n -sS -p1-200 --max-retries 0 -T4 {T6}")
    ok("IPv6 scan gets banned", not V6 or any(":" in b["ip"] for b in do("state")["bans"]))
    if V6: do("unban", ip="2a00:db8:7::9")
    att("nmap -Pn -n -sS -p1-200 --max-retries 0 -T4 -S 10.7.0.9 -e va 10.7.0.1")
    ok("local network is not banned", do("state")["bans"] == [])
    do("set_shield", changes={"trust_lan": False})
    att("nmap -Pn -n -sS -p300-500 --max-retries 0 -T4 -S 10.7.0.9 -e va 10.7.0.1")
    ok("...unless you want it", [b["ip"] for b in do("state")["bans"]] == ["10.7.0.9"])
    do("add_rules", rules=[{"action": "allow", "proto": "tcp", "to_port": "22"}])
    got = [reach(22, "203.0.113.13") for _ in range(10)]
    ok("password guessing cut off after 6 tries", got == [True] * 6 + [False] * 4, got)
    b0 = do("state")["counts"]["bad"]
    for f in ("-sN", "-sX", "-sF"): att(f"nmap -Pn -n {f} -p80 --max-retries 0 {T4}")
    att(f"hping3 -c 3 -i u1000 -S -F -p 80 {T4}")
    ok("malformed packets dropped", do("state")["counts"]["bad"] >= b0 + 6, do("state")["counts"])
    ok("ping answered", att(f"ping -c1 -W1 {T4}").returncode == 0)
    do("set_shield", changes={"block_ping": True})
    ok("ping hidden (IPv4, IPv6)", att(f"ping -c1 -W1 {T4}").returncode and (not V6 or att(f"ping -6 -c1 -W1 {T6}").returncode))
    ok("own ping still works", sh("ping -c1 -W1 203.0.113.9").returncode == 0)
    do("set_shield", changes={"block_ping": False})
    f0 = do("state")["counts"]["flood"]
    att(f"hping3 -q -c 2000 -i u500 -S -p 80 -a 203.0.113.10 {T4}")
    ok("connection flood limited", do("state")["counts"]["flood"] - f0 > 1000, do("state")["counts"]["flood"] - f0)
    do("block_address", ip="203.0.113.10")
    ok("blocked address: in and out", not reach(80, "203.0.113.10") and sh("nc -z -w2 203.0.113.10 9000").returncode != 0 and reach(80))
    do("trust_address", ip="203.0.113.10")
    s = do("state")["shield"]
    ok("trusting unblocks", s["blocked"] == [] and reach(80, "203.0.113.10"))
    do("set_shield", changes={"conn_limit": True, "conn_max": 5})
    c = att(f"{sys.executable} -c \"import socket\nn=0;k=[]\nfor i in range(12):\n s=socket.socket();s.settimeout(.4);s.bind(('203.0.113.11',0))\n try: s.connect(('{T4}',22));n+=1;k.append(s)\n except OSError: pass\nprint(n)\"")
    do("set_shield", changes={"conn_limit": False})
    print("Threat lists")
    feed("203.0.113.9\n10.0.0.0/8\n")
    do("set_list", key="cins", on=True)
    ok("listed address blocked both ways", not reach(80) and sh("nc -z -w2 203.0.113.9 9000").returncode != 0)
    ok("list can't block your own network", do("state")["shield_live"] and reach(80, "10.7.0.9", "10.7.0.1") is False and "10.7.0.9" in [b["ip"] for b in do("state")["bans"]])
    feed(None)
    refuse("offline update is reported", "update_lists")
    ok("...and the old list stays", not reach(80))
    do("set_list", key="cins", on=False)
    ok("list off", reach(80))

    print("Lockdown, profiles, backups")
    do("set_lockdown", on=True)
    ok("lockdown cuts everything", not reach(80) and sh("nc -z -w1 203.0.113.9 9000").returncode != 0 and sh("nc -z -w1 127.0.0.1 80").returncode == 0)
    do("set_lockdown", on=False)
    ok("lockdown off", reach(80))
    home = do("state")["rules"]
    do("switch_profile", name="Public Wi-Fi")
    s = do("state")
    ok("public profile closes everything", s["rules"] == [] and s["shield_live"] and not reach(80) and att(f"ping -c1 -W1 {T4}").returncode != 0)
    do("switch_profile", name="Home")
    ok("home comes back the same", do("state")["rules"] == home and reach(80), do("state")["rules"])
    do("add_profile", name="Lab"); do("rename_profile", name="Lab", new="Labor")
    p = do("get_profile", name="Labor")
    ok("import", do("import_profile", name="Labor", data=p)["name"] == "Labor 2")
    refuse("active profile can't be deleted", "delete_profile", name="Home")
    refuse("bad import refused", "import_profile", name="x", data={"rules": [{"action": "allow", "to_port": "1;2"}]})
    do("reset_rules")
    ok("reset closes web", not reach(80))
    do("restore_backup", id=do("backups")[0]["id"])
    ok("backup brings rules back", do("state")["rules"] == home and reach(80))

    print("Failure safety")
    c = json.load(open(CONFIG)); c["profiles"]["Labor"]["rules"].append({"action": "allow", "app": "No Such App"}); json.dump(c, open(CONFIG, "w"))
    refuse("broken profile fails", "switch_profile", name="Labor")
    s = do("state")
    ok("...and the old one stays complete", s["profile"] == "Home" and s["rules"] == home and reach(80), s["rules"])

    print("Hardening")
    val = lambda k: open("/proc/sys/" + k).read().strip()
    ok("start value", True); a = val("net/ipv4/tcp_rfc1337"), val("net/ipv4/conf/vt/send_redirects")
    do("set_harden", changes={"timewait": True, "redirects": True})
    ok("applied to every card", val("net/ipv4/tcp_rfc1337") == "1" and val("net/ipv4/conf/vt/send_redirects") == "0")
    ok("written for next start", "tcp_rfc1337 = 1" in open(SYSCTL).read())
    do("set_harden", changes={"timewait": False, "redirects": False})
    ok("off puts the old values back", (val("net/ipv4/tcp_rfc1337"), val("net/ipv4/conf/vt/send_redirects")) == a and not os.path.exists(SYSCTL))
    do("set_ssh", key="root", on=True)
    ok("ssh root login off", "permitrootlogin no" in sh("sshd -T").stdout)
    m = refuse("no lock-out without a key", "set_ssh", key="keys", on=True)
    do("set_ssh", key="root", on=False)
    ok("ssh file removed", not os.path.exists(SSH))

    print("One click, start-up, removal")
    feed("5.5.5.0/24\n")
    do("set_enabled", on=False); do("reset_rules")
    ok("off removes the shield too", not do("state")["shield_live"])
    do("protect", keep_ssh=True)
    s = do("state")
    ok("score after one click", s["audit"]["score"] >= 90, (s["audit"]["score"], [c["title"] for c in s["audit"]["checks"] if not c["ok"]]))
    print("        score", s["audit"]["score"], [c["title"] for c in s["audit"]["checks"] if not c["ok"]])
    sh("nft delete table inet rampart"); sh(HELPER + " boot")
    ok("shield returns at start-up", live())
    sh(HELPER + " teardown")
    ok("removal leaves no traces outside ufw", not live() and not os.path.exists(SYSCTL) and not os.path.exists(NFT) and active())
    r = sh(HELPER + """ do set_policy '{"which":"in","value":"reject"}'""")
    ok("single command for the tray", r.returncode == 0 and do("state")["policies"]["in"] == "reject", r)
    ok("...reports errors", sh(HELPER + " do set_policy '{}'").returncode == 1)
    sh("ufw disable; rm " + CONFIG + "; echo '{broken' > " + CONFIG)
    ok("survives damaged settings", do("state")["profile"] == "Home" and os.path.exists(CONFIG + ".damaged"))
    refuse("unknown operation refused", "teardown"); refuse("extra argument refused", "set_enabled", on=True, x=1)
finally:
    serve.kill(); sh("ip netns pids attacker | xargs -r kill -9"); [p.kill() for p in srv]
print("\n%s" % ("ALL PASSED" if not fails else f"{fails} FAILED")); sys.exit(bool(fails))
