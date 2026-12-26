"""Invented log entries for screenshots."""
import json, random, time
rnd, now, out = random.Random(4), time.time(), []
for h in range(24):
    for _ in range(int(rnd.random() ** 3 * 60) if h not in (9, 10, 17) else 0):
        kind, port = rnd.choice([("Blocked", 23), ("Blocked", 445), ("Blocked", 5353), ("Port scan", 8443), ("Threat list", 3389), ("Password guessing", 22)])
        out.append({"time": now - h * 3600 - rnd.random() * 3500, "kind": kind, "blocked": True,
                    "src": rnd.choice(["198.51.100.23", "203.0.113.77", "203.0.113.140", "2001:db8:9::15", "192.0.2.61"]),
                    "dst": "192.168.1.20", "proto": "UDP" if port == 5353 else "TCP", "port": port, "iface": "wlp2s0", "out": False})
json.dump(sorted(out, key=lambda e: -e["time"]), open("/tmp/rampart-lab-events", "w"))
open("/tmp/rampart-lab-list", "w").writelines(f"{a}.{b}.0.0/16\n" for a in (45, 91, 185) for b in range(0, 250, 2))
