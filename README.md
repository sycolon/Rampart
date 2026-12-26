<p align="center">
  <img src="data/icons/hicolor/scalable/apps/io.rampart.Firewall.svg" alt="Rampart icon" width="128">
</p>

<h1 align="center">Rampart</h1>

Advanced Ubuntu Linux Firewall GUI Application

Rampart manages `ufw`, the firewall that comes with Ubuntu, and adds protection that ufw
doesn't have: automatic bans for port scans and password guessing, threat lists, kernel and
SSH hardening, profiles and backups. An icon in the top bar shows whether you are protected,
and notifications tell you what was blocked. It is written in Rust with GTK 4 and libadwaita.

![Overview](docs/overview.png)

## Install

Download the `.deb` for Ubuntu 24.04 or newer (64-bit Intel/AMD) and run:

    sudo apt install ./rampart_1.0.0_amd64.deb

Open **Rampart** from the app grid. Nothing changes until you switch something on. Your existing
ufw rules appear in the app. The icon in the top bar appears when you first open Rampart, and
after that at every login.


## The icon and notifications

![The icon's menu](docs/tray.png)

| Icon | Meaning |
|---|---|
| Full shield | Protected |
| Shield with ! | An attack was stopped in the last two minutes |
| Crossed-out shield | The firewall is off |
| Shield with a lock | Lockdown: no network |

You are told at once about port scans, password guessing, stopped outgoing connections, a new
open port, and when the firewall is turned off. Ordinary blocked connections are reported
together, at most once a minute. Choose **Everything**, **Only attacks** or **None** in
the icon's menu or under Settings.

ufw itself records only a few blocked packets per minute and skips Windows file sharing noise,
so not every blocked packet leads to an entry or a notification.

## How it works

| Program | Runs as | Job |
|---|---|---|
| `rampart` | you | The window |
| `rampart-tray` | you | The icon and the notifications |
| `rampart-helper serve` / `do` | root, after your password | Accepts a fixed list of changes and checks every value |
| `rampart-watch.service` | root | Reads the kernel log and tells the icon what was blocked. Takes no commands |
| `rampart.service` | root, at start-up | Loads the Shield before the network starts |
| `rampart-lists.timer` | root, daily | Updates the threat lists you switched on |

- **Rules** are ordinary ufw rules. `sudo ufw status` shows them too.
- **The Shield** is a separate nftables table: `sudo nft list table inet rampart`.
- **Hardening** is in `/etc/sysctl.d/99-rampart.conf` and `/etc/ssh/sshd_config.d/10-rampart.conf`.
- **Settings** are in `/etc/rampart/`, **backups** in `/var/lib/rampart/backups/`.

## Good to know

- Rules are about ports and addresses. Rampart can't tell programs apart, and it doesn't replace
  updates or strong passwords.
- Threat lists come from Spamhaus, FireHOL, CINS and blocklist.de; country ranges from ipdeny.com.
  Check their terms before using them in a company.
- Locked yourself out? In a terminal on the computer:
  `sudo ufw disable; sudo nft delete table inet rampart`

## Remove

    sudo apt remove rampart

This takes away the Shield and the hardening and keeps your ufw rules. Your profiles and backups
stay in `/etc/rampart` and `/var/lib/rampart`; delete those two folders yourself if you don't
need them any more.

## Build it yourself

You need Rust 1.92 or newer (from [rustup.rs](https://rustup.rs)) and:

    sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev
    cargo update --workspace
    ./build.sh                                # creates dist/rampart_1.0.0_amd64.deb
    sudo apt install ./dist/rampart_1.0.0_amd64.deb

Tests:

    cargo test                                # quick tests
    sudo RAMPART_LAB=yes tests/lab.sh         # attacks a test network; needs nmap, hping3, netcat

The lab resets ufw and Rampart on the machine it runs on. Use a virtual machine.

| Folder | Content |
|---|---|
| `crates/core` | Rules, Shield, lists, hardening, protection check |
| `crates/helper` | The part that runs as administrator |
| `crates/gui` | The window |
| `crates/tray` | Icon and notifications |
| `data` | Application list, countries, icons |
| `packaging` | Services, menu entries, package scripts |

## License

MIT, © 2026 Abdullah Alkhatib. See [LICENSE](LICENSE). Inspired by
[Gufw](https://github.com/costales/gufw); Rampart contains no code or data from it.
