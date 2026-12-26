#!/bin/bash
# Builds dist/rampart_VERSION_ARCH.deb. See “Build it yourself” in README.md.
set -e
cd "$(dirname "$0")"
cargo build --release --locked
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
A=$(dpkg --print-architecture)
D=$(mktemp -d /tmp/rampart-build.XXXXXX); chmod 755 "$D"; umask 022
put() { install -D -m "$1" "$2" "$D$3"; }
put 755 target/release/rampart /usr/bin/rampart
put 755 target/release/rampart-tray /usr/bin/rampart-tray
put 755 target/release/rampart-helper /usr/libexec/rampart-helper
for f in $(cd data/icons && find . -name '*.svg'); do put 644 "data/icons/$f" "/usr/share/icons/${f#./}"; done
put 644 packaging/io.rampart.Firewall.desktop /usr/share/applications/io.rampart.Firewall.desktop
put 644 packaging/io.rampart.Tray.desktop /etc/xdg/autostart/io.rampart.Tray.desktop
put 644 packaging/io.rampart.policy /usr/share/polkit-1/actions/io.rampart.policy
for f in rampart.service rampart-watch.service rampart-lists.service rampart-lists.timer; do
    put 644 packaging/$f /usr/lib/systemd/system/$f
done
put 644 README.md /usr/share/doc/rampart/README.md
put 644 packaging/copyright /usr/share/doc/rampart/copyright
mkdir -p "$D/DEBIAN" dist
for f in postinst prerm postrm; do install -m 755 packaging/$f "$D/DEBIAN/$f"; done
echo /etc/xdg/autostart/io.rampart.Tray.desktop > "$D/DEBIAN/conffiles"
# the oldest C library these programs run with
GLIBC=$(objdump -T target/release/rampart target/release/rampart-tray target/release/rampart-helper | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1)
cat > "$D/DEBIAN/control" <<C
Package: rampart
Version: $V
Architecture: $A
Maintainer: Abdullah Alkhatib <sycolon@users.noreply.github.com>
Homepage: https://github.com/sycolon/Rampart
Section: admin
Priority: optional
Installed-Size: $(du -sk "$D/usr" | cut -f1)
Depends: libc6 (>= ${GLIBC#GLIBC_}), libgtk-4-1 (>= 4.12), libadwaita-1-0 (>= 1.5), ufw, iptables, nftables, iproute2, polkitd, pkexec
Recommends: gnome-shell-ubuntu-extensions | gnome-shell-extension-appindicator, unattended-upgrades
Description: Advanced Ubuntu Linux Firewall GUI Application
 Manages ufw and adds automatic bans for port scans and password guessing,
 threat lists, kernel and SSH hardening, profiles and backups. An icon in the
 top bar shows whether you are protected, and notifications tell you what was
 blocked.
C
dpkg-deb --root-owner-group --build "$D" "dist/rampart_${V}_${A}.deb"
