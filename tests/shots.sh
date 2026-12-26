#!/bin/bash
# Screenshots of every page. Needs: cargo build --features shots, Xvfb, ImageMagick.
xvfb-run -a -s "-screen 0 ${SIZE:-1100x860x24}" dbus-run-session -- /src/target/debug/rampart 2>&1 | grep -vE "dconf|portal|dbus-daemon|Theme parser" | tail -40
