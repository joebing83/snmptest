#!/bin/sh
# Set up the ISR301 UPS simulator on a Raspberry Pi (or any Debian/Ubuntu box).  Safe to re-run.
#
#   ./setup_pi.sh              install everything, then run the self-tests
#   ./setup_pi.sh --no-ad3     skip the WaveForms SDK (virtual mode / trap monitor only)
#
# Installs: python3, tkinter, numpy  (apt, not pip - Raspberry Pi OS blocks pip system installs)
#           WaveForms SDK + Adept runtime, needed only for the AD3 serial modes.
set -e
cd "$(dirname "$0")"
WANT_AD3=1
[ "$1" = "--no-ad3" ] && WANT_AD3=0

say() { printf '\n=== %s\n' "$1"; }

say "APT packages"
sudo apt-get update
sudo apt-get install -y python3 python3-tk python3-numpy
echo "python : $(python3 --version)"
python3 -c 'import tkinter, numpy; print("tkinter + numpy: OK")'

if [ "$WANT_AD3" = "1" ]; then
    say "WaveForms SDK (AD3 serial modes)"
    if python3 dwf_compat.py 2>/dev/null | grep -q "loaded, version"; then
        echo "already installed."
    else
        ARCH=$(dpkg --print-architecture)
        # Install any .deb sitting next to this script first (offline / air-gapped Pi).
        if ls ./digilent*.deb >/dev/null 2>&1; then
            echo "Installing local .deb files ..."
            sudo apt-get install -y ./digilent.adept.runtime*.deb 2>/dev/null || true
            sudo apt-get install -y ./digilent.waveforms*.deb 2>/dev/null || true
        fi
        if ! python3 dwf_compat.py 2>/dev/null | grep -q "loaded, version"; then
            cat <<EOF

WaveForms SDK is NOT installed and I cannot fetch it automatically
(Digilent does not publish an apt repo; the download is click-through).

On this Pi you need the "$ARCH" builds of BOTH packages:
    digilent.adept.runtime_*_$ARCH.deb
    digilent.waveforms_*_$ARCH.deb
from  https://digilent.com/reference/software/waveforms/waveforms-3/start

Download them (on any machine), copy them next to this script, and re-run ./setup_pi.sh
Or skip the AD3 entirely:   ./setup_pi.sh --no-ad3
EOF
            [ "$ARCH" = "armhf" ] && echo "NOTE: 32-bit Raspberry Pi OS. Digilent ships arm64 - a 64-bit OS is the safer choice."
            echo
            echo "Continuing without the SDK: virtual mode still works, AD3 modes will not start."
        fi
    fi

    say "AD3 USB permissions"
    if [ -f /etc/udev/rules.d/52-digilent-usb.rules ] || [ -f /etc/udev/rules.d/52-digilent.rules ]; then
        echo "Digilent udev rules present (AD3 usable without sudo)."
    else
        echo "No Digilent udev rules found. They come with the Adept runtime package."
        echo "If the AD3 is only visible to root, re-plug it after installing that package."
    fi
fi

say "Self-tests"
python3 ups_model.py | tail -1
python3 dwf_compat.py | tail -2
echo "Running the headless simulator smoke test (no hardware) ..."
python3 ups_sim_app.py --smoke >/tmp/ups_smoke.log 2>&1 \
    && echo "virtual-mode smoke test: PASS" \
    || { echo "virtual-mode smoke test: FAIL - see /tmp/ups_smoke.log"; tail -5 /tmp/ups_smoke.log; }

say "Display"
if [ -n "$DISPLAY" ] || [ -n "$WAYLAND_DISPLAY" ]; then
    echo "A display is available - the GUI will open."
else
    cat <<'EOF'
No DISPLAY set: this looks like a headless Pi (or you are on SSH without -X).
The GUI app needs a desktop.  Options:
  * run it on the Pi's own desktop, or over VNC
  * ssh -X pi@<ip>   then   python3 ups_sim_app.py      (slow but works)
  * skip the GUI and use the headless scenario script:
        python3 serial_battery_trap.py --settle 30
EOF
fi

cat <<'EOF'

=== Ready
GUI simulator      : python3 ups_sim_app.py           (Mode "AD3 serial" -> Start -> Scenarios tab)
Headless outage    : python3 serial_battery_trap.py
Trap monitor       : sudo python3 ../trap_monitor.py  (UDP 162 needs root)

Only use the AD3 modes with the REAL UPS disconnected from the module's serial port.
EOF
