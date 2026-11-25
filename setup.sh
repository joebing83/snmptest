#!/bin/sh
# One-step setup for a Raspberry Pi / Debian / Ubuntu host.  Safe to re-run.
# trap_monitor.py uses only the Python standard library, so the only thing to install is Python 3.7+.
#   ./setup.sh            install anything missing, run the self-test
#   ./setup.sh --lowport  also allow python3 to bind UDP 162 without sudo
set -e
cd "$(dirname "$0")"

need_py() { command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,7) else 1)'; }

if ! need_py; then
    echo "Python 3.7+ not found - installing python3 ..."
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update && sudo apt-get install -y python3
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y python3
    else
        echo "Install Python 3.7+ manually, then re-run." >&2; exit 1
    fi
fi

# Standard-library modules the monitor imports (a stripped-down distro can omit some).
if ! python3 -c 'import argparse,csv,datetime,os,socket,sys,threading,time' 2>/dev/null; then
    echo "A standard-library module is missing - installing the full Python 3 standard library ..."
    sudo apt-get install -y python3 libpython3-stdlib
fi

echo "Python: $(python3 --version)"
python3 trap_monitor.py --selftest

if [ "$1" = "--lowport" ]; then
    sudo setcap cap_net_bind_service=+ep "$(readlink -f "$(command -v python3)")"
    echo "python3 can now bind port 162 without root."
    echo "Run:  python3 trap_monitor.py"
else
    echo "Ready.  Run:  sudo python3 trap_monitor.py     (or ./setup.sh --lowport once, then no sudo)"
fi
