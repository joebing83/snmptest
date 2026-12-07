#!/bin/sh
# ISR301 SNMP function test (iSite PRO agent 1.10.28062) - plug and play launcher for a Raspberry Pi / Linux box.
#
#   ./run.sh              menu (asks for the UPS address the first time and remembers it)
#   ./run.sh 1            read-only checks           (G K X A - safe)
#   ./run.sh 2            + writes and guided traps  (W T   - you pull / restore AC when asked)
#   ./run.sh 3            + control functions        (C     - UPS OUTPUT GOES OFF/ON, dummy load only)
#   ./run.sh 4            offline self-test, no UPS needed
#   ./run.sh setup        change the UPS address / community
#   ./run.sh 3 --only C-6 --psd-watch 300     anything after the number goes straight to the test script
#
# Needs only python3 (standard library). Settings: monitor_settings.json next to this file (not in git).
set -e
cd "$(dirname "$0")"
CFG=monitor_settings.json          # the name the test script reads

say() { printf '%s\n' "$*"; }

# ---------------------------------------------------------------- python
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,7) else 1)'; then
    say "Python 3.7+ not found - installing python3 ..."
    sudo apt-get update && sudo apt-get install -y python3
fi

# ---------------------------------------------------------------- settings
getcfg() { python3 -c "import json,sys; print(json.load(open('$CFG')).get('$1') or '')" 2>/dev/null || true; }
src_ip_for() {   # the Pi's own address on the route to the UPS
    ip -4 route get "$1" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1
}
setup() {
    old_host=$(getcfg host); old_comm=$(getcfg community); old_ro=$(getcfg ro_community)
    [ -n "$old_host" ] || old_host=192.168.8.123
    [ -n "$old_comm" ] || old_comm=test3
    say ""
    say "=== Setup"
    printf 'UPS / SNMP module IP address        [%s]: ' "$old_host"; read -r host; [ -n "$host" ] || host=$old_host
    printf 'Read-write community                [%s]: ' "$old_comm"; read -r comm; [ -n "$comm" ] || comm=$old_comm
    printf 'Read-only community (blank = none)  [%s]: ' "$old_ro"; read -r ro; [ -n "$ro" ] || ro=$old_ro
    me=$(src_ip_for "$host")
    python3 - "$CFG" "$host" "$comm" "$ro" "$me" <<'EOF'
import json, sys
p, host, comm, ro, me = sys.argv[1:6]
json.dump({"host": host, "community": comm, "ro_community": ro, "bind": me, "trap_bind": "0.0.0.0",
           "trap_port": 162, "port": 161}, open(p, "w"), indent=1)
EOF
    say "Saved to $(pwd)/$CFG"
}

MODE=${1:-}
[ -n "$MODE" ] && shift || true
if [ "$MODE" = "setup" ] || { [ ! -f "$CFG" ] && [ "$MODE" != "4" ]; }; then
    setup
    [ "$MODE" = "setup" ] && MODE=""
fi
HOST=$(getcfg host); COMM=$(getcfg community)
ME=""
[ -n "$HOST" ] && ME=$(src_ip_for "$HOST")
if [ -f "$CFG" ] && [ -n "$ME" ] && [ "$ME" != "$(getcfg bind)" ]; then      # Pi moved network: refresh the saved source IP
    python3 -c "import json; p='$CFG'; d=json.load(open(p)); d['bind']='$ME'; json.dump(d, open(p,'w'), indent=1)"
fi

# ---------------------------------------------------------------- menu
if [ -z "$MODE" ]; then
    say ""
    say "ISR301 SNMP function test   UPS $HOST   community '$COMM'   this Pi ${ME:-?}"
    say ""
    say "  1  Read-only checks (G K X A)                 safe"
    say "  2  Read-only + writes + guided trap steps     safe; you pull / restore AC when asked"
    say "  3  Everything incl. control functions         OUTPUT GOES OFF/ON - dummy load only"
    say "  4  Offline self-test (no UPS needed)"
    say "  5  Change UPS address / community"
    say ""
    printf 'Choose 1-5: '; read -r MODE
fi
case "$MODE" in
    1) EXTRA="" ;;
    2) EXTRA="--writes --traps" ;;
    3) EXTRA="--writes --traps --control" ;;
    4) EXTRA="--selftest" ;;
    5) setup; exec sh "$(basename "$0")" ;;
    *) say "Unknown choice '$MODE'"; exit 2 ;;
esac

# ---------------------------------------------------------------- pre-flight (not for the self-test)
if [ "$MODE" != "4" ]; then
    if command -v ping >/dev/null 2>&1 && ! ping -c 1 -W 2 "$HOST" >/dev/null 2>&1; then
        say "WARNING: $HOST does not answer ping (the module may still answer SNMP). Check the cable / address: ./run.sh setup"
    fi
    say ""
    say "Module web page must allow this Pi:"
    say "  * SNMP community '$COMM' - manager / source address = ${ME:-<this Pi IP>} (the module ignores other sources)"
    case "$EXTRA" in *--traps*)
        say "  * Trap receiver = ${ME:-<this Pi IP>}, port 162, community '$COMM'"
        say "  * Stop trap_monitor.py first if it is running (it also uses port 162)." ;;
    esac
fi

# ---------------------------------------------------------------- run (sudo only when UDP 162 needs it)
SUDO=""
case "$EXTRA" in *--traps*)
    if [ "$(id -u)" != "0" ] && ! python3 -c 'import socket; s=socket.socket(2,2); s.bind(("",162))' 2>/dev/null; then
        say "(trap receiver needs UDP 162 - running with sudo; 'sh ../setup.sh --lowport' once removes this)"
        SUDO="sudo"
    fi ;;
esac
set +e
$SUDO python3 isr_snmp_function_test.py $EXTRA "$@"
rc=$?
set -e
[ -n "$SUDO" ] && [ -d function_test_logs ] && sudo chown -R "$(id -u):$(id -g)" function_test_logs 2>/dev/null || true

last=$(ls -1dt function_test_logs/run_* 2>/dev/null | head -n1)
say ""
if [ -n "$last" ] && [ "$MODE" != "4" ]; then
    say "Report : $(pwd)/$last/report.md"
    say "Results: $(pwd)/$last/results.csv"
fi
exit $rc
