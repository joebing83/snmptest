#!/usr/bin/env python3
"""SNMP trap monitor for the iSite PRO / ISR301 module.  Python 3.7+, standard library only.

Runs on a Raspberry Pi (or any PC).  Prints every SNMP v1/v2c trap it receives, decoded with
RFC 1628 UPS-MIB names, with a timestamp.  Optional extras:

  * marker listener (UDP, default port 9999): the bench PC that drives the UPS emulator sends a
    line such as "ACTION: Utility FAIL" and it is printed in the same console, so you can see which
    scenario step caused which trap and how many seconds later.
  * poller (--poll MODULE_IP): reads the key UPS OIDs and prints a STATE line whenever one changes,
    plus an immediate read after every trap.  It also reads the module's own "traps sent" counter
    (snmpOutTraps) so you can tell "module never sent it" from "sent but never received".
  * CSV log of everything in ./logs

Usage
    sudo python3 trap_monitor.py                      traps on UDP 162 (root needed for port < 1024)
    python3 trap_monitor.py --port 1162               no root; point the module's trap receiver at port 1162
    python3 trap_monitor.py --poll 192.168.8.123      also poll the module (its SNMP ACL must allow this host)
    python3 trap_monitor.py --selftest                offline check of the decoder + loopback test
    python3 trap_monitor.py --send-test 192.168.8.50  send sample traps to another running monitor
    python3 trap_monitor.py --send-marker 192.168.8.50 "ACTION: hello"
"""
import sys
if sys.version_info < (3, 7):
    sys.exit("trap_monitor.py needs Python 3.7+ (found %d.%d). On a Pi: sudo apt install python3  "
             "or run ./setup.sh" % sys.version_info[:2])
import argparse
import csv
import datetime
import os
import socket
import sys
import threading
import time

# ------------------------------------------------------------------ BER helpers


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def enc_int(v):
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(0x02, v.to_bytes(n, "big", signed=True))


def enc_oid(s):
    p = [int(x) for x in s.strip(".").split(".")]
    out = bytes([40 * p[0] + p[1]])
    for x in p[2:]:
        c = [x & 0x7F]
        x >>= 7
        while x:
            c.append(0x80 | (x & 0x7F))
            x >>= 7
        out += bytes(reversed(c))
    return tlv(0x06, out)


def dec_oid(b):
    if not b:
        return ""
    p = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(v)
            v = 0
    return ".".join(map(str, p))


def read_tlv(b, i=0):
    tag = b[i]
    ln = b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    if i + ln > len(b):
        raise ValueError("truncated BER")
    return tag, b[i:i + ln], i + ln


def dec_val(tag, body):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):                      # counter32 / gauge32 / ticks / counter64
        return int.from_bytes(body, "big")
    if tag == 0x04:
        try:
            s = body.decode("utf-8")
            return s if s.isprintable() else "0x" + body.hex()
        except UnicodeDecodeError:
            return "0x" + body.hex()
    if tag == 0x06:
        return dec_oid(body)
    if tag == 0x40 and len(body) == 4:                       # IpAddress
        return ".".join(str(x) for x in body)
    if tag == 0x05:
        return None
    if tag in (0x80, 0x81, 0x82):
        return "noSuchObject/Instance/EndOfMib"
    return "0x" + body.hex()


def split_seq(b):
    out, i = [], 0
    while i < len(b):
        t, body, i = read_tlv(b, i)
        out.append((t, body))
    return out


def varbinds(b):
    out = []
    for _, vb in split_seq(b):
        (_, ob), (t, vv) = split_seq(vb)[:2]
        out.append((dec_oid(ob), dec_val(t, vv)))
    return out


# ------------------------------------------------------------------ names (RFC 1628 UPS-MIB)
B = "1.3.6.1.2.1.33.1."
NAMES = {
    "1.1": "upsIdentManufacturer", "1.2": "upsIdentModel", "1.3": "upsIdentUPSSoftwareVersion",
    "1.4": "upsIdentAgentSoftwareVersion", "1.5": "upsIdentName", "1.6": "upsIdentAttachedDevices",
    "2.1": "upsBatteryStatus", "2.2": "upsSecondsOnBattery (s)",
    "2.3": "upsEstimatedMinutesRemaining (min)", "2.4": "upsEstimatedChargeRemaining (%)",
    "2.5": "upsBatteryVoltage (0.1 V)", "2.6": "upsBatteryCurrent (0.1 A)",
    "2.7": "upsBatteryTemperature (C)",
    "3.1": "upsInputLineBads", "3.2": "upsInputNumLines", "3.3.1.1": "upsInputLineIndex",
    "3.3.1.2": "upsInputFrequency (0.1 Hz)", "3.3.1.3": "upsInputVoltage (V)",
    "3.3.1.4": "upsInputCurrent (0.1 A)", "3.3.1.5": "upsInputTruePower (W)",
    "4.1": "upsOutputSource", "4.2": "upsOutputFrequency (0.1 Hz)", "4.3": "upsOutputNumLines",
    "4.4.1.1": "upsOutputLineIndex", "4.4.1.2": "upsOutputVoltage (V)",
    "4.4.1.3": "upsOutputCurrent (0.1 A)", "4.4.1.4": "upsOutputPower (W)",
    "4.4.1.5": "upsOutputPercentLoad (%)",
    "5.1": "upsBypassFrequency (0.1 Hz)", "5.2": "upsBypassNumLines",
    "6.1": "upsAlarmsPresent", "6.2.1.1": "upsAlarmId", "6.2.1.2": "upsAlarmDescr",
    "6.2.1.3": "upsAlarmTime (ticks)",
    "7.3": "upsTestResultsSummary", "7.4": "upsTestResultsDetail",
    "8.1": "upsShutdownType", "8.2": "upsShutdownAfterDelay (s)", "8.3": "upsStartupAfterDelay (s)",
    "9.7": "upsConfigLowBattTime (min)",
}
GEN_NAMES = {
    "1.3.6.1.2.1.1.3.0": "sysUpTime", "1.3.6.1.6.3.1.1.4.1.0": "snmpTrapOID",
    "1.3.6.1.6.3.1.1.4.3.0": "snmpTrapEnterprise", "1.3.6.1.2.1.11.29.0": "snmpOutTraps",
    "1.3.6.1.2.1.1.1.0": "sysDescr", "1.3.6.1.2.1.1.5.0": "sysName",
}
ALARMS = {1: "BatteryBad", 2: "OnBattery", 3: "LowBattery", 4: "DepletedBattery", 5: "TempBad",
          6: "InputBad", 7: "OutputBad", 8: "OutputOverload", 9: "OnBypass", 10: "BypassBad",
          11: "OutputOffAsRequested", 12: "UpsOffAsRequested", 13: "ChargerFailed",
          14: "UpsOutputOff", 15: "UpsSystemOff", 16: "FanFailure", 17: "FuseFailure",
          18: "GeneralFault", 19: "DiagnosticTestFailed", 20: "CommunicationsLost",
          21: "AwaitingPower", 22: "ShutdownPending", 23: "ShutdownImminent", 24: "TestInProgress"}
ENUMS = {
    "2.1.0": {1: "unknown", 2: "normal", 3: "low", 4: "depleted"},
    "4.1.0": {1: "other", 2: "none - OFF", 3: "normal - AC", 4: "bypass", 5: "battery",
              6: "booster", 7: "reducer"},
}
TRAP_NAMES = {
    "1.3.6.1.6.3.1.1.5.1": "coldStart", "1.3.6.1.6.3.1.1.5.2": "warmStart",
    "1.3.6.1.6.3.1.1.5.3": "linkDown", "1.3.6.1.6.3.1.1.5.4": "linkUp",
    "1.3.6.1.6.3.1.1.5.5": "authenticationFailure",
    "1.3.6.1.2.1.33.2.1": "upsTrapOnBattery", "1.3.6.1.2.1.33.2.2": "upsTrapTestCompleted",
    "1.3.6.1.2.1.33.2.3": "upsTrapAlarmEntryAdded", "1.3.6.1.2.1.33.2.4": "upsTrapAlarmEntryRemoved",
}
V1_GENERIC = {0: "coldStart", 1: "warmStart", 2: "linkDown", 3: "linkUp", 4: "authenticationFailure",
              5: "egpNeighborLoss", 6: "enterpriseSpecific"}
ALARM_BASE = B + "6.3."


def name_for(oid):
    if oid in GEN_NAMES:
        return GEN_NAMES[oid]
    if oid.startswith(B):
        parts = oid[len(B):].split(".")
        for k in range(len(parts), 0, -1):
            key = ".".join(parts[:k])
            if key in NAMES:
                rest = parts[k:]
                return NAMES[key] + ("" if rest == ["0"] or not rest else "[%s]" % ".".join(rest))
    return oid


def fmt_val(oid, v):
    if v is None:
        return ""
    if isinstance(v, str) and v.startswith(ALARM_BASE):
        try:
            n = int(v.split(".")[-1])
            return "alarm: %s (%d)" % (ALARMS.get(n, "?"), n)
        except ValueError:
            pass
    if isinstance(v, str) and v in TRAP_NAMES:
        return "%s (%s)" % (TRAP_NAMES[v], v)
    if oid.startswith(B):
        e = ENUMS.get(oid[len(B):])
        if e and isinstance(v, int):
            return "%d (%s)" % (v, e[v]) if v in e else str(v)
    return str(v)


# ------------------------------------------------------------------ trap decoding
def decode_trap(data):
    """-> dict(version, community, name, detail, vbs[(oid, value)])   raises on garbage"""
    _, msg, _ = read_tlv(data)
    parts = split_seq(msg)
    version = int.from_bytes(parts[0][1], "big")
    if version == 3:
        return dict(version="v3", community="", name="SNMPv3 message (not decoded)", detail="", vbs=[])
    community = parts[1][1].decode("latin1")
    tag, pdu = parts[2]
    f = split_seq(pdu)
    if tag == 0xA4:                                           # v1 trap
        ent = dec_oid(f[0][1])
        agent = ".".join(str(x) for x in f[1][1]) if len(f[1][1]) == 4 else "?"
        gen = int.from_bytes(f[2][1], "big")
        spec = int.from_bytes(f[3][1], "big")
        ticks = int.from_bytes(f[4][1], "big")
        name = V1_GENERIC.get(gen, "generic%d" % gen)
        if gen == 6:
            for cand in ("%s.%d" % (ent, spec), "%s.0.%d" % (ent, spec)):
                if cand in TRAP_NAMES:
                    name = TRAP_NAMES[cand]
                    break
            else:
                name = "enterpriseSpecific %s #%d" % (ent, spec)
        detail = "enterprise=%s agent=%s uptime=%.2fs" % (ent, agent, ticks / 100.0)
        return dict(version="v1", community=community, name=name, detail=detail, vbs=varbinds(f[5][1]))
    vbs = varbinds(f[3][1])                                   # v2c trap (A7) / inform (A6)
    name = "inform" if tag == 0xA6 else "trap"
    for oid, val in vbs:
        if oid == "1.3.6.1.6.3.1.1.4.1.0":
            name = TRAP_NAMES.get(val, "trap " + str(val))
    return dict(version="v2c" + (" INFORM" if tag == 0xA6 else ""), community=community, name=name,
                detail="", vbs=vbs)


def build_v1_trap(community, enterprise, specific, vbs, agent=(192, 168, 8, 123), ticks=1234):
    body = (enc_oid(enterprise) + tlv(0x40, bytes(agent)) + enc_int(6) + enc_int(specific)
            + tlv(0x43, ticks.to_bytes(4, "big")) + tlv(0x30, b"".join(vb(o, v) for o, v in vbs)))
    return tlv(0x30, enc_int(0) + tlv(0x04, community.encode()) + tlv(0xA4, body))


def vb(oid, v):
    if isinstance(v, int):
        val = enc_int(v)
    elif isinstance(v, str) and v[:1].isdigit() and "." in v:
        val = enc_oid(v)
    else:
        val = tlv(0x04, str(v).encode())
    return tlv(0x30, enc_oid(oid) + val)


def build_v2_trap(community, trap_oid, vbs, ticks=1234):
    all_vbs = [("1.3.6.1.2.1.1.3.0", 0), ("1.3.6.1.6.3.1.1.4.1.0", trap_oid)] + list(vbs)
    items = []
    for o, v in all_vbs:
        if o == "1.3.6.1.2.1.1.3.0":
            items.append(tlv(0x30, enc_oid(o) + tlv(0x43, ticks.to_bytes(4, "big"))))
        else:
            items.append(vb(o, v))
    pdu = enc_int(777) + enc_int(0) + enc_int(0) + tlv(0x30, b"".join(items))
    return tlv(0x30, enc_int(1) + tlv(0x04, community.encode()) + tlv(0xA7, pdu))


# ------------------------------------------------------------------ small SNMP v2c client (poller)
class Snmp:
    def __init__(self, host, community, timeout=2.0, port=161):
        self.addr = (host, port)
        self.c = community
        self.rid = int(time.time()) & 0xFFFFFF
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)

    def req(self, kind, oid):
        self.rid += 1
        tag = {"get": 0xA0, "next": 0xA1}[kind]
        pdu = enc_int(self.rid) + enc_int(0) + enc_int(0) + tlv(0x30, tlv(0x30, enc_oid(oid) + tlv(0x05, b"")))
        pkt = tlv(0x30, enc_int(1) + tlv(0x04, self.c.encode()) + tlv(tag, pdu))
        self.sock.sendto(pkt, self.addr)
        while True:
            data, _ = self.sock.recvfrom(65535)
            _, msg, _ = read_tlv(data)
            p = split_seq(msg)
            f = split_seq(p[2][1])
            if int.from_bytes(f[0][1], "big", signed=True) != self.rid:
                continue
            if int.from_bytes(f[1][1], "big"):
                return None
            v = varbinds(f[3][1])
            return v[0] if v else None

    def get(self, oid):
        r = self.req("get", oid)
        return None if r is None or r[1] == "noSuchObject/Instance/EndOfMib" else r[1]

    def walk(self, root):
        cur = root
        while True:
            r = self.req("next", cur)
            if r is None or not r[0].startswith(root + ".") or r[1] == "noSuchObject/Instance/EndOfMib":
                return
            cur = r[0]
            yield r


POLL_OIDS = [
    ("battery", B + "2.1.0"), ("onBatt s", B + "2.2.0"), ("min left", B + "2.3.0"),
    ("charge %", B + "2.4.0"), ("batt V*0.1", B + "2.5.0"), ("in V", B + "3.3.1.3.1"),
    ("out source", B + "4.1.0"), ("out V", B + "4.4.1.2.1"), ("load %", B + "4.4.1.5.1"),
    ("alarms", B + "6.1.0"),
]
OUT_TRAPS = "1.3.6.1.2.1.11.29.0"


# ------------------------------------------------------------------ console + log
class Out:
    COL = dict(red="31", green="32", yellow="33", blue="34", magenta="35", cyan="36", grey="90", bold="1")

    def __init__(self, log_dir, color):
        self.lock = threading.Lock()
        self.color = color
        os.makedirs(log_dir, exist_ok=True)
        self.path = os.path.join(log_dir, "traps_%s.csv" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
        self.f = open(self.path, "w", newline="", encoding="utf-8")
        self.w = csv.writer(self.f)
        self.w.writerow(["time", "kind", "source", "text"])
        self.t0 = time.monotonic()

    def paint(self, text, c):
        return "\033[%sm%s\033[0m" % (self.COL[c], text) if self.color and c else text

    def line(self, kind, text, src="", colour=None, extra=()):
        now = datetime.datetime.now()
        stamp = now.strftime("%H:%M:%S.%f")[:-3]
        head = "%s  %-6s" % (stamp, kind)
        with self.lock:
            print("%s %s%s" % (self.paint(head, colour or "grey"), self.paint(text, colour), ""), flush=True)
            self.w.writerow([now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], kind, src, text])
            for e in extra:
                print("%s    %s" % (" " * 16, e), flush=True)
                self.w.writerow([now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], kind + "+", src, e])
            self.f.flush()

    def close(self):
        self.f.close()


def severity(name):
    n = name.lower()
    if "removed" in n:
        return "green"
    if any(k in n for k in ("onbattery", "alarmentryadded", "lowbatt", "fail", "depleted", "bad")):
        return "red"
    if any(k in n for k in ("test", "cold", "warm", "link")):
        return "yellow"
    return "cyan"


# ------------------------------------------------------------------ monitor
class Monitor:
    def __init__(self, a, out):
        self.a = a
        self.out = out
        self.stop = threading.Event()
        self.counts = {}
        self.last_marker = None          # (monotonic, text)
        self.poll_now = threading.Event()
        self.module_traps_first = None
        self.module_traps_last = None
        self.received = 0

    # -- traps
    def trap_loop(self, sock):
        sock.settimeout(0.5)
        while not self.stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.handle_trap(data, addr)

    def handle_trap(self, data, addr):
        self.received += 1
        try:
            t = decode_trap(data)
        except Exception as e:  # noqa: BLE001
            self.out.line("TRAP?", "undecodable %d bytes from %s: %s | %s" % (len(data), addr[0], e, data.hex()),
                          addr[0], "magenta")
            return
        self.counts[t["name"]] = self.counts.get(t["name"], 0) + 1
        lat = ""
        if self.last_marker:
            lat = "   (+%.1f s after: %s)" % (time.monotonic() - self.last_marker[0], self.last_marker[1])
        warn = ""
        if self.a.community and t["community"] and t["community"] != self.a.community:
            warn = "   [community '%s' != expected '%s']" % (t["community"], self.a.community)
        text = "%s  %s  %s community=%s%s%s" % (addr[0], t["name"], t["version"], t["community"],
                                               ("  " + t["detail"]) if t["detail"] else "", lat + warn)
        extra = ["%s = %s" % (name_for(o), fmt_val(o, v)) for o, v in t["vbs"]
                 if o not in ("1.3.6.1.2.1.1.3.0", "1.3.6.1.6.3.1.1.4.1.0")]
        self.out.line("TRAP", text, addr[0], severity(t["name"]), extra)
        self.poll_now.set()

    # -- markers from the bench PC
    def marker_loop(self, sock):
        sock.settimeout(0.5)
        while not self.stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", "replace").strip()
            if text.upper().startswith("ACTION") or text.upper().startswith("STEP"):
                self.last_marker = (time.monotonic(), text.split(":", 1)[-1].strip())
                self.out.line("ACTION", text, addr[0], "blue")
            else:
                self.out.line("PC", text, addr[0], "grey")

    # -- poller
    def poll_loop(self):
        c = Snmp(self.a.poll, self.a.poll_community)
        prev, prev_alarms = {}, None
        self.out.line("POLL", "polling %s every %.0f s (community %s)" % (self.a.poll, self.a.poll_every, self.a.poll_community))
        while not self.stop.is_set():
            cur = {}
            try:
                for n, o in POLL_OIDS:
                    cur[n] = c.get(o)
                alarms = sorted(fmt_val("", v) for _, v in c.walk(B + "6.2.1.2"))
                sent = c.get(OUT_TRAPS)
            except socket.timeout:
                self.out.line("POLL", "no SNMP reply from %s (wrong community, or this host not in the module's SNMP ACL?)" % self.a.poll, "", "magenta")
                self.poll_now.wait(self.a.poll_every)
                self.poll_now.clear()
                continue
            except Exception as e:  # noqa: BLE001
                self.out.line("POLL", "poll error: %r" % (e,), "", "magenta")
                self.poll_now.wait(self.a.poll_every)
                self.poll_now.clear()
                continue
            if sent is not None:
                if self.module_traps_first is None:
                    self.module_traps_first = sent
                if self.module_traps_last is not None and sent != self.module_traps_last:
                    self.out.line("POLL", "module trap counter (snmpOutTraps) %s -> %s   received here so far: %d" % (
                        self.module_traps_last, sent, self.received), "", "yellow")
                self.module_traps_last = sent
            if cur != prev or alarms != prev_alarms:
                oids = dict(POLL_OIDS)
                txt = "  ".join("%s=%s" % (n, fmt_val(oids[n], v)) for n, v in cur.items())
                self.out.line("STATE", txt, "", "cyan", ["active alarms: %s" % (", ".join(alarms) if alarms else "none")])
                prev, prev_alarms = cur, alarms
            self.poll_now.wait(self.a.poll_every)
            self.poll_now.clear()

    def summary(self):
        lines = ["traps received: %d" % self.received]
        for k, v in sorted(self.counts.items()):
            lines.append("   %-34s %d" % (k, v))
        if self.module_traps_first is not None and self.module_traps_last is not None:
            lines.append("module snmpOutTraps went %s -> %s (sent %d while running, received %d here)" % (
                self.module_traps_first, self.module_traps_last, self.module_traps_last - self.module_traps_first,
                self.received))
        return lines


def bind_udp(host, port, what):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
    except PermissionError:
        sys.exit("Cannot bind UDP %d (%s): permission denied.\n"
                 "  run with sudo, or use --port 1162 and set the module's trap receiver port to 1162,\n"
                 "  or: sudo setcap cap_net_bind_service=+ep \"$(readlink -f \"$(command -v python3)\")\"" % (port, what))
    except OSError as e:
        sys.exit("Cannot bind UDP %s:%d (%s): %s  (another trap receiver such as snmptrapd running?)" % (host or "*", port, what, e))
    return s


def my_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.8.1", 9))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        ips.update(i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    return sorted(ips - {"127.0.0.1"})


# ------------------------------------------------------------------ self test / senders
def selftest():
    ok = True

    def check(label, cond):
        nonlocal ok
        print("  %-62s %s" % (label, "ok" if cond else "FAIL"))
        ok &= bool(cond)

    print("decoder self-test")
    v1 = build_v1_trap("test3", "1.3.6.1.2.1.33.2", 1, [(B + "2.2.0", 0)])
    t = decode_trap(v1)
    check("v1 upsTrapOnBattery name", t["name"] == "upsTrapOnBattery")
    check("v1 community + varbind", t["community"] == "test3" and t["vbs"] == [(B + "2.2.0", 0)])
    v2 = build_v2_trap("test3", "1.3.6.1.2.1.33.2.3", [(B + "6.2.1.1.5", 5), (B + "6.2.1.2.5", ALARM_BASE + "3")])
    t = decode_trap(v2)
    check("v2c upsTrapAlarmEntryAdded name", t["name"] == "upsTrapAlarmEntryAdded")
    check("v2c alarm descr formatted LowBattery", "LowBattery" in fmt_val(B + "6.2.1.2.5", t["vbs"][-1][1]))
    t = decode_trap(build_v2_trap("x", "1.3.6.1.6.3.1.1.5.1", []))
    check("v2c coldStart name", t["name"] == "coldStart")
    check("v1 enterprise-specific unknown", "enterpriseSpecific" in decode_trap(
        build_v1_trap("c", "1.3.6.1.4.1.935.1", 9, []))["name"])
    try:
        decode_trap(b"\x30\x05garbage")
        check("garbage raises", False)
    except Exception:  # noqa: BLE001
        check("garbage raises", True)

    print("loopback test (UDP)")
    a = argparse.Namespace(community="test3", poll=None)
    out = Out(os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs"), False)
    m = Monitor(a, out)
    ts = bind_udp("127.0.0.1", 0, "selftest trap")
    ms = bind_udp("127.0.0.1", 0, "selftest marker")
    threading.Thread(target=m.trap_loop, args=(ts,), daemon=True).start()
    threading.Thread(target=m.marker_loop, args=(ms,), daemon=True).start()
    snd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    snd.sendto(b"ACTION: Utility FAIL", ("127.0.0.1", ms.getsockname()[1]))
    time.sleep(0.2)
    snd.sendto(v1, ("127.0.0.1", ts.getsockname()[1]))
    snd.sendto(v2, ("127.0.0.1", ts.getsockname()[1]))
    time.sleep(0.5)
    check("2 traps received over UDP", m.received == 2)
    check("marker recorded", m.last_marker and "Utility FAIL" in m.last_marker[1])
    m.stop.set()
    out.close()
    print("PASS" if ok else "FAILED")
    return 0 if ok else 1


def send_test(host, port, community):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(build_v1_trap(community, "1.3.6.1.2.1.33.2", 1, [(B + "2.2.0", 0)]), (host, port))
    s.sendto(build_v2_trap(community, "1.3.6.1.2.1.33.2.3", [(B + "6.2.1.1.9", 9), (B + "6.2.1.2.9", ALARM_BASE + "3")]),
             (host, port))
    print("sent 2 sample traps to %s:%d (v1 upsTrapOnBattery, v2c upsTrapAlarmEntryAdded LowBattery)" % (host, port))


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=162, help="UDP trap port (default 162, needs root on Linux)")
    ap.add_argument("--bind", default="0.0.0.0", help="address to listen on (default all)")
    ap.add_argument("--community", default="test3", help="expected trap community, mismatches are flagged (''=any)")
    ap.add_argument("--marker-port", type=int, default=9999, help="UDP port for bench-PC action markers (0=off)")
    ap.add_argument("--poll", metavar="MODULE_IP", help="also poll this module over SNMP")
    ap.add_argument("--poll-community", default="test3")
    ap.add_argument("--poll-every", type=float, default=5.0)
    ap.add_argument("--log-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs"))
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--send-test", metavar="HOST", help="send two sample traps to HOST:--port")
    ap.add_argument("--send-marker", nargs=2, metavar=("HOST", "TEXT"))
    a = ap.parse_args()

    if a.selftest:
        sys.exit(selftest())
    if a.send_test:
        send_test(a.send_test, a.port, a.community or "test3")
        return
    if a.send_marker:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(a.send_marker[1].encode(), (a.send_marker[0], a.marker_port or 9999))
        print("marker sent")
        return

    if os.name == "nt":
        os.system("")                                       # enable ANSI colours in the Windows console
    out = Out(a.log_dir, sys.stdout.isatty() and not a.no_color)
    m = Monitor(a, out)
    ts = bind_udp(a.bind, a.port, "traps")
    threading.Thread(target=m.trap_loop, args=(ts,), daemon=True).start()
    ips = my_ips()
    out.line("START", "listening for traps on UDP %s:%d  (expected community '%s')" % (a.bind, a.port, a.community), "", "green")
    out.line("START", "this host: %s -> set the module's trap receiver to one of these, port %d" % (", ".join(ips) or "?", a.port), "", "green")
    if a.marker_port:
        ms = bind_udp(a.bind, a.marker_port, "markers")
        threading.Thread(target=m.marker_loop, args=(ms,), daemon=True).start()
        out.line("START", "marker listener on UDP %d (bench PC: run_trap_test.py --pi %s)" % (a.marker_port, ips[0] if ips else "<this IP>"), "", "green")
    if a.poll:
        threading.Thread(target=m.poll_loop, daemon=True).start()
    out.line("START", "log: %s   (Ctrl+C to stop)" % out.path, "", "grey")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    m.stop.set()
    print()
    for ln in m.summary():
        out.line("SUMMARY", ln)
    out.close()


if __name__ == "__main__":
    main()
