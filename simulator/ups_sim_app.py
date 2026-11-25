#!/usr/bin/env python
"""ISR301 UPS simulator for the iSite PRO SNMP module (serial side) + SNMP trap catcher.

The app plays the DSP.  It answers the module's serial polls (^P003ST1 ... ) through the
Analog Discovery 3 (DIO6 drives P4 pin 4, DIO7 listens on P4 pin 3) with replies built from
parameters you set in this window.  Change the parameters, or press a scenario (utility
failure, brownout, battery low, fan fail, ...), and the module sees the change on its next
poll (a full cycle takes about 13.5 s) and should raise the matching SNMP traps / alarms.

  * Serial tab      every frame to/from the module
  * Traps tab       SNMP traps received on UDP 162 (set this PC as a trap receiver in the
                    module web page: Network Advanced > SNMP > Trap Receivers)
  * Timeline tab    simulator events, serial SETs, traps and SNMP read-backs on one clock
  * "Read module"   SNMP GETs the module so you can see what it reports for the simulated state

Modes:  "AD3 serial"            real hardware.  The real UPS must be DISCONNECTED.
        "Virtual module"        no hardware: the app polls itself like the module does (demo/test).
        "Sniff (real UPS)"      real UPS CONNECTED.  The AD3 only listens: DIO7 = module TX
                                (P4 pin 3), DIO6 = UPS TX (P4 pin 4).  Nothing is driven.
                                Every poll reply is decoded and shown next to the SNMP OID the
                                module should serve from it ("OID correlation" tab), and every
                                SNMP SET sent from the "SNMP SET" tab is checked against the
                                serial frame it should produce ("SET checks" tab).

Windows: "Run UPS Simulator.bat".   Linux/Pi: ./setup_pi.sh once, then  python3 ups_sim_app.py
Needs: Python 3, tkinter, numpy, WaveForms SDK (AD3 modes only; virtual mode needs no hardware).
Everything is logged to sim_logs/ next to this file.  Model + protocol: ups_model.py,
sniff decoding + OID map: sniff_core.py.

Headless sniff run (same code path, prints the log, closes itself):
    python ups_sim_app.py --sniff-run 120 --seq "8.2.0=30@20,8.2.0=-1@30" --auto-read
"""
import csv
import datetime
import json
import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)

from ups_model import BAT_MODES, DEFAULTS, SRC_NAMES, UpsModel  # noqa: E402
import sniff_core as SC  # noqa: E402

# Segoe UI does not exist on Linux/macOS; Tk would silently fall back to something ugly.
UIFONT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
LOGDIR = os.path.join(HERE, "sim_logs")
SETTINGS = os.path.join(HERE, "sim_settings.json")
MODES = ["AD3 serial", "Virtual module", "Sniff (real UPS)"]
SNIFF = "Sniff (real UPS)"
CFG_DEFAULT = dict(mode="AD3 serial", eol="CR", delay_ms=15, answer=True,
                   trap_bind="192.168.8.154", trap_port=162,
                   host="192.168.8.123", community="test3", snmp_bind="192.168.8.154",
                   snmp_every=5, sniff_window=5.0, pol_module="inverted", pol_ups="inverted",
                   seq="8.2.0=30@0, 8.2.0=-1@10, 8.3.0=30@25, 8.3.0=-1@35, 8.4.0=10@50")
POLL_WHAT = {"ST1": "battery", "ST2": "input", "ST3": "output", "ST4": "bypass", "ST5": "alarms",
             "NOM": "nominals", "MAN": "ident", "MOD": "ident", "VER": "ident", "UID": "ident"}
SET_PRESETS = [("Shutdown 30 s, auto-cancel at +10 s", [("8.2.0", 30, 0), ("8.2.0", -1, 10)]),
               ("Cancel shutdown   8.2.0 = -1", [("8.2.0", -1, 0)]),
               ("Startup after 30 s   8.3.0 = 30", [("8.3.0", 30, 0)]),
               ("Cancel startup   8.3.0 = -1", [("8.3.0", -1, 0)]),
               ("Reboot 10 s   8.4.0 = 10  (bypass ~15 s)", [("8.4.0", 10, 0)]),
               ("Shutdown type output   8.1.0 = 1", [("8.1.0", 1, 0)]),
               ("Auto restart on   8.5.0 = 1", [("8.5.0", 1, 0)])]


def parse_seq(text):
    """'8.2.0=30@0, 8.2.0=-1@10' -> [('8.2.0', 30, 0.0), ('8.2.0', -1, 10.0)]"""
    out = []
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        lhs, _, at = part.partition("@")
        oid, _, val = lhs.partition("=")
        out.append((oid.strip(), int(val), float(at) if at.strip() else 0.0))
    return out
EOLS = {"CR": "\r", "CRLF": "\r\n", "none": ""}
POLL_CYCLE = ["ST2", "NOM", "ST1", "ST3", "ST5"]          # what the module cycles through
# UPS-MIB output source (RFC 1628) the module should report for each DSP source code
MIB_SRC = {0: 3, 1: 5, 2: 4, 5: 2}
MIB_SRC_NAME = {1: "other", 2: "none", 3: "normal", 4: "bypass", 5: "battery", 6: "booster", 7: "reducer"}
B = "1.3.6.1.2.1.33.1."
SNMP_OIDS = [("batteryStatus", B + "2.1.0"), ("secOnBatt", B + "2.2.0"), ("minRemain", B + "2.3.0"),
             ("charge%", B + "2.4.0"), ("vbat(0.1V)", B + "2.5.0"), ("inV", B + "3.3.1.3.1"),
             ("outSource", B + "4.1.0"), ("outV", B + "4.4.1.2.1"), ("load%", B + "4.4.1.5.1"),
             ("alarms", B + "6.1.0")]


def now():
    return datetime.datetime.now()


# ====================================================================== backends
class Backend(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.app = app
        self.stop_ev = threading.Event()

    def stop(self):
        self.stop_ev.set()


class VirtualBackend(Backend):
    """Polls the model the way the module does.  For demos and for testing without the AD3."""

    def run(self):
        app = self.app
        app.sys("Virtual module started (no hardware): polling the simulator every 1.5 s")
        for c in ("MAN", "MOD", "VER"):
            app.process_frame("^P003" + c)
        i = 0
        while not self.stop_ev.wait(1.5):
            app.process_frame("^P003" + POLL_CYCLE[i % len(POLL_CYCLE)])
            i += 1
        app.sys("Virtual module stopped")


class AD3Backend(Backend):
    RATE = 200e3

    def run(self):
        app = self.app
        try:
            import numpy as np
            from ctypes import c_double, c_int, byref
            import ad3_ups_emulator as E
            dwf, h = E.open_ad3()
        except SystemExit as e:
            app.sys("AD3: %s" % e, err=True)
            app.backend_died()
            return
        except Exception as e:  # noqa: BLE001
            app.sys("AD3 start failed: %s (numpy / WaveForms SDK installed?)" % e, err=True)
            app.backend_died()
            return
        hz = c_double()
        dwf.FDwfDigitalOutInternalClockInfo(h, byref(hz))
        dwf.FDwfDeviceAutoConfigureSet(h, c_int(0))
        fs = E.start_rx(dwf, h, self.RATE)
        app.sys("AD3 open: listening on DIO%d (module TX), replying on DIO%d, %d baud, %.0f kHz sampling"
                % (E.RX_DIO, E.TX_DIO, E.BAUD, fs / 1e3))
        pending, plock, lost = [], threading.Lock(), [False]

        def drainer():
            while not self.stop_ev.is_set():
                c, l = E.drain_rx(dwf, h)
                lost[0] |= l
                if len(c):
                    with plock:
                        pending.append(c)
                time.sleep(0.002)
        threading.Thread(target=drainer, daemon=True).start()
        buf = np.zeros(0, np.uint16)
        bit_len = fs / E.BAUD
        tail = int(0.25 * fs)
        warned = False
        try:
            while not self.stop_ev.is_set():
                with plock:
                    got, pending[:] = list(pending), []
                if not got:
                    time.sleep(0.003)
                    continue
                buf = np.concatenate([buf] + got) if len(buf) else np.concatenate(got)
                bits = ((buf >> E.RX_DIO) & 1).astype(np.int8)
                chars = E.decode_uart(bits, fs, E.BAUD, True)
                cut = 0
                for msg, end_char in E.parse_sec(chars):
                    cut = max(cut, int(chars[end_char][0] * fs) + int(12 * bit_len))
                    reply = app.process_frame(msg)
                    if reply:
                        d = app.cfg["delay_ms"] / 1000.0
                        if d > 0:
                            time.sleep(d)
                        E.tx_send(dwf, h, reply, hz.value, True)
                if cut:
                    buf = buf[cut:]
                elif len(buf) > int(1.0 * fs):
                    buf = buf[-tail:]
                if lost[0] and not warned:
                    warned = True
                    app.sys("AD3 reported lost samples - a frame may have been missed", err=True)
        finally:
            self.stop_ev.set()
            time.sleep(0.05)
            try:
                dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(0))
                dwf.FDwfDeviceCloseAll()
            except Exception:  # noqa: BLE001
                pass
            app.sys("AD3 closed")


class SniffBackend(Backend):
    """Listen-only on both lines, for when the REAL UPS is connected.  Nothing is ever driven:
    the pattern generator and the static-IO outputs are reset/disabled before capture starts."""
    RATE = 50e3             # 5.2 samples per bit at 9600 (decoder samples mid-bit) -> 0.65 s FIFO headroom
    CONFIG = 3              # AD3 device configuration with the 32 Ki-sample digital-in buffer

    def run(self):
        app = self.app
        try:
            import numpy as np
            from ctypes import c_int
            import ad3_ups_emulator as E
            from ctypes import byref, create_string_buffer
            from dwf_compat import load_dwf
            dwf, h = load_dwf(), c_int()
            # device config 3 = 32 Ki-sample logic FIFO (config 0 has only 16 Ki)
            dwf.FDwfDeviceConfigOpen(c_int(-1), c_int(self.CONFIG), byref(h))
            if h.value == 0:
                e = create_string_buffer(512)
                dwf.FDwfGetLastErrorMsg(e)
                raise SystemExit("could not open the AD3: %s  (close WaveForms first)" % e.value.decode())
        except SystemExit as e:
            app.sys("AD3: %s" % e, err=True)
            app.backend_died()
            return
        except Exception as e:  # noqa: BLE001
            app.sys("AD3 start failed: %s (numpy / WaveForms SDK installed?)" % e, err=True)
            app.backend_died()
            return
        try:                                     # make sure the AD3 drives NOTHING
            dwf.FDwfDigitalOutReset(h)
            dwf.FDwfDigitalOutConfigure(h, c_int(0))
            dwf.FDwfDigitalIOReset(h)
            dwf.FDwfDigitalIOOutputEnableSet(h, c_int(0))
            dwf.FDwfDigitalIOConfigure(h)
        except Exception as e:  # noqa: BLE001
            app.sys("could not confirm the DIO outputs are off (%s) - stopping to be safe" % e, err=True)
            dwf.FDwfDeviceCloseAll()
            app.backend_died()
            return
        dwf.FDwfDeviceAutoConfigureSet(h, c_int(0))
        try:                                     # biggest on-device FIFO = most tolerance to PC hiccups
            bmax = c_int()
            dwf.FDwfDigitalInBufferSizeInfo(h, byref(bmax))
            dwf.FDwfDigitalInBufferSizeSet(h, bmax)
        except Exception:  # noqa: BLE001
            bmax = c_int(0)
        sys.setswitchinterval(0.001)             # let the drainer thread in often
        fs = E.start_rx(dwf, h, self.RATE)
        t_start = time.monotonic()               # acquisition started at the end of start_rx
        app.sys("AD3 digital-in FIFO %d samples = %.2f s of headroom" % (bmax.value, bmax.value / fs))
        chans = [SC.SerialChannel("module>UPS", E.RX_DIO, fs, polarity=app.cfg["pol_module"]),
                 SC.SerialChannel("UPS>module", E.TX_DIO, fs, polarity=app.cfg["pol_ups"])]
        app.sniff_chans = chans
        app.sys("SNIFF started (listen only, all AD3 outputs off): DIO%d = module TX (P4-3), DIO%d = UPS TX (P4-4), "
                "%d baud, %.0f kHz sampling" % (E.RX_DIO, E.TX_DIO, E.BAUD, fs / 1e3))
        pending, plock, lost = [], threading.Lock(), [False]

        def drainer():
            while not self.stop_ev.is_set():
                c, l = E.drain_rx(dwf, h)
                lost[0] |= l
                if len(c):
                    with plock:
                        pending.append(c)
                time.sleep(0.002)
        threading.Thread(target=drainer, daemon=True).start()
        warned, next_stat, nsamp = False, time.monotonic() + 30, 0
        try:
            while not self.stop_ev.is_set():
                with plock:
                    got, pending[:] = list(pending), []
                if not got:
                    time.sleep(0.005)
                    x = None
                else:
                    x = np.concatenate(got)
                    nsamp += len(x)
                for ch in chans:
                    for t0, t1, text, kind in ch.feed(x if x is not None else np.zeros(0, np.uint16)):
                        app.sniff_frame(ch.name, t_start + t0, text, kind)
                if lost[0] and not warned:
                    warned = True
                    app.sys("AD3 reported LOST samples - from here on a missing frame is not proof of "
                            "absence and serial timestamps may be off", err=True)
                if time.monotonic() > next_stat:
                    next_stat += 30
                    behind = (time.monotonic() - t_start) - nsamp / fs
                    app.sys("sniff health: %s | sample clock %.2f s behind PC clock"
                            % ("; ".join("%s DIO%d %d edges, polarity %s" % (c.name, c.pin, c.edges, c.polarity_name())
                                         for c in chans), behind),
                            err=any(c.edges == 0 for c in chans))
                    for c in chans:
                        if c.edges == 0:
                            app.sys("  NO TRAFFIC on %s (DIO%d): %s" % (c.name, c.pin,
                                    "UPS not connected / not answering, or DIO6 not on P4 pin 4"
                                    if c.name.startswith("UPS") else "module not polling, or DIO7 not on P4 pin 3"), err=True)
        finally:
            self.stop_ev.set()
            time.sleep(0.05)
            try:
                dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(0))
                dwf.FDwfDeviceCloseAll()
            except Exception:  # noqa: BLE001
                pass
            app.sys("AD3 closed (sniff)")


# ====================================================================== app
class App:
    def __init__(self, root, smoke=False, echo=False):
        self.root = root
        self.smoke = smoke
        self.echo = echo or smoke
        # sniff-mode state
        self.sniff_chans = []
        self.sniff_poll = None            # (cmd, t_mono) of the last module poll
        self.sniff_lastset = None         # (frame, t_mono) of the last module SET frame
        self.sniff_counts = dict(polls=0, replies=0, sets=0, acks=0, junk=0, unanswered=0)
        self.sniff_last_t = None
        self.serial_vals = {}             # (cmd, label) -> (raw, expected, oid, name, note, t_mono)
        self.snmp_vals = {}               # oid suffix -> (value, t_mono)
        self.real_frames = {}             # cmd -> last reply text from the real UPS
        self.set_watches = []
        self.set_lock = threading.Lock()
        self.snmp_busy = False
        self.set_results = []
        self.model = UpsModel()
        self.q = queue.Queue()
        self.cfg = dict(CFG_DEFAULT)
        try:
            with open(SETTINGS) as f:
                self.cfg.update(json.load(f))
        except Exception:  # noqa: BLE001
            pass
        self.backend = None
        self.trap_sock_stop = None
        self.polls = 0
        self.last_poll = None
        self.last_event_t = None
        self.t0 = time.monotonic()
        self.vars = {}
        os.makedirs(LOGDIR, exist_ok=True)
        self.csv_path = os.path.join(LOGDIR, "sim_%s.csv" % now().strftime("%Y%m%d_%H%M%S"))
        self.csv_f = open(self.csv_path, "w", newline="")
        self.csv = csv.writer(self.csv_f)
        self.csv.writerow(["wall_time", "t_s", "kind", "text"])
        root.title("ISR301 UPS simulator (serial emulation for iSite PRO)")
        root.geometry("1380x860")
        self.build()
        threading.Thread(target=self.sim_loop, daemon=True).start()
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.pump()

    # ------------------------------------------------------------ logging
    def log(self, kind, text, err=False, t_mono=None):
        t = now() if t_mono is None else now() - datetime.timedelta(seconds=time.monotonic() - t_mono)
        self.q.put((kind, text, t, err))

    # ------------------------------------------------------------ sniff mode (backend thread)
    def sniff_frame(self, direction, t, text, kind):
        """One decoded frame from the real link.  t = PC monotonic time of its first character."""
        c = self.sniff_counts
        self.sniff_last_t = t
        with self.set_lock:
            for w in self.set_watches:
                if w["t_send"] - 0.2 <= t <= w["t_send"] + w["window"]:
                    w["frames"].append((t, direction, text, kind))
        extra, err = "", False
        if direction == "module>UPS" and kind == "P":
            c["polls"] += 1
            if self.sniff_poll and self.sniff_poll[2] is False:
                c["unanswered"] += 1
            cmd = text[5:8]
            self.sniff_poll = (cmd, t, False)
            self.polls, self.last_poll = c["polls"], time.monotonic()
            extra = "poll %s (%s)" % (cmd, POLL_WHAT.get(cmd, "?"))
        elif direction == "module>UPS" and kind == "S":
            c["sets"] += 1
            self.sniff_lastset = (text, t)
            extra = "*** SET FRAME FROM MODULE: %s %s ***" % (text[5:8], text[8:])
            self.last_event_t = time.monotonic()
        elif direction == "UPS>module" and kind == "D":
            c["replies"] += 1
            p = self.sniff_poll
            if p and not p[2] and t - p[1] < 1.5:
                cmd = p[0]
                self.sniff_poll = (cmd, p[1], True)
                extra = "[%s reply +%.0f ms] %s" % (cmd, (t - p[1]) * 1000, self.decode_line(cmd, text, t))
            else:
                extra = "(reply with no poll before it)"
        elif direction == "UPS>module" and kind in "01":
            c["acks"] += 1
            word = "APPLIED" if kind == "1" else "REJECTED"
            s, p = self.sniff_lastset, self.sniff_poll
            if s and t - s[1] < 2.0 and (not p or s[1] > p[1]):
                extra = "DSP ack %s for %s after %.0f ms" % (word, s[0], (t - s[1]) * 1000)
                self.sniff_lastset = None
            elif p and not p[2] and t - p[1] < 1.5:
                self.sniff_poll = (p[0], p[1], True)
                extra = "DSP %s the poll %s" % (word, p[0])
            else:
                extra = "ack %s (no SET/poll just before it)" % word
        else:
            c["junk"] += 1
            err = True
            extra = "undecodable (%s)" % kind
        self.log("ser", "%-11s %-30s %s" % (direction, text, extra), err, t_mono=t)

    def decode_line(self, cmd, text, t):
        data = SC.reply_data(text)
        if data is None:
            return ""
        self.real_frames[cmd] = text
        parts = []
        for label, raw, oid, name, exp, note in SC.decode_reply(cmd, data):
            self.serial_vals[(cmd, label)] = (raw, exp, oid, name, note, t)
            if not oid:
                continue
            short = name[3:] if name.startswith("ups") else name
            got = self.snmp_vals.get(oid)
            if got is None:
                parts.append("%s=%s" % (short, exp))
            else:
                m = SC.values_match(exp, got[0], oid)
                parts.append("%s=%s(snmp %s%s)" % (short, exp, got[0], " MISMATCH" if m is False else ""))
        return "  ".join(parts)

    # ------------------------------------------------------------ SNMP SET + serial check
    def set_seq(self, items, label=None):
        """items: [(oid, value, at_s)] relative to now."""
        self.read_cfg()
        if label:
            self.log("snmpset", "sequence: %s" % label)
        t0 = time.monotonic()
        for oid, val, at in items:
            delay = max(0.0, t0 + at - time.monotonic())
            threading.Timer(delay, self.snmp_set, args=(oid, val)).start()

    def snmp_set(self, oid, val):
        threading.Thread(target=self._set_worker, args=(oid, int(val)), daemon=True).start()

    def _set_worker(self, oid, val):
        from isr_snmp_psd import ERR, Snmp
        cfg = self.cfg
        exp, alt, note = SC.expected_set_frames(oid, val)
        name = SC.SET_OIDS.get(oid, oid)
        try:
            c = Snmp(cfg["host"], int(cfg.get("port", 161)), cfg["community"], False, timeout=3.0, bind=cfg["snmp_bind"] or None)
        except Exception as e:  # noqa: BLE001
            self.log("snmpset", "SNMP SET %s = %d not sent: %s" % (oid, val, e), True)
            return
        w = dict(oid=oid, val=val, name=name, exp=exp, alt=alt, note=note, frames=[],
                 window=float(cfg.get("sniff_window", 5.0)), t_send=time.monotonic(), result=None, t_reply=None)
        with self.set_lock:
            self.set_watches.append(w)
        self.last_event_t = w["t_send"]
        self.log("snmpset", ">>> SNMP SET %s %s = %d   (expect on serial: %s)" % (oid, name, val, exp or "nothing"),
                 t_mono=w["t_send"])
        full = oid if oid.startswith("1.") else SC.B + oid
        try:
            es, ei, _ = c.req("set", [(full, val)])
            w["result"] = ERR.get(es, es)
        except socket.timeout:
            w["result"] = "timeout (3 s, not retried)"
        except Exception as e:  # noqa: BLE001
            w["result"] = "error: %s" % e
        w["t_reply"] = time.monotonic()
        self.log("snmpset", "<<< SNMP reply to SET %s = %d: %s in %.0f ms" % (oid, val, w["result"],
                 (w["t_reply"] - w["t_send"]) * 1000), w["result"] != "ok", t_mono=w["t_reply"])
        time.sleep(max(0.0, w["t_send"] + w["window"] - time.monotonic()) + 0.3)
        try:
            rb = c.get(full)
        except Exception as e:  # noqa: BLE001
            rb = "read failed (%s)" % e
        with self.set_lock:
            self.set_watches.remove(w)
        c.sock.close()
        self.set_verdict(w, rb)

    def set_verdict(self, w, readback):
        ms = lambda t: "+%.0f ms" % ((t - w["t_send"]) * 1000)
        sniffing = self.backend is not None and self.backend.is_alive() and isinstance(self.backend, SniffBackend)
        sets = [f for f in w["frames"] if f[1] == "module>UPS" and f[3] == "S"]
        acks = [f for f in w["frames"] if f[1] == "UPS>module" and f[3] in "01"]
        polls = sum(1 for f in w["frames"] if f[3] == "P")
        replies = sum(1 for f in w["frames"] if f[3] == "D")
        snmp_ok = w["result"] == "ok"
        lines = ["SET %s %s = %d  ->  SNMP %s in %.0f ms" % (w["oid"], w["name"], w["val"], w["result"],
                                                            (w["t_reply"] - w["t_send"]) * 1000),
                 "   expected on serial : %s   (%s)" % (w["exp"] or "nothing", w["note"])]
        if sets:
            for f in sets:
                tag = "MATCH" if f[2] == w["exp"] else ("SWAPPED-TABLE frame" if f[2] in w["alt"] else "DIFFERENT")
                lines.append("   module sent        : %s at %s  [%s]" % (f[2], ms(f[0]), tag))
        else:
            lines.append("   module sent        : NOTHING within %.1f s" % w["window"])
        if acks:
            for f in acks:
                lines.append("   DSP answered       : %s at %s (%s)" % (f[2], ms(f[0]), "applied" if f[3] == "1" else "REJECTED"))
        else:
            lines.append("   DSP answered       : no ^1/^0 in the window")
        if acks and w["t_reply"]:
            d = (w["t_reply"] - acks[0][0]) * 1000
            lines.append("   order              : SNMP replied %.0f ms %s the DSP ack%s" % (
                abs(d), "AFTER" if d >= 0 else "BEFORE", "" if d >= 0 else " -> the module did not wait for the DSP"))
        lines.append("   link in the window : %d polls, %d replies%s" % (polls, replies,
                     "" if sniffing else "   (SNIFF NOT RUNNING - serial columns are meaningless)"))
        lines.append("   read-back          : %s = %s" % (w["oid"], readback))
        match = [f for f in sets if f[2] == w["exp"]]
        good_ack = any(f[3] == "1" for f in acks)
        if not sniffing:
            v = "NO SERIAL EVIDENCE - start Sniff mode first"
        elif w["exp"] is None:
            v = "PASS - out of range, nothing sent, SNMP %s" % w["result"] if not sets and not snmp_ok \
                else "FAIL - out-of-range value: %s" % ("frame sent" if sets else "SNMP said ok")
        elif match and good_ack and snmp_ok:
            v = "PASS - correct frame, DSP applied it, SNMP ok"
        elif match and good_ack:
            v = "FAIL - correct frame sent and DSP applied it, but SNMP returned %s" % w["result"]
        elif match:
            v = "FAIL - correct frame sent, DSP %s" % ("rejected it" if acks else "did not ack")
        elif any(f[2] in w["alt"] for f in sets):
            v = "FAIL - module sent the swapped command (%s) instead of %s" % (sets[0][2], w["exp"])
        elif sets:
            v = "FAIL - module sent %s, expected %s" % (sets[0][2], w["exp"])
        elif snmp_ok:
            v = "FAIL - SNMP said ok but the module sent NOTHING to the DSP (silent failure)"
        else:
            v = "FAIL - module sent nothing; SNMP %s" % w["result"]
        lines.append("   VERDICT            : " + v)
        self.set_results.append((w["oid"], w["val"], v))
        self.log("check", "\n".join(lines), err=v.startswith("FAIL"))

    def snmp_sniff_read(self):
        """GET every OID that a poll field maps to, plus the 8.x objects."""
        if self.snmp_busy:
            return
        self.snmp_busy = True
        try:
            from isr_snmp_psd import Snmp
            c = Snmp(self.cfg["host"], int(self.cfg.get("port", 161)), self.cfg["community"], False, timeout=1.0,
                     bind=self.cfg["snmp_bind"] or None)
            misses, n = 0, 0
            for name, oid in SC.all_read_oids():
                try:
                    v = c.get(SC.B + oid)
                    misses = 0
                except socket.timeout:
                    v, misses = "<timeout>", misses + 1
                self.snmp_vals[oid] = (v, time.monotonic())
                n += 1
                if misses >= 3:
                    self.log("snmp", "SNMP read aborted: 3 timeouts in a row (module IP/community/bind?)", True)
                    break
            c.sock.close()
            bad = []
            for (cmd, label), (raw, exp, oid, name, note, t) in self.serial_vals.items():
                if oid and oid in self.snmp_vals and SC.values_match(exp, self.snmp_vals[oid][0], oid) is False:
                    bad.append("%s %s: serial %s (raw %s) vs module %s" % (cmd, name, exp, raw, self.snmp_vals[oid][0]))
            g = lambda o: self.snmp_vals.get(o, ("?",))[0]
            self.log("snmp", "module says: outSource=%s (%s) outV=%s load=%s%% inV=%s" % (
                g("4.1.0"), SC.MIB_SRC_NAME.get(g("4.1.0"), "?"), g("4.4.1.2.1"), g("4.4.1.5.1"), g("3.3.1.3.1")))
            self.log("snmp", "SNMP read %d OIDs: %s" % (n, ("%d MISMATCH: " % len(bad) + " | ".join(bad)) if bad
                                                         else "all serial-backed values match" if self.serial_vals
                                                         else "(no serial replies decoded yet)"), bool(bad))
        except Exception as e:  # noqa: BLE001
            self.log("snmp", "SNMP error: %s" % e, True)
        finally:
            self.snmp_busy = False

    def sys(self, text, err=False):
        self.log("sys", text, err)

    def sim_loop(self):
        last = time.monotonic()
        while True:
            time.sleep(0.25)
            t = time.monotonic()
            self.model.tick(t - last)
            last = t
            for e in self.model.drain_events():
                self.last_event_t = time.monotonic()
                self.log("sim", e)

    # ------------------------------------------------------------ frame processing (any backend thread)
    def process_frame(self, msg, inject=False):
        """Handle one frame from the module.  Returns the text to transmit, or None."""
        tag = "inject>UPS" if inject else "module>UPS"
        self.log("ser", "%-11s %s" % (tag, msg))
        if msg.startswith("^P") and not inject:
            self.polls += 1
            self.last_poll = time.monotonic()
        m = self.model
        if not m.powered:
            self.log("ser", "%-11s (DSP is powered down - no reply)" % "UPS")
            return None
        if not self.cfg["answer"]:
            self.log("ser", "%-11s (answering disabled - simulating a dead link)" % "UPS")
            return None
        reply, note = m.handle_frame(msg)
        if msg.startswith("^S"):
            self.last_event_t = time.monotonic()
            self.log("set", note)
        if reply is None:
            self.log("ser", "%-11s (%s)" % ("UPS", note))
            return None
        out = reply + EOLS[self.cfg["eol"]]
        self.log("ser", "%-11s %s   (%s)%s" % ("UPS>module" if not inject else "UPS>inject",
                 reply + EOLS[self.cfg["eol"]].replace("\r", "<CR>").replace("\n", "<LF>"),
                 note if msg.startswith("^P") else "", "   [injected: NOT sent on the wire]" if inject else ""))
        return None if inject else out

    def backend_died(self):
        self.q.put(("died", "", now(), False))

    # ------------------------------------------------------------ UI build
    def build(self):
        r = self.root
        top = ttk.Frame(r, padding=(8, 6))
        top.pack(fill="x")
        ttk.Label(top, text="Mode").grid(row=0, column=0)
        self.mode_v = tk.StringVar(value=self.cfg["mode"])
        mcb = ttk.Combobox(top, textvariable=self.mode_v, values=MODES, width=17, state="readonly")
        mcb.grid(row=0, column=1, padx=4)
        mcb.bind("<<ComboboxSelected>>", lambda e: self.mode_changed())
        self.start_b = ttk.Button(top, text="Start", command=self.toggle_backend)
        self.start_b.grid(row=0, column=2, padx=4)
        self.link_l = ttk.Label(top, text="stopped", width=48)
        self.link_l.grid(row=0, column=3, padx=8)
        ttk.Label(top, text="Reply ends with").grid(row=0, column=4)
        self.eol_v = tk.StringVar(value=self.cfg["eol"])
        ttk.Combobox(top, textvariable=self.eol_v, values=list(EOLS), width=5, state="readonly").grid(row=0, column=5, padx=4)
        ttk.Label(top, text="delay ms").grid(row=0, column=6)
        self.delay_v = tk.StringVar(value=str(self.cfg["delay_ms"]))
        ttk.Spinbox(top, from_=0, to=2000, increment=5, width=5, textvariable=self.delay_v).grid(row=0, column=7, padx=4)
        self.answer_v = tk.BooleanVar(value=self.cfg["answer"])
        ttk.Checkbutton(top, text="Answer polls", variable=self.answer_v).grid(row=0, column=8, padx=8)
        self.warn_l = ttk.Label(top, text="", foreground="#b00020")
        self.warn_l.grid(row=0, column=9, padx=8)

        body = ttk.Panedwindow(r, orient="horizontal")
        body.pack(fill="both", expand=True, padx=6, pady=4)
        left = ttk.Frame(body)
        right = ttk.Frame(body)
        body.add(left, weight=0)
        body.add(right, weight=1)

        nb = ttk.Notebook(left)
        nb.pack(fill="both", expand=True)
        self.left_nb = nb
        self.build_sniff(nb)
        self.build_scenarios(nb)
        self.build_io(nb)
        self.build_battery(nb)
        self.build_alarms(nb)
        self.build_config(nb)

        # right: live view + logs
        live = ttk.LabelFrame(right, text="What the module is being told (live)", padding=6)
        live.pack(fill="x")
        self.live_f = live
        self.src_l = tk.Label(live, text="NORMAL", font=(UIFONT, 20, "bold"), fg="white", bg="#2e7d32", width=26)
        self.src_l.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.sum_l = ttk.Label(live, text="", font=("Consolas", 10))
        self.sum_l.grid(row=1, column=0, columnspan=2, sticky="w")
        self.frame_l = {}
        for i, c in enumerate(("ST1", "ST2", "ST3", "ST4", "ST5", "NOM")):
            ttk.Label(live, text=c, font=("Consolas", 10, "bold")).grid(row=2 + i, column=0, sticky="w")
            self.frame_l[c] = ttk.Label(live, text="", font=("Consolas", 10))
            self.frame_l[c].grid(row=2 + i, column=1, sticky="w", padx=8)
        self.pend_l = ttk.Label(live, text="", foreground="#6a1b9a")
        self.pend_l.grid(row=8, column=0, columnspan=2, sticky="w", pady=(4, 0))

        net = ttk.LabelFrame(right, text="Traps and SNMP read-back", padding=6)
        net.pack(fill="x", pady=4)
        self.nv = {}
        for i, (k, lab, w) in enumerate((("trap_bind", "Listen IP", 15), ("trap_port", "Port", 5),
                                         ("host", "Module IP", 15), ("community", "Community", 8),
                                         ("snmp_bind", "Bind IP", 15), ("snmp_every", "Every s", 4))):
            ttk.Label(net, text=lab).grid(row=0 if i < 2 else 1, column=(i % 3) * 2 if i < 2 else (i - 2) * 2, sticky="e")
            v = tk.StringVar(value=str(self.cfg[k]))
            self.nv[k] = v
            ttk.Entry(net, textvariable=v, width=w).grid(row=0 if i < 2 else 1, column=(i % 3) * 2 + 1 if i < 2 else (i - 2) * 2 + 1, padx=4, pady=1)
        self.trap_b = ttk.Button(net, text="Start trap listener", command=self.toggle_traps)
        self.trap_b.grid(row=0, column=4, padx=6)
        self.trap_l = ttk.Label(net, text="trap listener off")
        self.trap_l.grid(row=0, column=5, columnspan=3, sticky="w")
        ttk.Button(net, text="Read module via SNMP now", command=self.snmp_read).grid(row=1, column=6, padx=6)
        self.auto_snmp = tk.BooleanVar(value=False)
        ttk.Checkbutton(net, text="auto", variable=self.auto_snmp, command=self.snmp_auto).grid(row=1, column=7)

        lognb = ttk.Notebook(right)
        lognb.pack(fill="both", expand=True)
        self.texts = {}
        self.build_corr(lognb)
        for key, title in (("timeline", "Timeline"), ("ser", "Serial"), ("check", "SET checks"),
                           ("trap", "Traps"), ("snmp", "SNMP read-back")):
            f = ttk.Frame(lognb)
            lognb.add(f, text=title)
            t = tk.Text(f, wrap="none", font=("Consolas", 9), height=18)
            sb = ttk.Scrollbar(f, command=t.yview)
            t.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            t.pack(fill="both", expand=True)
            for tag, col in (("sim", "#1565c0"), ("set", "#c62828"), ("trap", "#6a1b9a"), ("snmp", "#00695c"),
                             ("sys", "#555555"), ("err", "#e65100"), ("ser", "#000000"),
                             ("snmpset", "#0d47a1"), ("check", "#1b5e20")):
                t.tag_configure(tag, foreground=col)
            for tag in ("set", "snmpset", "check"):
                t.tag_configure(tag, font=("Consolas", 9, "bold"))
            self.texts[key] = t
            if key == "ser":
                inj = ttk.Frame(f)
                inj.pack(fill="x", side="bottom")
                ttk.Label(inj, text="Inject a frame as if from the module:").pack(side="left", padx=4)
                self.inj_v = tk.StringVar(value="^S005PSD30")
                ttk.Combobox(inj, textvariable=self.inj_v, width=18, values=[
                    "^P003ST1", "^P003ST3", "^P003ST5", "^S005PSD30", "^S005PSD-1", "^S004STD5", "^S005RWD10",
                    "^S004SDA1", "^S004ATR1"]).pack(side="left")
                ttk.Button(inj, text="Send", command=lambda: self.process_frame(self.inj_v.get().strip(), inject=True)).pack(side="left", padx=4)
        self.status = tk.StringVar(value="log: " + self.csv_path)
        ttk.Label(r, textvariable=self.status, foreground="#555").pack(fill="x", padx=8, pady=(0, 4))
        self.mode_changed()

    def mode_changed(self):
        sniff = self.mode_v.get() == SNIFF
        self.warn_l.config(text="listen only - real UPS connected, AD3 drives nothing.  10k+ in series with DIO6/DIO7"
                           if sniff else "! real UPS must be disconnected in AD3 serial mode"
                           if self.mode_v.get() == "AD3 serial" else "")
        self.live_f.config(text="Last replies from the REAL UPS (sniffed)" if sniff
                           else "What the module is being told (live)")
        if sniff:
            self.left_nb.select(0)

    # ---- sniff widgets
    def build_sniff(self, nb):
        f = self.page(nb, "SNMP SET (sniff)")
        r = 0
        ttk.Label(f, text="Use with mode 'Sniff (real UPS)'.  Each SET is timed against the\n"
                          "serial frames; the verdict lands in the 'SET checks' tab.",
                  foreground="#555").grid(row=r, column=0, columnspan=3, sticky="w"); r += 1
        ttk.Label(f, text="OID").grid(row=r, column=0, sticky="w", pady=(8, 2))
        self.set_oid_v = tk.StringVar(value="8.2.0 upsShutdownAfterDelay")
        cb = ttk.Combobox(f, textvariable=self.set_oid_v, width=30,
                          values=["%s %s" % kv for kv in SC.SET_OIDS.items()])
        cb.grid(row=r, column=1, columnspan=2, sticky="w", padx=4, pady=(8, 2)); r += 1
        ttk.Label(f, text="Value").grid(row=r, column=0, sticky="w")
        self.set_val_v = tk.StringVar(value="30")
        ttk.Entry(f, textvariable=self.set_val_v, width=8).grid(row=r, column=1, sticky="w", padx=4)
        ttk.Button(f, text="Send SET", command=self.send_manual_set).grid(row=r, column=2, sticky="w"); r += 1
        self.set_exp_l = ttk.Label(f, text="", font=("Consolas", 9), foreground="#0d47a1")
        self.set_exp_l.grid(row=r, column=0, columnspan=3, sticky="w", pady=2); r += 1
        for v in (self.set_oid_v, self.set_val_v):
            v.trace_add("write", lambda *a: self.update_expected())
        self.update_expected()
        ttk.Label(f, text="Watch window").grid(row=r, column=0, sticky="w")
        self.win_v = tk.StringVar(value=str(self.cfg["sniff_window"]))
        ttk.Spinbox(f, from_=1, to=60, increment=1, width=5, textvariable=self.win_v).grid(row=r, column=1, sticky="w", padx=4)
        ttk.Label(f, text="s after each SET", foreground="#666").grid(row=r, column=2, sticky="w"); r += 1
        ttk.Label(f, text="Presets", font=(UIFONT, 9, "bold")).grid(row=r, column=0, sticky="w", pady=(10, 2)); r += 1
        for label, items in SET_PRESETS:
            ttk.Button(f, text=label, command=lambda i=items, l=label: self.set_seq(i, l)).grid(
                row=r, column=0, columnspan=3, sticky="ew", pady=1); r += 1
        ttk.Label(f, text="Sequence  OID=VAL@s, ...", font=(UIFONT, 9, "bold")).grid(row=r, column=0, columnspan=3, sticky="w", pady=(10, 2)); r += 1
        self.seq_v = tk.StringVar(value=self.cfg["seq"])
        ttk.Entry(f, textvariable=self.seq_v, width=46).grid(row=r, column=0, columnspan=3, sticky="ew"); r += 1
        ttk.Button(f, text="Run sequence", command=self.run_seq_box).grid(row=r, column=0, sticky="w", pady=2)
        ttk.Button(f, text="Read 8.x now", command=lambda: threading.Thread(
            target=self.read_8x, daemon=True).start()).grid(row=r, column=1, sticky="w", pady=2); r += 1
        ttk.Label(f, text="Line polarity", font=(UIFONT, 9, "bold")).grid(row=r, column=0, sticky="w", pady=(10, 2)); r += 1
        self.pol_v = {}
        for k, lab in (("pol_module", "DIO7 module TX"), ("pol_ups", "DIO6 UPS TX")):
            ttk.Label(f, text=lab).grid(row=r, column=0, sticky="w")
            v = tk.StringVar(value=self.cfg[k])
            self.pol_v[k] = v
            ttk.Combobox(f, textvariable=v, values=["auto", "inverted", "normal"], width=9,
                         state="readonly").grid(row=r, column=1, sticky="w", padx=4); r += 1
        ttk.Label(f, text="(applied at Start; auto locks on the first clean frame)", foreground="#666").grid(
            row=r, column=0, columnspan=3, sticky="w"); r += 1
        self.sniff_l = ttk.Label(f, text="", font=("Consolas", 9), foreground="#333", justify="left")
        self.sniff_l.grid(row=r, column=0, columnspan=3, sticky="w", pady=(10, 0))

    def update_expected(self):
        try:
            oid = self.set_oid_v.get().split()[0]
            exp, alt, note = SC.expected_set_frames(oid, int(self.set_val_v.get()))
            self.set_exp_l.config(text="expected frame: %s   (%s)%s" % (
                exp or "none", note, ("\nswap theory would give: %s" % alt[0]) if alt else ""))
        except (ValueError, IndexError):
            self.set_exp_l.config(text="value must be an integer")

    def send_manual_set(self):
        try:
            oid, val = self.set_oid_v.get().split()[0], int(self.set_val_v.get())
        except (ValueError, IndexError):
            messagebox.showerror("SNMP SET", "OID and an integer value, please")
            return
        if oid in ("8.2.0",) and val > 0 and self.mode_v.get() == SNIFF and not self.smoke:
            if not messagebox.askyesno("Real UPS", "8.2.0 = %d may switch the real UPS output OFF after %d s "
                                       "(on battery: full shutdown).\n\nSend it?" % (val, val)):
                return
        self.set_seq([(oid, val, 0)])

    def run_seq_box(self):
        try:
            items = parse_seq(self.seq_v.get())
        except ValueError:
            messagebox.showerror("Sequence", "Format: 8.2.0=30@0, 8.2.0=-1@10")
            return
        self.set_seq(items, self.seq_v.get())

    def read_8x(self):
        from isr_snmp_psd import Snmp
        try:
            c = Snmp(self.cfg["host"], int(self.cfg.get("port", 161)), self.cfg["community"], False, timeout=1.5, bind=self.cfg["snmp_bind"] or None)
            vals = []
            for oid, name in SC.SET_OIDS.items():
                try:
                    v = c.get(SC.B + oid)
                except socket.timeout:
                    v = "<timeout>"
                self.snmp_vals[oid] = (v, time.monotonic())
                vals.append("%s %s=%s" % (oid, name, v))
            c.sock.close()
            self.log("snmp", "8.x read: " + "   ".join(vals))
        except Exception as e:  # noqa: BLE001
            self.log("snmp", "8.x read failed: %s" % e, True)

    def build_corr(self, nb):
        f = ttk.Frame(nb)
        nb.add(f, text="OID correlation")
        ttk.Label(f, text="Serial reply field  ->  SNMP object the module should serve from it.  "
                          "Mapping inferred (FW00509F field order + RFC 1628).  Press 'Read module' or tick 'auto' "
                          "to fill the module column.", foreground="#555").pack(fill="x", padx=4, pady=2)
        cols = ("poll", "field", "serial", "expect", "oid", "name", "module", "match", "ser_age", "snmp_age")
        heads = ("Poll", "Serial field", "Serial raw", "Expected OID value", "OID (33.1.)", "Object",
                 "Module SNMP", "Match", "serial age", "snmp age")
        widths = (45, 140, 120, 110, 80, 210, 110, 70, 70, 70)
        tv = ttk.Treeview(f, columns=cols, show="headings", height=18)
        for c, h, w in zip(cols, heads, widths):
            tv.heading(c, text=h)
            tv.column(c, width=w, anchor="w", stretch=c in ("name", "serial"))
        sb = ttk.Scrollbar(f, command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tv.pack(fill="both", expand=True)
        tv.tag_configure("bad", foreground="#b00020")
        tv.tag_configure("good", foreground="#1b5e20")
        tv.tag_configure("info", foreground="#777777")
        self.corr_rows = []
        for cmd, fields in SC.POLL_FIELDS.items():
            for label, oid, name, _, note in fields:
                iid = "%s|%s" % (cmd, label)
                tv.insert("", "end", iid=iid, values=(cmd, label, "", "", oid or "", name or note, "", "", "", ""),
                          tags=("info",) if not oid else ())
                self.corr_rows.append((iid, cmd, label, oid))
            if cmd == "ST4":
                self._corr_st5(tv)
        for name, oid in SC.EXTRA_OIDS:
            iid = "snmp|" + oid
            if not tv.exists(iid) and not any(r[3] == oid for r in self.corr_rows):
                tv.insert("", "end", iid=iid, values=("-", "(no serial field)", "", "", oid, name, "", "", "", ""))
                self.corr_rows.append((iid, None, None, oid))
        self.corr_tv = tv
        self.corr_next = 0

    def _corr_st5(self, tv):
        for name in SC.ST5_BITS + ["alarms set (count)"]:
            label = name if name.startswith("alarms") else "alarm " + name
            oid = "6.1.0" if name.startswith("alarms") else None
            iid = "ST5|" + label
            tv.insert("", "end", iid=iid, values=("ST5", label, "", "", oid or "", "upsAlarmsPresent" if oid else "",
                                                  "", "", "", ""), tags=() if oid else ("info",))
            self.corr_rows.append((iid, "ST5", label, oid))

    def refresh_corr(self):
        tnow = time.monotonic()
        age = lambda t: "%.0f s" % (tnow - t) if t else ""
        tv = self.corr_tv
        for iid, cmd, label, oid in self.corr_rows:
            sv = self.serial_vals.get((cmd, label)) if cmd else None
            mv = self.snmp_vals.get(oid) if oid else None
            raw, exp, t_s = (sv[0], sv[1], sv[5]) if sv else ("", None, None)
            got, t_m = (mv[0], mv[1]) if mv else ("", None)
            m = SC.values_match(exp, got, oid) if (sv and mv) else None
            vals = (tv.set(iid, "poll"), tv.set(iid, "field"), raw, "" if exp is None else exp, oid or "",
                    tv.set(iid, "name"), got, "" if m is None else ("OK" if m else "MISMATCH"), age(t_s), age(t_m))
            tv.item(iid, values=vals, tags=("bad",) if m is False else ("good",) if m else
                    tv.item(iid, "tags"))

    # ---- parameter widgets
    def num(self, parent, row, key, label, lo, hi, step, unit="", width=8):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=2)
        v = tk.StringVar()
        sp = ttk.Spinbox(parent, from_=lo, to=hi, increment=step, width=width, textvariable=v,
                         command=lambda: self.commit_num(key, v, lo, hi))
        sp.grid(row=row, column=1, sticky="w", padx=6)
        sp.bind("<Return>", lambda e: self.commit_num(key, v, lo, hi))
        sp.bind("<FocusOut>", lambda e: self.commit_num(key, v, lo, hi))
        ttk.Label(parent, text=unit, foreground="#666").grid(row=row, column=2, sticky="w")
        self.vars[key] = ("num", v, sp)

    def chk(self, parent, row, key, label, colspan=3):
        v = tk.BooleanVar()
        ttk.Checkbutton(parent, text=label, variable=v,
                        command=lambda: self.model.set(key, v.get())).grid(row=row, column=0, columnspan=colspan, sticky="w", pady=1)
        self.vars[key] = ("chk", v, None)

    def txt(self, parent, row, key, label, width=22):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=2)
        v = tk.StringVar()
        e = ttk.Entry(parent, textvariable=v, width=width)
        e.grid(row=row, column=1, columnspan=2, sticky="w", padx=6)
        e.bind("<Return>", lambda ev: self.model.set(key, v.get()))
        e.bind("<FocusOut>", lambda ev: self.model.set(key, v.get()))
        self.vars[key] = ("txt", v, e)

    def commit_num(self, key, v, lo, hi):
        try:
            x = max(float(lo), min(float(hi), float(v.get())))
        except ValueError:
            return
        self.model.set(key, x)

    def page(self, nb, title):
        f = ttk.Frame(nb, padding=8)
        nb.add(f, text=title)
        return f

    def build_scenarios(self, nb):
        f = self.page(nb, "Scenarios")
        row = 0

        def head(t):
            nonlocal row
            ttk.Label(f, text=t, font=(UIFONT, 9, "bold")).grid(row=row, column=0, columnspan=3, sticky="w", pady=(8, 2))
            row += 1

        def btn(text, fn, col=0, span=1):
            ttk.Button(f, text=text, command=fn, width=26).grid(row=row, column=col, columnspan=span, sticky="ew", padx=2, pady=1)

        head("Utility input")
        btn("Utility FAIL  (go on battery)", lambda: self.act("Utility FAILED", ac_ok=False))
        btn("Utility RESTORED", lambda: self.act("Utility restored", ac_ok=True), 1)
        row += 1
        btn("Brownout (input 85 V)", lambda: self.act("Brownout 85 V", vin=85.0))
        btn("Overvoltage (input 290 V)", lambda: self.act("Overvoltage 290 V", vin=290.0), 1)
        row += 1
        btn("Frequency fault (input 52 Hz)", lambda: self.act("Input frequency 52 Hz", fin=52.0))
        btn("Input back to 120 V / 60 Hz", lambda: self.act("Input normal", vin=120.0, fin=60.0), 1)
        row += 1
        ttk.Label(f, text="Outage length (s)").grid(row=row, column=0, sticky="e")
        self.outage_v = tk.StringVar(value="30")
        ttk.Spinbox(f, from_=1, to=3600, width=6, textvariable=self.outage_v).grid(row=row, column=1, sticky="w", padx=6)
        row += 1
        btn("Utility outage for N seconds", self.pulse_outage, 0, 2)
        row += 1
        head("Output")
        btn("Output ON", lambda: (self.model.output_on(), self.sys("action: Output ON")))
        btn("Output OFF (LoadOn = 0)", lambda: (self.model.output_off(), self.sys("action: Output OFF")), 1)
        row += 1
        btn("EPO (emergency off)", lambda: (self.model.do_epo(), self.sys("action: EPO")))
        btn("Force bypass", lambda: self.act("Force bypass", bypass_forced=True), 1)
        row += 1
        btn("Overload (110 %)", lambda: self.act("Overload 110%", load_pct=110.0))
        btn("Load 50 %", lambda: self.act("Load 50%", load_pct=50.0), 1)
        row += 1
        btn("DSP power LOSS (link dies)", self.dsp_off)
        btn("DSP power UP", lambda: (self.model.power_up(), self.sys("action: DSP power up")), 1)
        row += 1
        head("Battery")
        btn("Battery LOW (soc 10 %)", lambda: self.act("Battery low", soc=10.0))
        btn("Battery DEPLETED (soc 0 %)", lambda: self.act("Battery depleted", soc=0.0), 1)
        row += 1
        btn("Bad battery - replace", lambda: self.act("Bad battery", bat_mode_override=9))
        btn("Battery full (100 %)", lambda: self.act("Battery full", soc=100.0, bat_mode_override=-1), 1)
        row += 1
        head("Faults")
        btn("Heatsink overheat", lambda: self.act("Heatsink overheat", f_hs=True))
        btn("Fan fail", lambda: self.act("Fan fail", f_failfan=True), 1)
        row += 1
        btn("Charger fail", lambda: self.act("Charger fail", f_failchrg=True))
        btn("Fuse fail", lambda: self.act("Fuse fail", f_failfuse=True), 1)
        row += 1
        btn("Inverter fail", lambda: self.act("Inverter fail", f_failinv=True))
        btn("Clear all fault flags", self.clear_faults, 1)
        row += 1
        head("")
        btn("RESET everything to healthy", self.reset_all, 0, 2)

    def build_io(self, nb):
        f = self.page(nb, "Input / output")
        r = 0
        ttk.Label(f, text="Utility input", font=(UIFONT, 9, "bold")).grid(row=r, column=0, sticky="w"); r += 1
        self.chk(f, r, "ac_ok", "Utility present"); r += 1
        self.num(f, r, "vin", "Input voltage", 0, 300, 1, "V"); r += 1
        self.num(f, r, "fin", "Input frequency", 0, 70, 0.1, "Hz"); r += 1
        ttk.Label(f, text="Output", font=(UIFONT, 9, "bold")).grid(row=r, column=0, sticky="w", pady=(10, 0)); r += 1
        self.chk(f, r, "load_on", "Output enabled (Settings.LoadOn)"); r += 1
        self.chk(f, r, "bypass_forced", "Force bypass"); r += 1
        self.num(f, r, "vout", "Output voltage", 0, 300, 1, "V"); r += 1
        self.num(f, r, "fout", "Output frequency", 0, 70, 0.1, "Hz"); r += 1
        self.num(f, r, "load_pct", "Load", 0, 150, 1, "%"); r += 1
        self.num(f, r, "nominal_va", "Nominal output", 0, 10000, 100, "VA"); r += 1
        self.num(f, r, "rated_w", "Rated power", 0, 10000, 100, "W"); r += 1

    def build_battery(self, nb):
        f = self.page(nb, "Battery")
        r = 0
        self.chk(f, r, "auto_battery", "Simulate battery (discharge on battery, charge on AC)"); r += 1
        self.num(f, r, "soc", "Charge", 0, 100, 1, "%"); r += 1
        self.num(f, r, "vbat", "Battery voltage", 0, 300, 0.5, "V  (auto: from charge)"); r += 1
        self.num(f, r, "ibat", "Battery current", 0, 100, 0.1, "A  (auto)"); r += 1
        self.num(f, r, "runtime_min", "Runtime remaining", 0, 5000, 1, "min  (auto)"); r += 1
        self.num(f, r, "temp_c", "Battery temperature", -20, 100, 1, "C"); r += 1
        ttk.Label(f, text="Battery mode").grid(row=r, column=0, sticky="w", pady=2)
        self.bm_v = tk.StringVar(value="Auto")
        cb = ttk.Combobox(f, textvariable=self.bm_v, width=18, state="readonly",
                          values=["Auto"] + ["%d %s" % (k, v) for k, v in BAT_MODES.items()])
        cb.grid(row=r, column=1, columnspan=2, sticky="w", padx=6)
        cb.bind("<<ComboboxSelected>>", lambda e: self.model.set(
            "bat_mode_override", -1 if self.bm_v.get() == "Auto" else int(self.bm_v.get().split()[0])))
        r += 1
        ttk.Label(f, text="Simulation tuning", font=(UIFONT, 9, "bold")).grid(row=r, column=0, sticky="w", pady=(10, 0)); r += 1
        self.num(f, r, "runtime100_min", "Autonomy at 100 % load", 0.5, 600, 0.5, "min"); r += 1
        self.num(f, r, "bat_speed", "Battery speed x", 0.1, 3000, 1, "x  (60 = 1 min per s)"); r += 1
        self.num(f, r, "low_batt_min", "Low-battery threshold", 0, 600, 1, "min"); r += 1
        self.num(f, r, "v_empty", "Voltage at 0 %", 0, 300, 1, "V"); r += 1
        self.num(f, r, "v_full", "Voltage at 100 %", 0, 300, 1, "V"); r += 1
        ttk.Label(f, text="Assumed curves - the firmware source does not define them.",
                  foreground="#666").grid(row=r, column=0, columnspan=3, sticky="w", pady=6)

    def build_alarms(self, nb):
        f = self.page(nb, "Alarms")
        ttk.Label(f, text="Force an alarm bit on (ST5). Automatic ones (bad input,\noverload, low battery, output off) set themselves.",
                  foreground="#555").grid(row=0, column=0, sticky="w", pady=(0, 6))
        for i, (k, t) in enumerate((("f_hs", "Heatsink overheat"), ("f_badinput", "Bad input"),
                                    ("f_failinv", "Inverter fail (output to bypass / off)"),
                                    ("f_overload", "Overload"), ("f_badbypass", "Bypass bad"),
                                    ("f_failchrg", "Charger fail"), ("f_failfan", "Fan fail"),
                                    ("f_failfuse", "Fuse fail"), ("f_lowbatt", "Low battery"),
                                    ("f_fault", "General fault"))):
            self.chk(f, 1 + i, k, t)
        self.alarm_l = ttk.Label(f, text="", font=("Consolas", 9), foreground="#b00020", wraplength=320)
        self.alarm_l.grid(row=20, column=0, sticky="w", pady=10)

    def build_config(self, nb):
        f = self.page(nb, "Config")
        r = 0
        for k, lab, lo, hi, st, u in (("nom_vin", "Nominal input", 0, 300, 1, "V"), ("nom_fin", "Nominal input freq", 40, 70, 1, "Hz"),
                                      ("nom_vout", "Nominal output", 0, 300, 1, "V"), ("nom_fout", "Nominal output freq", 40, 70, 1, "Hz"),
                                      ("vlo", "Input low limit", 0, 300, 1, "V"), ("vhi", "Input high limit", 0, 400, 1, "V"),
                                      ("inv_start_s", "Inverter start time", 0, 60, 1, "s")):
            self.num(f, r, k, lab, lo, hi, st, u); r += 1
        self.num(f, r, "snmp_id", "SNMP unit ID", 1, 255, 1, ""); r += 1
        self.txt(f, r, "manufacturer", "Manufacturer"); r += 1
        self.txt(f, r, "model", "Model"); r += 1
        self.txt(f, r, "version", "UPS software"); r += 1
        self.chk(f, r, "autostart", "Auto restart (ATR)"); r += 1
        self.chk(f, r, "die_on_shutdown", "Full shutdown on battery kills the serial link"); r += 1
        ttk.Label(f, text="Output when LoadOn=0 on AC").grid(row=r, column=0, sticky="w", pady=2)
        self.lo_v = tk.StringVar(value="bypass")
        cb = ttk.Combobox(f, textvariable=self.lo_v, values=["bypass", "off"], width=8, state="readonly")
        cb.grid(row=r, column=1, sticky="w", padx=6)
        cb.bind("<<ComboboxSelected>>", lambda e: self.model.set("loadoff_on_ac", self.lo_v.get()))
        self.vars["loadoff_on_ac"] = ("combo", self.lo_v, cb)
        r += 1
        ttk.Label(f, text="'bypass' matches the bench: a reboot on AC showed bypass for ~15 s.",
                  foreground="#666").grid(row=r, column=0, columnspan=3, sticky="w", pady=6)

    # ------------------------------------------------------------ actions
    def act(self, text, **kw):
        for k, v in kw.items():
            self.model.set(k, v)
        self.last_event_t = time.monotonic()
        self.log("sim", "ACTION: " + text)

    def clear_faults(self):
        for k in ("f_hs", "f_badinput", "f_failinv", "f_overload", "f_badbypass", "f_failchrg",
                  "f_failfan", "f_failfuse", "f_lowbatt", "f_fault"):
            self.model.set(k, False)
        self.model.set("bat_mode_override", -1)
        self.model.set("bypass_forced", False)
        self.log("sim", "ACTION: cleared all fault flags")

    def reset_all(self):
        with self.model.lock:
            self.model.p = dict(DEFAULTS)
            self.model.reset_runtime()
            self.model.refresh()
        self.bm_v.set("Auto")
        self.log("sim", "ACTION: reset everything to healthy defaults")

    def dsp_off(self):
        with self.model.lock:
            self.model.powered = False
            self.model.refresh()
        self.log("sim", "ACTION: DSP power lost (serial link silent)")

    def pulse_outage(self):
        try:
            n = float(self.outage_v.get())
        except ValueError:
            return
        self.act("Utility outage for %g s" % n, ac_ok=False)
        self.root.after(int(n * 1000), lambda: self.act("Utility outage over", ac_ok=True))

    # ------------------------------------------------------------ settings, backend control
    def read_cfg(self):
        c = self.cfg
        c["mode"] = self.mode_v.get()
        c["eol"] = self.eol_v.get()
        c["answer"] = self.answer_v.get()
        try:
            c["delay_ms"] = max(0, int(float(self.delay_v.get())))
        except ValueError:
            pass
        for k, v in self.nv.items():
            c[k] = v.get().strip()
        try:
            c["trap_port"] = int(c["trap_port"])
            c["snmp_every"] = max(0.5, float(c["snmp_every"]))
        except ValueError:
            pass
        try:
            c["sniff_window"] = max(0.5, float(self.win_v.get()))
        except ValueError:
            pass
        for k, v in self.pol_v.items():
            c[k] = v.get()
        c["seq"] = self.seq_v.get()

    def save_cfg(self):
        if self.smoke:
            return
        try:
            with open(SETTINGS, "w") as f:
                json.dump(self.cfg, f, indent=1)
        except OSError:
            pass

    def toggle_backend(self):
        if self.backend and self.backend.is_alive():
            self.backend.stop()
            self.start_b.config(text="Start")
            self.link_l.config(text="stopped")
            return
        self.read_cfg()
        self.save_cfg()
        self.polls = 0
        self.last_poll = None
        self.sniff_counts = dict(polls=0, replies=0, sets=0, acks=0, junk=0, unanswered=0)
        self.sniff_chans = []
        self.backend = {"AD3 serial": AD3Backend, SNIFF: SniffBackend}.get(self.cfg["mode"], VirtualBackend)(self)
        self.backend.start()
        self.start_b.config(text="Stop")

    # ------------------------------------------------------------ SNMP traps
    def toggle_traps(self):
        if self.trap_sock_stop:
            self.trap_sock_stop.set()
            self.trap_sock_stop = None
            self.trap_b.config(text="Start trap listener")
            self.trap_l.config(text="trap listener off")
            return
        self.read_cfg()
        self.save_cfg()
        stop = threading.Event()
        self.trap_sock_stop = stop
        threading.Thread(target=self.trap_loop, args=(stop, self.cfg["trap_bind"], self.cfg["trap_port"]), daemon=True).start()
        self.trap_b.config(text="Stop trap listener")

    def trap_loop(self, stop, bind, port):
        try:
            from isr_snmp_monitor import decode_trap
        except Exception as e:  # noqa: BLE001
            self.q.put(("trap_state", "cannot import decoder: %s" % e, now(), True))
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((bind, port))
        except OSError as e:
            self.q.put(("trap_state", "cannot bind %s:%s - %s (monitor app already using it? firewall?)" % (bind or "*", port, e), now(), True))
            self.q.put(("trap_off", "", now(), False))
            return
        s.settimeout(0.5)
        self.q.put(("trap_state", "listening on %s:%s" % (bind or "*", port), now(), False))
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                head, vbs = decode_trap(data)
                text = head + "".join(" | %s=%s" % (o, v) for o, v in vbs)
            except Exception as e:  # noqa: BLE001
                text = "undecoded %s (%s)" % (data.hex(), e)
            lat = ""
            if self.last_event_t:
                lat = "   [%.1f s after the last simulator action/SET]" % (time.monotonic() - self.last_event_t)
            self.log("trap", "%s  %s%s" % (addr[0], text, lat))
        s.close()
        self.q.put(("trap_state", "trap listener off", now(), False))

    # ------------------------------------------------------------ SNMP read-back
    def snmp_read(self):
        self.read_cfg()
        sniff = self.cfg["mode"] == SNIFF or isinstance(self.backend, SniffBackend)
        threading.Thread(target=self.snmp_sniff_read if sniff else self.snmp_worker, daemon=True).start()

    def snmp_auto(self):
        if self.auto_snmp.get():
            self.snmp_tick()

    def snmp_tick(self):
        if not self.auto_snmp.get():
            return
        self.snmp_read()
        self.root.after(int(float(self.cfg["snmp_every"]) * 1000), self.snmp_tick)

    def snmp_worker(self):
        try:
            from isr_snmp_psd import Snmp
            c = Snmp(self.cfg["host"], int(self.cfg.get("port", 161)), self.cfg["community"], False, timeout=2.0,
                     bind=self.cfg["snmp_bind"] or None)
            vals = {}
            for name, oid in SNMP_OIDS:
                try:
                    vals[name] = c.get(oid)
                except socket.timeout:
                    vals[name] = "timeout"
        except Exception as e:  # noqa: BLE001
            self.log("snmp", "SNMP error: %s" % e, True)
            return
        snap = self.model.snapshot()
        want = MIB_SRC.get(snap["src"])
        got = vals.get("outSource")
        verdict = "source matches" if got == want else "SOURCE MISMATCH (sim=%s, module=%s)" % (
            MIB_SRC_NAME.get(want), MIB_SRC_NAME.get(got, got))
        text = "  ".join("%s=%s" % (k, v) for k, v in vals.items())
        self.log("snmp", "%s   -> %s (outSource %s)" % (text, verdict, MIB_SRC_NAME.get(got, got)))

    # ------------------------------------------------------------ GUI pump (main thread)
    def pump(self):
        try:
            while True:
                kind, text, t, err = self.q.get_nowait()
                self.emit(kind, text, t, err)
        except queue.Empty:
            pass
        self.refresh_ui()
        self.root.after(200, self.pump)

    def emit(self, kind, text, t, err):
        if kind == "died":
            self.start_b.config(text="Start")
            self.link_l.config(text="stopped (error)")
            return
        if kind == "trap_state":
            self.trap_l.config(text=text, foreground="#b00020" if err else "#2e7d32")
            if err:
                self.sys(text, True)
            return
        if kind == "trap_off":
            self.trap_sock_stop = None
            self.trap_b.config(text="Start trap listener")
            return
        stamp = t.strftime("%H:%M:%S.%f")[:-3]
        tag = "err" if err else kind
        line = "%s  %-5s %s\n" % (stamp, kind.upper(), text)
        self.append("timeline", line, tag)
        if kind in ("ser", "set", "snmpset"):
            self.append("ser", "%s  %s\n" % (stamp, text), tag)
        if kind in ("snmpset", "check"):
            self.append("check", "%s  %s\n" % (stamp, text), tag)
        elif kind in ("trap", "snmp"):
            self.append(kind, "%s  %s\n" % (stamp, text), tag)
        self.csv.writerow([t.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "%.3f" % (time.monotonic() - self.t0), kind, text])
        self.csv_f.flush()
        if self.echo:
            print(line, end="", flush=True)

    def append(self, key, line, tag):
        t = self.texts[key]
        at_end = t.yview()[1] >= 0.98
        t.insert("end", line, tag)
        if int(t.index("end-1c").split(".")[0]) > 6000:
            t.delete("1.0", "1500.0")
        if at_end:
            t.see("end")

    def refresh_ui(self):
        s = self.model.snapshot()
        p = s["p"]
        for key, (kind, var, w) in self.vars.items():
            if w is not None and self.root.focus_get() is w:
                continue
            val = p[key]
            if kind == "num":
                var.set(("%.1f" % val).rstrip("0").rstrip(".") if isinstance(val, float) else str(val))
            else:
                var.set(val)
        if self.root.focus_get() is None or str(self.root.focus_get()).find("combobox") < 0:
            self.bm_v.set("Auto" if p["bat_mode_override"] < 0 else "%d %s" % (p["bat_mode_override"], BAT_MODES[p["bat_mode_override"]]))
        src = s["src"]
        if not s["powered"]:
            txt, col = "DSP POWERED DOWN - link silent", "#424242"
        else:
            txt = SRC_NAMES[src]
            col = {0: "#2e7d32", 1: "#c62828", 2: "#ef6c00", 5: "#424242"}[src]
        self.src_l.config(text=txt, bg=col)
        self.sum_l.config(text="in %5.1f V %4.1f Hz %s | load %3.0f %% | batt %5.1f%% %5.1f V | %s | on batt %ds | runtime %d min"
                          % (p["vin"] if p["ac_ok"] else 0, p["fin"] if p["ac_ok"] else 0,
                             "(utility OK)" if s["input_good"] else "(INPUT BAD) ", p["load_pct"], p["soc"], p["vbat"],
                             BAT_MODES[s["mode"]], s["onbatt_s"], p["runtime_min"]))
        sniff_on = isinstance(self.backend, SniffBackend) and self.backend.is_alive()
        for c, lab in self.frame_l.items():
            lab.config(text=(self.real_frames.get(c, "(not seen yet)") if sniff_on else s["frames"][c]) or "")
        self._ui_tick = getattr(self, "_ui_tick", 0) + 1
        if self._ui_tick % 5 == 0:
            self.refresh_corr()
            sc = self.sniff_counts
            self.sniff_l.config(text="module polls %d   UPS replies %d   unanswered %d\nmodule SET frames %d   DSP acks %d   undecodable %d\n%s"
                                % (sc["polls"], sc["replies"], sc["unanswered"], sc["sets"], sc["acks"], sc["junk"],
                                   "\n".join("%s DIO%d: %d edges, polarity %s" % (ch.name, ch.pin, ch.edges, ch.polarity_name())
                                             for ch in self.sniff_chans)))
        if sniff_on:
            self.src_l.config(text="SNIFFING REAL UPS (listen only)", bg="#37474f")
            age = "never" if self.sniff_last_t is None else "%.0f s ago" % (time.monotonic() - self.sniff_last_t)
            self.link_l.config(text="sniffing - %d polls / %d replies, last frame %s" % (
                self.sniff_counts["polls"], self.sniff_counts["replies"], age),
                foreground="#2e7d32" if self.sniff_last_t and time.monotonic() - self.sniff_last_t < 30 else "#e65100")
            return
        pend = []
        if s["off_flag"]:
            pend.append("PSD pending: output off in %.0f s" % max(0, s["delay_s"] - s["cnt"]))
        if s["on_flag"]:
            pend.append("STD/RWD pending: output on in %.0f s" % max(0, s["delay_s"] - s["cnt"]))
        if s["inv_start_left"] > 0:
            pend.append("inverter starting (%.0f s)" % s["inv_start_left"])
        self.pend_l.config(text="   ".join(pend))
        on = [k for k, v in s["alarms"].items() if v and k not in ("OutputOff",)]
        self.alarm_l.config(text="Active alarms: " + (", ".join(on) if on else "none"))
        if self.backend and self.backend.is_alive() and self.cfg["mode"] == "AD3 serial" or \
                (self.backend and self.backend.is_alive()):
            if self.last_poll is None:
                self.link_l.config(text="running - waiting for the module's first poll ...", foreground="#e65100")
            else:
                age = time.monotonic() - self.last_poll
                self.link_l.config(text="running - %d polls, last %.0f s ago" % (self.polls, age),
                                   foreground="#2e7d32" if age < 30 else "#b00020")

    def close(self):
        try:
            if self.backend:
                self.backend.stop()
            if self.trap_sock_stop:
                self.trap_sock_stop.set()
            self.read_cfg()
            self.save_cfg()
            self.csv_f.close()
        finally:
            time.sleep(0.2)
            self.root.destroy()


def smoke_test(app):
    """Headless-ish check: virtual module, a utility failure, injected PSD, then exit."""
    m = app.model

    def step(sec, fn):
        app.root.after(int(sec * 1000), fn)
    app.mode_v.set("Virtual module")
    app.toggle_backend()
    step(1.0, lambda: app.process_frame("^P003ST3", inject=True))
    step(2.0, lambda: m.set("bat_speed", 60) or app.act("Utility FAILED", ac_ok=False))
    step(5.0, lambda: app.process_frame("^P003ST3", inject=True))
    step(5.5, lambda: app.process_frame("^S005PSD10", inject=True))
    step(7.5, lambda: app.act("Utility RESTORED", ac_ok=True))
    step(9.0, lambda: print("\nSMOKE final:", m.snapshot()["src"], m.snapshot()["frames"]["ST3"]))
    step(9.5, app.close)


def corr_report(app):
    """Plain-text dump of the OID correlation table (for headless runs)."""
    out = ["", "OID CORRELATION  (serial field -> expected OID value | module SNMP value)"]
    for iid, cmd, label, oid in app.corr_rows:
        sv = app.serial_vals.get((cmd, label)) if cmd else None
        mv = app.snmp_vals.get(oid) if oid else None
        if not sv and not mv:
            continue
        exp = sv[1] if sv else None
        m = SC.values_match(exp, mv[0], oid) if (sv and mv) else None
        out.append("  %-4s %-22s raw %-12s -> %-10s %-10s %-34s module %-12s %s" % (
            cmd or "-", label or "", sv[0] if sv else "", "" if exp is None else exp, oid or "",
            app.corr_tv.set(iid, "name"), mv[0] if mv else "", "" if m is None else ("OK" if m else "MISMATCH")))
    return "\n".join(out)


def headless_sniff(app, seconds, seq, auto_read):
    app.mode_v.set(SNIFF)
    app.mode_changed()
    app.toggle_backend()
    if seq:
        app.root.after(500, lambda: app.set_seq(seq, ", ".join("%s=%d@%g" % s for s in seq)))
    if auto_read:
        def rd():
            app.snmp_read()
            app.root.after(int(float(app.cfg["snmp_every"]) * 1000), rd)
        app.root.after(3000, rd)

    def finish():
        print(corr_report(app))
        print("\nSERIAL COUNTS:", app.sniff_counts)
        for ch in app.sniff_chans:
            print("  %s DIO%d: %d edges, polarity %s" % (ch.name, ch.pin, ch.edges, ch.polarity_name()))
        print("\nSET VERDICTS:")
        for oid, val, v in app.set_results:
            print("  %s = %d : %s" % (oid, val, v))
        print("\nlog:", app.csv_path, flush=True)
        app.close()
    app.root.after(int(seconds * 1000), finish)


class FakeSniffBackend(SniffBackend):
    """Offline test: synthesises the module/UPS waveforms and feeds them through the real
    SerialChannel decoders, as if the AD3 were sampling them."""

    def run(self):
        import numpy as np
        from ad3_serial_sniffer import synth
        app, fs, seg = self.app, 200e3, 0.2
        model = UpsModel()
        chans = [SC.SerialChannel("module>UPS", 7, fs), SC.SerialChannel("UPS>module", 6, fs)]
        app.sniff_chans = chans
        self.sched = []                       # (abs_t_from_start, pin, text)
        self.t_start = time.monotonic()
        cycle = ["MAN", "MOD", "VER"] + ["ST2", "NOM", "ST1", "ST3", "ST5", "ST4"] * 100
        nxt, k = 0.3, 0
        app.sys("FAKE sniff backend (offline test)")
        while not self.stop_ev.is_set():
            t0 = k * seg
            while time.monotonic() - self.t_start < t0 + seg:
                time.sleep(0.01)
            while nxt < t0 + seg and cycle:
                cmd = cycle.pop(0)
                self.sched += [(nxt, 7, "^P003" + cmd), (nxt + 0.03, 6, model.poll_reply(cmd) + "\r")]
                nxt += 0.35
            msgs, keep = [], []
            for at, pin, text in sorted(self.sched):
                if t0 <= at < t0 + seg:
                    room = (t0 + seg - at) * 9600 / 10 - 2
                    if len(text) < room:
                        msgs.append((pin, at - t0, text))
                    else:
                        keep.append((t0 + seg + 0.001, pin, text))
                elif at >= t0 + seg:
                    keep.append((at, pin, text))
                else:
                    keep.append((t0 + 0.001, pin, text))
            self.sched = keep
            n = int(seg * fs)
            x = synth(fs, 9600, True, msgs)[:n] if msgs else np.zeros(n, np.uint16)
            if len(x) < n:
                x = np.concatenate([x, np.zeros(n - len(x), np.uint16)])
            for ch in chans:
                for a, b, text, kind in ch.feed(x):
                    app.sniff_frame(ch.name, self.t_start + a, text, kind)
            k += 1

    def inject(self, delay, pin, text):
        self.sched.append((time.monotonic() - self.t_start + delay, pin, text))


def sniff_selftest(app):
    """Offline end-to-end check of sniff mode: fake waveforms + a mock SNMP agent on localhost."""
    from isr_snmp_psd import dec_oid, dec_val, enc_int, enc_oid, read_tlv, tlv
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    app.cfg.update(port=srv.getsockname()[1])
    for k, v in (("host", "127.0.0.1"), ("snmp_bind", ""), ("community", "public")):
        app.nv[k].set(v)
    app.win_v.set("2")
    model = UpsModel()
    truth = {}
    for cmd in ("ST1", "ST2", "ST3", "ST4", "ST5", "NOM", "MAN", "MOD", "VER"):
        for label, raw, oid, name, exp, note in SC.decode_reply(cmd, model.data_for(cmd)):
            if oid:
                truth[oid] = exp
    truth["3.3.1.3.1"] = 0                     # deliberate mismatch: module reports 0 V input

    def agent():
        while True:
            try:
                data, addr = srv.recvfrom(65535)
            except OSError:
                return
            _, msg, _ = read_tlv(data)
            _, _, i = read_tlv(msg)
            _, _, i = read_tlv(msg, i)
            tag, pdu, _ = read_tlv(msg, i)
            _, rid, j = read_tlv(pdu)
            _, _, j = read_tlv(pdu, j)
            _, _, j = read_tlv(pdu, j)
            _, vbs, _ = read_tlv(pdu, j)
            _, vb, _ = read_tlv(vbs)
            _, ob, m = read_tlv(vb)
            t, vv, _ = read_tlv(vb, m)
            oid = dec_oid(ob)
            suf = oid[len(SC.B):]
            es, delay, val = 0, 0.0, truth.get(suf, 0)
            be = app.backend
            if tag == 0xA3:
                n = dec_val(t, vv)
                val = n
                if suf == "8.4.0":                    # like the real module: sends RWD, then badValue
                    be.inject(0.02, 7, "^S005RWD%d" % n)
                    be.inject(0.06, 6, "^1\r")
                    es, delay = 3, 0.55
                elif suf == "8.5.0":                  # correct behaviour: frame, ack, then noError
                    be.inject(0.02, 7, "^S004ATR1")
                    be.inject(0.06, 6, "^1\r")
                    delay = 0.4
                elif suf == "8.2.0" and n > 999:
                    es = 3
                # 8.2.0 = 30: noError at once, nothing on the wire (what the real module does)
            time.sleep(delay)
            enc = enc_int(val) if isinstance(val, int) else tlv(0x04, str(val).encode())
            body = tlv(0x30, tlv(0x30, enc_oid(oid) + enc))
            srv.sendto(tlv(0x30, enc_int(0) + tlv(0x04, b"public") +
                           tlv(0xA2, enc_int(int.from_bytes(rid, "big")) + enc_int(es) + enc_int(0) + body)), addr)
    threading.Thread(target=agent, daemon=True).start()

    app.backend = FakeSniffBackend(app)
    app.backend.start()
    app.start_b.config(text="Stop")
    seq = [("8.2.0", 30, 1.0), ("8.4.0", 10, 4.0), ("8.5.0", 1, 7.0), ("8.2.0", 1000, 10.0)]
    app.root.after(3000, lambda: app.set_seq(seq, "selftest"))
    app.root.after(13000, app.snmp_read)

    def finish():
        print(corr_report(app))
        print("\nSERIAL COUNTS:", app.sniff_counts)
        res = {(o, v): verdict for o, v, verdict in app.set_results}
        want = {("8.2.0", 30): "FAIL - SNMP said ok but the module sent NOTHING",
                ("8.4.0", 10): "FAIL - correct frame sent and DSP applied it, but SNMP returned badValue",
                ("8.5.0", 1): "PASS - correct frame",
                ("8.2.0", 1000): "PASS - out of range"}
        fails = []
        for key, start in want.items():
            ok = res.get(key, "").startswith(start)
            print("  %-16s %-90s %s" % ("%s=%d" % key, res.get(key, "(no verdict)"), "ok" if ok else "FAIL"))
            if not ok:
                fails.append(key)
        mism = [oid for (cmd, label), (raw, exp, oid, name, note, t) in app.serial_vals.items()
                if oid and oid in app.snmp_vals and SC.values_match(exp, app.snmp_vals[oid][0], oid) is False]
        ok = mism == ["3.3.1.3.1"]
        print("  %-16s %-90s %s" % ("mismatches", mism, "ok" if ok else "FAIL"))
        c = app.sniff_counts
        ok2 = c["polls"] >= 20 and c["replies"] >= 20 and c["junk"] == 0 and c["sets"] == 2 and c["acks"] == 2
        print("  %-16s %-90s %s" % ("counts", c, "ok" if ok2 else "FAIL"))
        print("\nSNIFF SELFTEST", "PASSED" if not fails and ok and ok2 else "FAILED", flush=True)
        srv.close()
        app.close()
    app.root.after(16000, finish)


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--sniff-selftest", action="store_true")
    ap.add_argument("--sniff-run", type=float, default=0, help="headless sniff for N seconds")
    ap.add_argument("--seq", default="", help='SET sequence for --sniff-run, e.g. "8.2.0=30@20,8.2.0=-1@30"')
    ap.add_argument("--auto-read", action="store_true", help="SNMP-read the mapped OIDs every snmp_every s")
    ap.add_argument("--window", type=float, default=None, help="SET watch window s")
    ap.add_argument("--snmp-every", type=float, default=None, help="auto-read period s")
    a = ap.parse_args()
    root = tk.Tk()
    app = App(root, smoke=a.smoke or a.sniff_selftest, echo=bool(a.sniff_run))
    if a.window:
        app.win_v.set(str(a.window))
    if a.snmp_every:
        app.nv["snmp_every"].set(str(a.snmp_every))
    if a.smoke:
        smoke_test(app)
    elif a.sniff_selftest:
        sniff_selftest(app)
    elif a.sniff_run:
        app.read_cfg()
        headless_sniff(app, a.sniff_run, parse_seq(a.seq) if a.seq else [], a.auto_read)
    root.mainloop()


if __name__ == "__main__":
    main()
