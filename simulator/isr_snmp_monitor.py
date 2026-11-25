#!/usr/bin/env python
"""ISR301 SNMP monitor: walks the unit every N seconds and listens for traps.

Grid: one row per OID (with name), one column per poll (timestamp, newest on the left).
The first row, TRAP RECEIVED, is 1 in a column when at least one trap arrived since the
previous poll started, else 0. A trap also triggers an immediate extra poll, so the
column right after a trap shows the state after the event.

Start / Stop in the window. Everything is logged to monitor_logs\\ next to this file.
Standard library only (tkinter). Start with "Run ISR SNMP Monitor.bat".
"""
import csv, datetime, json, os, queue, socket, sys, threading, time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from isr_snmp_psd import Snmp, read_tlv, dec_oid, dec_val, ERR

HERE = os.path.dirname(os.path.abspath(__file__))
LOGDIR = os.path.join(HERE, "monitor_logs")
SETTINGS = os.path.join(HERE, "monitor_settings.json")
DEFAULTS = dict(host="192.168.8.123", community="test3", bind="192.168.8.154",
                port=161, trap_port=162, interval=5, roots="1.3.6.1.2.1.33, 1.3.6.1.2.1.1",
                cols=30)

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
    "5.3.1.1": "upsBypassLineIndex", "5.3.1.2": "upsBypassVoltage (V)",
    "5.3.1.3": "upsBypassCurrent (0.1 A)", "5.3.1.4": "upsBypassPower (W)",
    "6.1": "upsAlarmsPresent", "6.2.1.1": "upsAlarmId", "6.2.1.2": "upsAlarmDescr",
    "6.2.1.3": "upsAlarmTime (ticks)",
    "7.1": "upsTestId", "7.2": "upsTestSpinLock", "7.3": "upsTestResultsSummary",
    "7.4": "upsTestResultsDetail", "7.5": "upsTestStartTime", "7.6": "upsTestElapsedTime",
    "8.1": "upsShutdownType", "8.2": "upsShutdownAfterDelay (s)",
    "8.3": "upsStartupAfterDelay (s)", "8.4": "upsRebootWithDuration (s)",
    "8.5": "upsAutoRestart",
    "9.1": "upsConfigInputVoltage (V)", "9.2": "upsConfigInputFreq (Hz)",
    "9.3": "upsConfigOutputVoltage (V)", "9.4": "upsConfigOutputFreq (Hz)",
    "9.5": "upsConfigOutputVA (VA)", "9.6": "upsConfigOutputPower (W)",
    "9.7": "upsConfigLowBattTime (min)", "9.8": "upsConfigAudibleStatus",
    "9.9": "upsConfigLowVoltageTransferPoint (V)", "9.10": "upsConfigHighVoltageTransferPoint (V)",
}
SYS = {"1.0": "sysDescr", "2.0": "sysObjectID", "3.0": "sysUpTime (ticks)", "4.0": "sysContact",
       "5.0": "sysName", "6.0": "sysLocation", "7.0": "sysServices"}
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
    "8.1.0": {1: "output", 2: "system"},
    "8.5.0": {1: "on", 2: "off"},
    "9.8.0": {1: "disabled", 2: "enabled", 3: "muted"},
}


def name_for(oid):
    if oid.startswith(B):
        parts = oid[len(B):].split(".")
        for k in range(len(parts), 0, -1):
            key = ".".join(parts[:k])
            if key in NAMES:
                rest = parts[k:]
                return NAMES[key] + ("" if rest == ["0"] or not rest else "[%s]" % ".".join(rest))
    if oid.startswith("1.3.6.1.2.1.1."):
        return SYS.get(oid[len("1.3.6.1.2.1.1."):], oid)
    return oid


def fmt_val(oid, v):
    if v is None:
        return ""
    if isinstance(v, str) and v.startswith(B + "6.3."):      # alarm identifiers
        try:
            n = int(v.split(".")[-1])
            return "alarm: %s (%d)" % (ALARMS.get(n, "?"), n)
        except ValueError:
            pass
    if oid.startswith(B):
        e = ENUMS.get(oid[len(B):])
        if e and isinstance(v, int):
            return "%d (%s)" % (v, e[v]) if v in e else str(v)
    return str(v)


def oid_key(o):
    return tuple(int(x) for x in o.split(".") if x.isdigit())


# ------------------------------------------------------------------ trap decoding
GENERIC = {0: "coldStart", 1: "warmStart", 2: "linkDown", 3: "linkUp", 4: "authenticationFailure",
           5: "egpNeighborLoss", 6: "enterpriseSpecific"}


def decode_trap(data):
    """Returns (summary text, list of (oid, value))"""
    _, msg, _ = read_tlv(data)
    _, ver, i = read_tlv(msg)
    version = int.from_bytes(ver, "big")
    if version == 3:
        return "SNMPv3 message (not decoded)", []
    _, com, i = read_tlv(msg, i)
    tag, pdu, _ = read_tlv(msg, i)
    fields, j = [], 0
    while j < len(pdu):
        t, b, j = read_tlv(pdu, j)
        fields.append((t, b))
    head = "v%d community=%s" % (version + 1, com.decode("latin1"))
    if tag == 0xA4:       # v1 trap
        ent = dec_oid(fields[0][1])
        agent = ".".join(str(x) for x in fields[1][1])
        gen = int.from_bytes(fields[2][1], "big")
        spec = int.from_bytes(fields[3][1], "big")
        head += " | %s (generic %d) specific=%d enterprise=%s agent=%s" % (
            GENERIC.get(gen, "?"), gen, spec, ent, agent)
        vbs = fields[5][1]
    else:                 # v2c trap (0xA7) / inform (0xA6)
        head += " | %s" % ("inform" if tag == 0xA6 else "trap")
        vbs = fields[3][1]
    out, k = [], 0
    while k < len(vbs):
        _, vb, k = read_tlv(vbs, k)
        _, ob, m = read_tlv(vb)
        t, vv, _ = read_tlv(vb, m)
        out.append((dec_oid(ob), dec_val(t, vv)))
    return head, out


# ------------------------------------------------------------------ worker (no tkinter)
def walk_into(c, roots, stop, out, tries=3):
    for root in roots:
        cur = root
        while not stop.is_set():
            for n in range(tries):
                try:
                    es, ei, vbs = c.req("next", [(cur, None)])
                    break
                except socket.timeout:
                    if n == tries - 1:
                        raise
            if es or not vbs:
                break
            oid, val = vbs[0]
            if not oid.startswith(root + ".") or val == "noSuchObject/Instance/EndOfMib":
                break
            out[oid] = val
            cur = oid


class Core:
    def __init__(self, cfg, q):
        self.cfg, self.q = cfg, q
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.lock = threading.Lock()
        self.trap_total = 0
        self.last_trap_total = 0
        self.next_poll_at = 0.0
        self.threads = []

    def start(self):
        for fn in (self.poll_loop, self.trap_loop):
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            self.threads.append(t)

    def shutdown(self):
        self.stop.set()
        self.wake.set()
        for t in self.threads:
            t.join(timeout=4)

    def net_hook(self, ev, kind, *a):
        self.q.put(("net", datetime.datetime.now(), ev, kind, a))

    def poll_loop(self):
        cfg = self.cfg
        roots = [r.strip() for r in cfg["roots"].replace(";", ",").split(",") if r.strip()]
        c = Snmp(cfg["host"], int(cfg["port"]), cfg["community"], False, timeout=2.0,
                 bind=cfg["bind"] or None)
        c.hook = self.net_hook
        while not self.stop.is_set():
            t0 = time.time()
            with self.lock:
                flag = self.trap_total - self.last_trap_total
                self.last_trap_total = self.trap_total
            ts = datetime.datetime.now()
            vals, err = {}, ""
            try:
                walk_into(c, roots, self.stop, vals)
            except socket.timeout:
                err = "timeout"
            except Exception as e:      # noqa
                err = repr(e)
            if self.stop.is_set():
                break
            took = time.time() - t0
            self.next_poll_at = t0 + max(float(cfg["interval"]), took)
            self.q.put(("col", ts, vals, err, flag, took))
            self.wake.wait(max(0.0, self.next_poll_at - time.time()))
            self.wake.clear()
            gap = 1.0 - (time.time() - t0)           # never poll faster than 1 s
            if gap > 0:
                self.stop.wait(gap)

    def trap_loop(self):
        cfg = self.cfg
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((cfg["bind"] or "", int(cfg["trap_port"])))
            s.settimeout(0.5)
        except OSError as e:
            self.q.put(("trap_err", "Cannot listen for traps on %s:%s - %s"
                        % (cfg["bind"] or "*", cfg["trap_port"], e)))
            return
        self.q.put(("trap_ok", "listening for traps on %s:%s" % (cfg["bind"] or "*", cfg["trap_port"])))
        while not self.stop.is_set():
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            now = datetime.datetime.now()
            try:
                head, vbs = decode_trap(data)
                text = head + "".join(" | %s = %s" % (name_for(o), fmt_val(o, v)) for o, v in vbs)
            except Exception as e:      # noqa
                text = "undecoded %s (%s)" % (data.hex(), e)
            with self.lock:
                self.trap_total += 1
            self.q.put(("trap", now, addr[0], text))
            self.wake.set()
        s.close()


def run_command(cfg, q, label, oid, value):
    """Send one SNMP SET from a worker thread; every transaction goes to the console."""
    def work():
        c = Snmp(cfg["host"], int(cfg["port"]), cfg["community"], False, timeout=5.0,
                 bind=cfg["bind"] or None)
        c.hook = lambda ev, kind, *a: q.put(("net", datetime.datetime.now(), ev, kind, a))
        t0 = time.time()
        try:
            es, ei, _ = c.set(oid, value, tries=1)
            res = "ok" if es == 0 else "ERROR %s (%d) index %d" % (ERR.get(es, es), es, ei)
        except socket.timeout:
            res = "NO REPLY (the module sometimes skips a request - click again)"
        except Exception as e:      # noqa
            res = "failed: %r" % e
        q.put(("cmd", datetime.datetime.now(),
               "%s: SET %s = %s -> %s (%.0f ms)" % (label, name_for(oid).split(" (")[0], value, res,
                                                  (time.time() - t0) * 1000)))
    threading.Thread(target=work, daemon=True).start()


# ------------------------------------------------------------------ GUI
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ISR301 SNMP monitor")
        self.geometry("1400x800")
        self.cfg = dict(DEFAULTS)
        try:
            self.cfg.update(json.load(open(SETTINGS)))
        except Exception:               # noqa
            pass
        self.q = queue.Queue()
        self.core = None
        self.cols = []                  # chronological list of column dicts
        self.all_oids = set()
        self.cur_colids = ()
        self.cur_oids = ()
        self.stamp = None
        self.trap_err = ""
        self.trap_info = ""
        self.trap_count = 0
        self.pending_cmds = []
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(200, self.pump)

    # ---- layout
    def _build(self):
        style = ttk.Style(self)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=22)
        top = ttk.Frame(self, padding=6)
        top.pack(fill="x")
        self.v = {}
        fields = [("Unit IP", "host", 14), ("Community", "community", 10), ("This PC IP", "bind", 14),
                  ("Every (s)", "interval", 5), ("Trap port", "trap_port", 6),
                  ("SNMP port", "port", 6), ("Columns shown", "cols", 5), ("Walk roots", "roots", 34)]
        self.entries = []
        for i, (lab, key, w) in enumerate(fields):
            ttk.Label(top, text=lab).grid(row=0, column=i, sticky="w", padx=(0, 6))
            self.v[key] = tk.StringVar(value=str(self.cfg[key]))
            e = ttk.Entry(top, textvariable=self.v[key], width=w)
            e.grid(row=1, column=i, sticky="w", padx=(0, 6))
            self.entries.append(e)
        btn = ttk.Frame(top)
        btn.grid(row=1, column=len(fields), padx=(10, 0))
        self.b_start = ttk.Button(btn, text="Start", command=self.start)
        self.b_stop = ttk.Button(btn, text="Stop", command=self.stop, state="disabled")
        self.b_clear = ttk.Button(btn, text="Clear", command=self.clear)
        self.b_exp = ttk.Button(btn, text="Export grid CSV", command=self.export_dialog)
        for b in (self.b_start, self.b_stop, self.b_clear, self.b_exp):
            b.pack(side="left", padx=2)
        self.status = tk.StringVar(value="Stopped")
        self.lbl = ttk.Label(self, textvariable=self.status, padding=(8, 2))
        self.lbl.pack(fill="x")

        ctl = ttk.LabelFrame(self, text="UPS commands (SNMP SET, sent to the unit IP above)", padding=4)
        ctl.pack(fill="x", padx=6, pady=(0, 4))
        ttk.Label(ctl, text="Delay (s)").pack(side="left")
        self.delay = tk.StringVar(value="30")
        ttk.Entry(ctl, textvariable=self.delay, width=6).pack(side="left", padx=(4, 10))
        for text, key in (("Shutdown after delay", "psd"), ("Cancel shutdown", "psd_cancel"),
                          ("Startup after delay", "std"), ("Reboot with duration", "rwd"),
                          ("Cancel reboot", "rwd_cancel"), ("Set type = output (1)", "type")):
            ttk.Button(ctl, text=text, command=lambda k=key: self.send_cmd(k)).pack(side="left", padx=2)

        pan = ttk.PanedWindow(self, orient="vertical")
        pan.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        gf = ttk.Frame(pan)
        self.tree = ttk.Treeview(gf, show="headings", selectmode="browse")
        ys = ttk.Scrollbar(gf, orient="vertical", command=self.tree.yview)
        xs = ttk.Scrollbar(gf, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        gf.rowconfigure(0, weight=1)
        gf.columnconfigure(0, weight=1)
        self.tree.tag_configure("trap", background="#ffb3b3")
        self.tree.tag_configure("varies", background="#fff2b3")
        self.tree.tag_configure("meta", foreground="#555555")
        self.tree.tag_configure("cmd", background="#ffd9a8")
        pan.add(gf, weight=5)

        nb = ttk.Notebook(pan)
        pan.add(nb, weight=2)
        cf = ttk.Frame(nb)
        nb.add(cf, text="SNMP console")
        bar = ttk.Frame(cf)
        bar.pack(fill="x")
        self.show_walk = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Show every walk request/reply (a lot of lines)",
                        variable=self.show_walk).pack(side="left", padx=4)
        self.show_hex = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="Show raw bytes for SET", variable=self.show_hex).pack(side="left", padx=4)
        ttk.Button(bar, text="Clear console",
                   command=self.clear_console).pack(side="right", padx=4)
        self.console = tk.Text(cf, height=10, wrap="none", font=("Consolas", 9), background="#fbfbfb")
        cy = ttk.Scrollbar(cf, orient="vertical", command=self.console.yview)
        self.console.configure(yscrollcommand=cy.set)
        cy.pack(side="right", fill="y")
        self.console.pack(side="left", fill="both", expand=True)
        for tag, kw in (("set", dict(foreground="#b00020", font=("Consolas", 9, "bold"))),
                        ("err", dict(foreground="#c25b00")), ("trap", dict(foreground="#6a1b9a")),
                        ("info", dict(foreground="#555555")), ("ok", dict(foreground="#1b5e20"))):
            self.console.tag_configure(tag, **kw)
        self.console.config(state="disabled")

        tf = ttk.Frame(nb)
        nb.add(tf, text="Traps received")
        self.ttree = ttk.Treeview(tf, columns=("t", "from", "txt"), show="headings", height=6)
        for c, w, h in (("t", 150, "Time"), ("from", 110, "From"), ("txt", 1100, "Trap")):
            self.ttree.heading(c, text=h)
            self.ttree.column(c, width=w, stretch=(c == "txt"))
        ts = ttk.Scrollbar(tf, orient="vertical", command=self.ttree.yview)
        self.ttree.configure(yscrollcommand=ts.set)
        self.ttree.pack(side="left", fill="both", expand=True)
        ts.pack(side="right", fill="y")

    # ---- control
    def read_cfg(self):
        cfg = {k: self.v[k].get().strip() for k in self.v}
        cfg["interval"] = max(1.0, float(cfg["interval"]))
        cfg["port"], cfg["trap_port"], cfg["cols"] = int(cfg["port"]), int(cfg["trap_port"]), max(1, int(cfg["cols"]))
        if not cfg["host"]:
            raise ValueError("Unit IP is empty")
        return cfg

    def start(self):
        try:
            self.cfg = self.read_cfg()
        except Exception as e:          # noqa
            messagebox.showerror("Settings", str(e))
            return
        try:
            json.dump(self.cfg, open(SETTINGS, "w"), indent=1)
        except OSError:
            pass
        os.makedirs(LOGDIR, exist_ok=True)
        if self.stamp is None:
            self.stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.trap_err = self.trap_info = ""
        self.core = Core(self.cfg, self.q)
        self.core.start()
        self.set_running(True)

    def stop(self):
        if self.core:
            self.core.shutdown()
            self.core = None
        self.set_running(False)
        self.status.set("Stopped. %d polls, %d traps in this window." % (len(self.cols), self.trap_count))
        self.auto_export()

    def set_running(self, run):
        self.b_start.config(state="disabled" if run else "normal")
        self.b_stop.config(state="normal" if run else "disabled")
        for e in self.entries:
            e.config(state="disabled" if run else "normal")

    def clear(self):
        self.cols.clear()
        self.all_oids.clear()
        self.cur_colids = self.cur_oids = ()
        self.trap_count = 0
        self.tree.delete(*self.tree.get_children())
        self.ttree.delete(*self.ttree.get_children())
        self.refresh()

    def on_close(self):
        if self.core:
            self.core.shutdown()
            self.core = None
        self.auto_export()
        self.destroy()

    # ---- queue pump
    def pump(self):
        changed = False
        try:
            while True:
                m = self.q.get_nowait()
                kind = m[0]
                if kind == "col":
                    self.add_col(*m[1:])
                    changed = True
                elif kind == "trap":
                    self.add_trap(*m[1:])
                elif kind == "net":
                    self.on_net(*m[1:])
                elif kind == "cmd":
                    self.pending_cmds.append(m[2])
                    self.console_write(m[1], m[2], "set")
                    if self.core:
                        self.core.wake.set()        # extra poll right after the command
                elif kind == "trap_err":
                    self.trap_err = m[1]
                elif kind == "trap_ok":
                    self.trap_info = m[1]
        except queue.Empty:
            pass
        if changed:
            self.refresh()
        self.update_status()
        self.after(200, self.pump)

    def update_status(self):
        if not self.core:
            return
        nxt = max(0, self.core.next_poll_at - time.time()) if self.core.next_poll_at else 0
        last = self.cols[-1] if self.cols else None
        s = "RUNNING  poll #%d" % len(self.cols)
        if last:
            s += "  last %s: %s, %d objects, walk %.1f s" % (
                last["ts"].strftime("%H:%M:%S"), last["result"], len(last["raw"]), last["secs"])
        s += "  | next poll in %.0f s | traps: %d | %s" % (nxt, self.trap_count, self.trap_info)
        if self.trap_err:
            s += "  | " + self.trap_err
        self.status.set(s)

    def add_col(self, ts, vals, err, flag, secs):
        if err and vals:
            result = "PARTIAL"
        elif err:
            result = "NO REPLY"
        else:
            result = "OK"
        col = dict(ts=ts, raw=vals, shown={o: fmt_val(o, v) for o, v in vals.items()},
                   trap=1 if flag else 0, result=result, secs=secs,
                   cmd="; ".join(self.pending_cmds))
        self.pending_cmds = []
        self.console_write(ts, "WALK poll #%d: %s, %d objects, %.1f s%s" % (
            len(self.cols) + 1, result, len(vals), secs,
            "  (trap since previous poll)" if flag else ""),
            "ok" if result == "OK" else "err")
        self.cols.append(col)
        if len(self.cols) > 5000:
            self.cols.pop(0)
        self.all_oids.update(vals)
        try:
            with open(os.path.join(LOGDIR, "monitor_%s_values.csv" % self.stamp), "a", newline="") as f:
                w = csv.writer(f)
                if f.tell() == 0:
                    w.writerow(["time", "trap_since_prev_poll", "result", "oid", "name", "raw", "shown"])
                w.writerow([ts.isoformat(timespec="milliseconds"), col["trap"], result, "", "(poll)", "", ""])
                for o in sorted(vals, key=oid_key):
                    w.writerow([ts.isoformat(timespec="milliseconds"), col["trap"], result, o,
                                name_for(o), vals[o], col["shown"][o]])
        except OSError:
            pass

    def add_trap(self, ts, src, text):
        self.trap_count += 1
        self.console_write(ts, "TRAP from %s: %s" % (src, text), "trap")
        self.ttree.insert("", 0, values=(ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], src, text))
        try:
            with open(os.path.join(LOGDIR, "monitor_%s_traps.csv" % self.stamp), "a", newline="") as f:
                csv.writer(f).writerow([ts.isoformat(timespec="milliseconds"), src, text])
        except OSError:
            pass

    # ---- console + commands
    def ensure_stamp(self):
        if self.stamp is None:
            self.stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        os.makedirs(LOGDIR, exist_ok=True)

    def clear_console(self):
        self.console.config(state="normal")
        self.console.delete("1.0", "end")
        self.console.config(state="disabled")

    def console_write(self, ts, text, tag="info", show=True):
        line = "%s  %s\n" % (ts.strftime("%H:%M:%S.%f")[:-3], text)
        try:
            self.ensure_stamp()
            with open(os.path.join(LOGDIR, "monitor_%s_console.txt" % self.stamp), "a",
                      encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass
        if not show:
            return
        self.console.config(state="normal")
        self.console.insert("end", line, tag)
        n = int(self.console.index("end-1c").split(".")[0])
        if n > 3000:
            self.console.delete("1.0", "%d.0" % (n - 3000))
        self.console.see("end")
        self.console.config(state="disabled")

    def on_net(self, ts, ev, kind, a):
        walk = kind in ("next", "get")
        shown = (not walk) or self.show_walk.get()
        K = kind.upper()
        tag = "set" if kind == "set" else "info"
        if ev == "tx":
            binds, pkt = a
            txt = "-> %s %s" % (K, ", ".join(
                "%s%s" % (o, "" if v is None else " = %s" % v) for o, v in binds))
            if kind == "set":
                txt += "   (%s)" % ", ".join(name_for(o) for o, v in binds)
                if self.show_hex.get():
                    txt += "\n      bytes: " + pkt.hex(" ")
        elif ev == "rx":
            (es, ei, vbs), data, secs = a
            body = ", ".join("%s = %s" % (o, fmt_val(o, v)) for o, v in vbs)
            if es:
                txt = "<- %s reply ERROR %s (%d) index %d in %.0f ms  %s" % (
                    K, ERR.get(es, es), es, ei, secs * 1000, body)
                tag = "err"
            else:
                txt = "<- %s reply ok in %.0f ms  %s" % (K, secs * 1000, body)
            if kind == "set" and self.show_hex.get():
                txt += "\n      bytes: " + data.hex(" ")
        else:
            binds, secs = a
            txt = "!! %s NO REPLY after %.1f s  (%s)" % (K, secs, ", ".join(o for o, v in binds))
            tag = "err"
            shown = True
        self.console_write(ts, txt, tag, show=shown)

    def send_cmd(self, key):
        try:
            cfg = self.read_cfg()
            n = int(float(self.delay.get()))
        except Exception as e:          # noqa
            messagebox.showerror("Settings", str(e))
            return
        table = {"psd": ("Shutdown after delay", "8.2.0", n),
                 "psd_cancel": ("Cancel shutdown", "8.2.0", -1),
                 "std": ("Startup after delay", "8.3.0", n),
                 "rwd": ("Reboot with duration", "8.4.0", n),
                 "rwd_cancel": ("Cancel reboot", "8.4.0", -1),
                 "type": ("Shutdown type output", "8.1.0", 1)}
        label, suffix, val = table[key]
        if key in ("psd", "rwd"):
            last = self.cols[-1]["raw"].get(B + "4.1.0") if self.cols else None
            warn = ""
            if last == 5:
                warn = ("\n\nThe unit is ON BATTERY. A shutdown on battery powers the whole unit "
                        "off and it will not come back by itself.")
            elif last is None:
                warn = "\n\n(Power source unknown: press Start first to see it.)"
            what = ("turn the output OFF in %d s" % val if key == "psd" else
                    "turn the output off now and back on after %d s" % val)
            if not messagebox.askokcancel(label, "Send '%s'? This will %s.%s" % (label, what, warn)):
                return
        self.ensure_stamp()
        self.cfg.update(cfg)
        run_command(self.cfg, self.q, label, B + suffix, val)

    # ---- grid
    def refresh(self):
        n = int(self.cfg.get("cols", 30))
        show = self.cols[-n:][::-1]                      # newest first
        colids = ("name", "oid") + tuple("c%d" % i for i in range(len(show)))
        if colids != self.cur_colids:
            self.tree.configure(columns=colids)
            self.tree.heading("name", text="Name")
            self.tree.column("name", width=250, stretch=False)
            self.tree.heading("oid", text="OID")
            self.tree.column("oid", width=190, stretch=False)
            for i, c in enumerate(show):
                self.tree.heading("c%d" % i, text=c["ts"].strftime("%H:%M:%S"))
                self.tree.column("c%d" % i, width=105, stretch=False, anchor="center")
            self.cur_colids = colids
        else:
            for i, c in enumerate(show):
                self.tree.heading("c%d" % i, text=c["ts"].strftime("%H:%M:%S"))
        rows = [("__trap", "TRAP RECEIVED (1/0)", "-", [str(c["trap"]) for c in show]),
                ("__res", "Poll result", "-", [c["result"] for c in show]),
                ("__cmd", "Command sent (before this poll)", "-", [c.get("cmd", "") for c in show]),
                ("__secs", "Walk time (s)", "-", ["%.1f" % c["secs"] for c in show])]
        oids = sorted(self.all_oids, key=oid_key)
        for o in oids:
            rows.append((o, name_for(o), o, [c["shown"].get(o, "") for c in show]))
        order = tuple(r[0] for r in rows)
        if order != self.cur_oids:
            self.tree.delete(*self.tree.get_children())
            for r in rows:
                self.tree.insert("", "end", iid=r[0])
            self.cur_oids = order
        for iid, nm, oid, cells in rows:
            tags = ()
            if iid == "__trap":
                tags = ("trap",) if any(c == "1" for c in cells) else ("meta",)
            elif iid == "__cmd":
                tags = ("cmd",) if any(cells) else ("meta",)
            elif iid.startswith("__"):
                tags = ("meta",)
            elif len({x for x in cells if x != ""}) > 1:
                tags = ("varies",)
            self.tree.item(iid, values=(nm, oid, *cells), tags=tags)

    # ---- export
    def grid_rows(self):
        cols = self.cols                                  # chronological, oldest first
        hdr = ["Name", "OID"] + [c["ts"].strftime("%Y-%m-%d %H:%M:%S") for c in cols]
        rows = [["TRAP RECEIVED (1/0)", ""] + [c["trap"] for c in cols],
                ["Poll result", ""] + [c["result"] for c in cols],
                ["Command sent", ""] + [c.get("cmd", "") for c in cols]]
        for o in sorted(self.all_oids, key=oid_key):
            rows.append([name_for(o), o] + [c["shown"].get(o, "") for c in cols])
        return hdr, rows

    def write_grid(self, path):
        hdr, rows = self.grid_rows()
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(hdr)
            w.writerows(rows)

    def auto_export(self):
        if self.cols and self.stamp:
            try:
                os.makedirs(LOGDIR, exist_ok=True)
                self.write_grid(os.path.join(LOGDIR, "monitor_%s_grid.csv" % self.stamp))
            except OSError:
                pass

    def export_dialog(self):
        if not self.cols:
            messagebox.showinfo("Export", "No data yet.")
            return
        os.makedirs(LOGDIR, exist_ok=True)
        p = filedialog.asksaveasfilename(initialdir=LOGDIR, defaultextension=".csv",
                                         initialfile="grid_%s.csv" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"),
                                         filetypes=[("CSV", "*.csv")])
        if p:
            self.write_grid(p)


if __name__ == "__main__":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:                   # noqa
        pass
    App().mainloop()
