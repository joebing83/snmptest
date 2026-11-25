"""
Software model of the ISR301 DSP as seen from the SNMP module's serial link (SEC protocol).

No GUI and no hardware in here, so it can be unit tested:   python ups_model.py   (self-test)

Reply formats are taken from snmpCallback() in FW00509F ExCodeProtocols.c (sciB.type == 2,
"SNMP").  Things the firmware source does NOT tell us are ASSUMPTIONS, marked ASSUMED below:
battery discharge/charge curves, when LowBattery sets, what the output does on `LoadOn = 0`
(bypass on AC is taken from the 2026-11-17 bench observation), and what happens to the serial
link after a full shutdown on battery.

Output source codes (ST3 field 1):  0 normal (inverter, AC ok)   1 on battery
                                     2 bypass                     5 output off
Battery.Mode (drives ST1):  0 NoBatt 1 ServBatt 2 Fast 3 Float 4 Full 5 Depleted
                            6 StandBy 7 Boost(=discharging) 8 NotReady 9 BadBatt
"""
import threading

SRC_NAMES = {0: "NORMAL (inverter, AC ok)", 1: "ON BATTERY", 2: "BYPASS", 5: "OUTPUT OFF"}
BAT_MODES = {0: "NoBatt", 1: "ServBatt", 2: "Fast charge", 3: "Float", 4: "Full", 5: "Depleted",
             6: "StandBy", 7: "Discharging", 8: "NotReady", 9: "BadBatt"}
DELAY_MAX_OFF = 999       # delayedSNMPLmtOff
DELAY_MAX_ON = 30000      # delayedSNMPLmtOn

AP1 = "2,3,4,5,6,7,8,9,10,14,15,16,17,18,19,20,22,23,24,25,28,29,30,33,36,37,38,39,40,43,46,47,48"
AP2 = "51,54,55,56,58,59,61,62,63,64,65,66,68,69,72,73,76,77,80,81,82,83,84,85,87,89"

DEFAULTS = dict(
    # utility input
    ac_ok=True, vin=120.0, fin=60.0,
    # output
    vout=240.0, fout=60.0, load_pct=7.0, load_on=True, bypass_forced=False,
    # nominals / limits (NOM reply)
    nominal_va=3000, rated_w=3000, nom_vin=240, nom_fin=60, nom_vout=240, nom_fout=60,
    low_batt_min=30, vlo=108, vhi=264,
    # battery
    auto_battery=True, soc=100.0, vbat=185.0, ibat=0.2, temp_c=25.0, runtime_min=0.0,
    bat_mode_override=-1,           # -1 = automatic
    runtime100_min=5.0,             # ASSUMED: minutes of autonomy at 100 % load
    bat_speed=1.0,                  # multiplier on battery discharge/charge speed
    charge_pct_per_s=0.02,          # ASSUMED charge rate at 1x
    v_empty=150.0, v_full=185.0,    # ASSUMED battery voltage at 0 % / 100 %
    # forced alarms (ORed with the automatic ones)
    f_hs=False, f_badinput=False, f_failinv=False, f_overload=False, f_badbypass=False,
    f_failchrg=False, f_failfan=False, f_failfuse=False, f_lowbatt=False, f_fault=False,
    # identity / settings
    manufacturer="AMETEK INTELLIPOWER", model="FA11000", version="RevE", snmp_id=1,
    autostart=True,                 # ATR / Settings.LoadAutoStart
    loadoff_on_ac="bypass",         # source when LoadOn=0 on AC: bypass (seen on bench) or off
    inv_start_s=5.0,                # ASSUMED inverter start time after LoadOn=1
    die_on_shutdown=True,           # ASSUMED: full shutdown on battery kills the serial link
)

BOOL_KEYS = {k for k, v in DEFAULTS.items() if isinstance(v, bool)}


def u16(x):
    """C style (unsigned short) cast, clamped instead of wrapped."""
    try:
        x = int(x)
    except (TypeError, ValueError):
        x = 0
    return max(0, min(65535, x))


class UpsModel:
    def __init__(self):
        self.lock = threading.RLock()
        self.p = dict(DEFAULTS)
        self.events = []             # (text) strings waiting for the GUI
        self.reset_runtime()

    # ------------------------------------------------------------------ state
    def reset_runtime(self):
        self.powered = True          # False = DSP is dead, serial link silent
        self.shutdown = False        # Settings.ShutDown
        self.epo = False
        self.onbatt_s = 0.0
        self.off_flag = False        # TimerEnables.upsOffDelays  (PSD)
        self.on_flag = False         # TimerEnables.upsOnDelays   (STD / RWD)
        self.cnt = 0.0               # Delays.upsDelayCnt   (shared!)
        self.delay_s = 0.0           # ctrl_data.delaySec   (shared!)
        self.inv_start_left = 0.0
        self._wants_out_prev = True
        self._last = {}
        self.mode = 3
        self.src = 0
        self.alarms = {}
        self.refresh()

    def event(self, text):
        self.events.append(text)

    def set(self, key, value):
        with self.lock:
            if key in BOOL_KEYS:
                value = bool(value)
            elif isinstance(DEFAULTS.get(key), int) and not isinstance(DEFAULTS.get(key), bool):
                value = int(float(value))
            elif isinstance(DEFAULTS.get(key), float):
                value = float(value)
            self.p[key] = value
            self.refresh()

    def drain_events(self):
        with self.lock:
            ev, self.events = self.events, []
            return ev

    # ------------------------------------------------------------------ derived
    def input_good(self):
        p = self.p
        return (p["ac_ok"] and p["vlo"] <= p["vin"] <= p["vhi"]
                and abs(p["fin"] - p["nom_fin"]) <= 5.0)

    def depleted(self):
        return (not self.input_good()) and self.p["soc"] <= 0.0

    def wants_output(self):
        return self.p["load_on"] and not self.shutdown and not self.epo

    def compute_source(self):
        p = self.p
        if not self.powered:
            return 5
        if not self.wants_output():
            return 2 if (p["ac_ok"] and p["loadoff_on_ac"] == "bypass" and not self.epo) else 5
        if p["bypass_forced"] and p["ac_ok"]:
            return 2
        inv_ok = (not p["f_failinv"]) and (not self.depleted()) and self.inv_start_left <= 0
        if inv_ok:
            return 0 if self.input_good() else 1
        return 2 if p["ac_ok"] else 5

    def refresh(self):
        """Recompute source, battery mode and alarms from the current state; queue events."""
        p = self.p
        self.src = self.compute_source()
        if p["bat_mode_override"] >= 0:
            self.mode = p["bat_mode_override"]
        elif self.src == 1:
            self.mode = 7
        elif self.depleted():
            self.mode = 5
        elif self.input_good():
            self.mode = 2 if p["soc"] < 95 else (3 if p["soc"] < 100 else 4)
        else:
            self.mode = 6
        load_eff = p["load_pct"] if self.src in (0, 1) else 0.0
        if p["auto_battery"]:
            p["vbat"] = p["v_empty"] + (p["v_full"] - p["v_empty"]) * max(0.0, min(100.0, p["soc"])) / 100.0
            if self.src == 1:
                va = p["nominal_va"] * load_eff / 100.0
                p["ibat"] = va / max(p["vbat"], 1.0)
                p["runtime_min"] = (p["soc"] / 100.0) * p["runtime100_min"] * 100.0 / max(load_eff, 5.0)
            else:
                p["ibat"] = 2.0 if self.mode == 2 else 0.2
                p["runtime_min"] = (p["soc"] / 100.0) * p["runtime100_min"] * 100.0 / max(p["load_pct"], 5.0)
        low = (self.src == 1 and p["runtime_min"] <= p["low_batt_min"]) or p["f_lowbatt"]
        a = dict(
            HsOverheat=p["f_hs"],
            BadInput=(not self.input_good()) or p["f_badinput"],
            FailInv=p["f_failinv"],
            Overload=p["load_pct"] > 100.0 or p["f_overload"],
            BadBypass=p["f_badbypass"],
            OutputOff=self.src == 5,
            ShutDown=self.shutdown,
            FailChrg=p["f_failchrg"],
            FailFan=p["f_failfan"],
            FailFuse=p["f_failfuse"],
            LowBattery=low,
        )
        a["Fault"] = p["f_fault"] or a["HsOverheat"] or a["FailInv"] or a["FailChrg"] \
            or a["FailFan"] or a["FailFuse"] or self.epo
        self.alarms = a
        self._edge_events()

    def _edge_events(self):
        cur = dict(src=self.src, powered=self.powered, mode=self.mode, **{"A_" + k: v for k, v in self.alarms.items()})
        last = self._last
        if last:
            if cur["powered"] != last["powered"]:
                self.event("DSP %s" % ("powered up, serial link alive" if cur["powered"]
                                       else "powered DOWN - serial link silent"))
            if cur["src"] != last["src"]:
                self.event("Output source: %s -> %s" % (SRC_NAMES[last["src"]], SRC_NAMES[cur["src"]]))
            for k, v in cur.items():
                if k.startswith("A_") and v != last.get(k) and k not in ("A_OutputOff", "A_ShutDown"):
                    self.event("Alarm %s %s" % (k[2:], "SET" if v else "cleared"))
            if cur["mode"] != last["mode"]:
                self.event("Battery mode: %s -> %s" % (BAT_MODES[last["mode"]], BAT_MODES[cur["mode"]]))
        self._last = cur

    # ------------------------------------------------------------------ time
    def tick(self, dt):
        """Advance the model by dt real seconds."""
        with self.lock:
            p = self.p
            if self.src == 1 and self.powered:
                self.onbatt_s += dt
            elif self.input_good():
                self.onbatt_s = 0.0
            # utility came back while the DSP was dead -> it boots
            if not self.powered and p["ac_ok"]:
                self.powered = True
                self.shutdown = False
                p["load_on"] = bool(p["autostart"])
                self.event("Utility back: DSP boots, output %s" % ("ON (auto start)" if p["load_on"] else "stays OFF"))
            # inverter start-up delay after LoadOn goes 0 -> 1
            wo = self.wants_output()
            if wo and not self._wants_out_prev:
                self.inv_start_left = p["inv_start_s"]
            self._wants_out_prev = wo
            if self.inv_start_left > 0:
                self.inv_start_left = max(0.0, self.inv_start_left - dt)
            # battery
            if p["auto_battery"] and self.powered:
                spd = p["bat_speed"]
                if self.src == 1:
                    load = max(p["load_pct"], 5.0)
                    p["soc"] -= (load / (p["runtime100_min"] * 60.0)) * dt * spd
                    p["soc"] = max(0.0, p["soc"])
                elif self.input_good() and p["soc"] < 100.0 and not p["f_failchrg"] and p["bat_mode_override"] < 0:
                    p["soc"] = min(100.0, p["soc"] + p["charge_pct_per_s"] * dt * spd)
            # delayed commands (PSD / STD / RWD share one counter and one delay value)
            if self.powered and (self.off_flag or self.on_flag):
                self.cnt += dt
                if self.cnt >= self.delay_s:
                    self.cnt = 0.0
                    if self.off_flag:
                        self.off_flag = False
                        self._psd_expired()
                    if self.on_flag:
                        self.on_flag = False
                        p["load_on"] = True
                        self.event("Delayed start/reboot timer expired: LoadOn = 1")
            self.refresh()

    def _psd_expired(self):
        was_batt = self.src == 1
        self.p["load_on"] = False
        self.event("PSD timer expired: LoadOn = 0")
        if was_batt:
            self.shutdown = True
            self.event("PSD on battery -> full UPS shutdown (Settings.ShutDown = 1)")
            if self.p["die_on_shutdown"]:
                self.powered = False

    # ------------------------------------------------------------------ manual actions
    def output_on(self):
        with self.lock:
            self.shutdown = False
            self.epo = False
            self.p["load_on"] = True
            self.refresh()

    def output_off(self):
        with self.lock:
            self.p["load_on"] = False
            self.refresh()

    def do_epo(self):
        with self.lock:
            self.epo = True
            self.event("EPO pressed: output off")
            self.refresh()

    def power_up(self):
        with self.lock:
            self.powered = True
            self.shutdown = False
            self.refresh()

    # ------------------------------------------------------------------ SEC replies
    def data_for(self, cmd):
        """The DATA part of a poll reply (without ^Dnnn), or None if the command is unknown."""
        p, a = self.p, self.alarms
        src = self.src
        inv_on = src in (0, 1)
        if cmd == "MAN":
            return p["manufacturer"]
        if cmd == "MOD":
            return p["model"]
        if cmd == "VER":
            return p["version"]
        if cmd == "UID":
            return str(p["snmp_id"])
        if cmd == "AP1":
            return AP1
        if cmd == "AP2":
            return AP2
        if cmd == "ATR":
            return "1" if p["autostart"] else "0"
        if cmd in ("SDA", "STR"):
            return "1"                       # firmware stub: always "^D0011"
        if cmd == "UBR":
            return "9600"
        if cmd == "NOM":
            return ",".join(str(u16(x)) for x in (
                p["nom_vin"], p["nom_fin"] * 10, p["nom_vout"], p["nom_fout"] * 10,
                p["nominal_va"], p["rated_w"], p["low_batt_min"]) ) + ",1,%d,%d" % (u16(p["vlo"]), u16(p["vhi"]))
        if cmd == "ST1":
            mode = self.mode
            cond = 2 if mode in (1, 9) else 0
            if mode == 5:
                status = 4
            elif mode in (2, 3, 4, 6, 7):
                status = 3 if a["LowBattery"] else 2
            else:
                status = 1
            if mode == 3:
                chg = 0
            elif mode == 2:
                chg = 1
            elif mode == 7:
                chg = 3
            else:
                chg = 2
            return ",".join(str(u16(x)) for x in (
                cond, status, chg, self.onbatt_s, p["runtime_min"] * 60, p["soc"],
                p["vbat"] * 10, abs(p["ibat"]) * 10, p["temp_c"] + 0.5))
        if cmd == "ST2":
            vin = p["vin"] if p["ac_ok"] else 0.0
            fin = p["fin"] if p["ac_ok"] else 0.0
            return ",1,%d,%d" % (u16(fin * 10), u16(vin * 10))      # field 1 is empty in the firmware
        if cmd == "ST3":
            if inv_on:
                f, v = p["fout"], p["vout"]
                va = p["nominal_va"] * p["load_pct"] / 100.0
                cur = va / max(v, 1.0)
                pct = p["load_pct"]
            elif src == 2:
                f, v, va, cur, pct = p["fin"], p["vin"], 0.0, 0.0, 0.0
            else:
                f = v = va = cur = pct = 0.0
            return "%d,%d,1,%d,%d,%d,%d" % (src, u16(f * 10), u16(v * 10), u16(cur * 10),
                                             u16(va + 0.5), u16(pct + 0.5))
        if cmd == "ST4":
            if src == 2:
                return "%d,1,%d,0,0" % (u16(p["fin"] * 10), u16(p["vin"] * 10))
            return "0,0,0,0,0"
        if cmd == "ST5":
            b = lambda k: 1 if a[k] else 0
            return ",".join(str(x) for x in (
                b("HsOverheat"), b("BadInput"), b("FailInv"), b("Overload"), b("BadBypass"),
                b("OutputOff"), b("ShutDown"), b("FailChrg"), b("ShutDown"),
                b("FailFan"), b("FailFuse"), b("Fault")))
        return None

    def poll_reply(self, cmd):
        d = self.data_for(cmd)
        return None if d is None else "^D%03d%s" % (len(d), d)

    def handle_frame(self, msg):
        """msg = one complete frame from the module.  Returns (reply_text_or_None, note)."""
        with self.lock:
            if not msg.startswith("^") or len(msg) < 8 or not msg[2:5].isdigit():
                return "^0", "malformed frame"
            kind, body = msg[1], msg[5:5 + int(msg[2:5])]
            cmd, par = body[:3].upper(), body[3:]
            if kind == "P":
                r = self.poll_reply(cmd)
                if r is None or cmd in ("PSD", "STD", "RWD", "TST"):
                    return "^0", "poll %s: not a poll command" % cmd
                return r, "poll %s" % cmd
            if kind != "S":
                return "^0", "unknown frame kind %r" % kind
            try:
                val = float(par.split(",")[0]) if par.strip() else 0.0
            except ValueError:
                val = 0.0
            return self._do_set(cmd, val, par)

    def _do_set(self, cmd, v, par):
        ok, bad = ("^1", "applied"), ("^0", "REJECTED")
        tag = "*** SET %s %s ***" % (cmd, par)
        p = self.p
        if cmd == "PSD":
            if v < 0:
                self.cnt = 0.0
                self.off_flag = False
                self.event("PSD cancelled")
                return ok[0], "%s %s" % (tag, ok[1])
            if 1 <= v <= DELAY_MAX_OFF:
                self.delay_s, self.cnt, self.off_flag = float(int(v)), 0.0, True
                self.event("PSD accepted: delayed shutdown in %d s" % v)
                return ok[0], "%s %s" % (tag, ok[1])
            return bad[0], "%s %s (range 1..%d)" % (tag, bad[1], DELAY_MAX_OFF)
        if cmd == "STD":
            if v < 0:
                self.cnt = 0.0
                self.on_flag = False
                self.event("STD cancelled")
                return ok[0], "%s %s" % (tag, ok[1])
            if 1 <= v <= DELAY_MAX_ON:
                self.delay_s, self.cnt, self.on_flag = float(int(v)), 0.0, True
                self.event("STD accepted: delayed start in %d s" % v)
                return ok[0], "%s %s" % (tag, ok[1])
            return bad[0], "%s %s" % (tag, bad[1])
        if cmd == "RWD":
            if v < 0:
                self.cnt = 0.0
                self.on_flag = False
                self.event("RWD cancelled")
                return ok[0], "%s %s" % (tag, ok[1])
            if 1 <= v <= DELAY_MAX_ON:
                self.delay_s, self.cnt, self.on_flag = float(int(v)), 0.0, True
                p["load_on"] = False
                self.event("RWD accepted: LoadOn = 0 now, back on in %d s" % v)
                self.refresh()
                return ok[0], "%s %s" % (tag, ok[1])
            return bad[0], "%s %s" % (tag, bad[1])
        if cmd == "ATR":
            if v in (0.0, 1.0):
                p["autostart"] = bool(v)
                return ok[0], "%s %s" % (tag, ok[1])
            return bad[0], "%s %s" % (tag, bad[1])
        if cmd == "SDA":
            if v in (1.0, 2.0):
                self.event("SDA shutdown type %d accepted (firmware stub: no action)" % v)
                return ok[0], "%s %s (stub, no action)" % (tag, ok[1])
            return bad[0], "%s %s" % (tag, bad[1])
        if cmd == "UID":
            if 1 <= v <= 255:
                p["snmp_id"] = int(v)
                return ok[0], "%s %s" % (tag, ok[1])
            return bad[0], "%s %s" % (tag, bad[1])
        if cmd == "UBR":
            return ok[0], "%s %s (baud change NOT applied by the simulator)" % (tag, ok[1])
        if cmd == "TST":
            return None, "SET TST: firmware sends no reply"
        return bad[0], "%s %s (not settable)" % (tag, bad[1])

    # ------------------------------------------------------------------ snapshot for the GUI
    def snapshot(self):
        with self.lock:
            return dict(p=dict(self.p), src=self.src, mode=self.mode, alarms=dict(self.alarms),
                        powered=self.powered, shutdown=self.shutdown, epo=self.epo,
                        onbatt_s=self.onbatt_s, off_flag=self.off_flag, on_flag=self.on_flag,
                        cnt=self.cnt, delay_s=self.delay_s, inv_start_left=self.inv_start_left,
                        input_good=self.input_good(),
                        frames={c: self.poll_reply(c) for c in ("ST1", "ST2", "ST3", "ST4", "ST5", "NOM")})


# ---------------------------------------------------------------------- self test
def _selftest():
    m = UpsModel()
    fails = []

    def check(name, cond):
        print("  %-62s %s" % (name, "ok" if cond else "FAIL"))
        if not cond:
            fails.append(name)

    print("healthy on AC")
    check("ST2 ,1,600,1200", m.poll_reply("ST2") == "^D011,1,600,1200")
    check("ST3 normal source 0", m.data_for("ST3").startswith("0,600,1,2400,"))
    check("ST5 all clear", m.data_for("ST5") == "0,0,0,0,0,0,0,0,0,0,0,0")
    check("NOM", m.data_for("NOM") == "240,600,240,600,3000,3000,30,1,108,264")
    check("MAN reply framing", m.poll_reply("MAN") == "^D019AMETEK INTELLIPOWER")
    check("SDA poll is ^D0011", m.poll_reply("SDA") == "^D0011")
    print("utility fails")
    m.set("ac_ok", False)
    check("source -> 1 (battery)", m.src == 1)
    check("ST3 starts with 1", m.data_for("ST3").startswith("1,600,1,2400,"))
    check("ST5 BadInput = 1", m.data_for("ST5").split(",")[1] == "1")
    check("ST2 voltage 0", m.data_for("ST2") == ",1,0,0")
    m.set("bat_speed", 60)
    for _ in range(60):
        m.tick(0.5)
    check("SOC dropped while on battery", m.p["soc"] < 100)
    check("seconds-on-battery counts", m.onbatt_s > 25)
    m.set("bat_speed", 600)
    check("ST1 charging status 3", m.data_for("ST1").split(",")[2] == "3")
    print("battery runs out")
    for _ in range(4000):
        m.tick(0.5)
        if m.src == 5:
            break
    check("output off when depleted", m.src == 5 and m.mode == 5)
    check("ST1 status 4 (depleted)", m.data_for("ST1").split(",")[1] == "4")
    print("utility returns")
    m.set("ac_ok", True)
    for _ in range(30):
        m.tick(0.5)
    check("recovers to normal source", m.src == 0)
    check("charging again", m.mode in (2, 3, 4))
    print("delayed commands")
    m.set("bat_speed", 1)
    check("PSD 0 rejected", m.handle_frame("^S005PSD0")[0] == "^0")
    check("PSD 1000 rejected", m.handle_frame("^S007PSD1000")[0] == "^0")
    check("PSD 30 accepted", m.handle_frame("^S005PSD30")[0] == "^1")
    for _ in range(58):
        m.tick(0.5)
    check("not yet off at 29 s", m.p["load_on"])
    for _ in range(4):
        m.tick(0.5)
    check("off after 30 s on AC -> bypass, still powered", (not m.p["load_on"]) and m.src == 2 and m.powered)
    check("RWD 10 accepted", m.handle_frame("^S005RWD10")[0] == "^1")
    check("RWD drops to bypass at once", m.src == 2)
    for _ in range(20 + 10 + 2):
        m.tick(0.5)
    check("RWD back on inverter after 10 s + start delay", m.src == 0)
    check("PSD cancel", m.handle_frame("^S006PSD-1")[0] == "^1")
    print("PSD while on battery -> full shutdown")
    m.set("ac_ok", False)
    m.tick(0.5)
    m.handle_frame("^S005PSD10")
    for _ in range(22):
        m.tick(0.5)
    check("DSP dead after PSD on battery", (not m.powered) and m.shutdown)
    m.set("ac_ok", True)
    m.tick(0.5)
    check("DSP boots when AC returns", m.powered and not m.shutdown)
    print("misc")
    check("poll of unknown cmd -> ^0", m.handle_frame("^P003XYZ")[0] == "^0")
    check("ATR set 1", m.handle_frame("^S004ATR1")[0] == "^1")
    check("SET TST gives no reply", m.handle_frame("^S004TST1")[0] is None)
    check("events were produced", len(m.drain_events()) > 5)
    print("\nFAILED: %s" % fails if fails else "\nALL PASS")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
