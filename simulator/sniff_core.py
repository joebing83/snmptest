"""
Listen-only decoding of the iSite PRO <-> DSP serial link, plus the map from each serial poll
reply to the RFC 1628 UPS-MIB objects the module should serve from it.

Used by ups_sim_app.py in "Sniff (real UPS)" mode.  No GUI and no hardware here:
    python sniff_core.py        self-test (needs numpy)

Wiring for sniffing (the AD3 only listens, nothing is driven):
    DIO7 <- P4 pin 3   module TX  (polls ^P..., SETs ^S...)
    DIO6 <- P4 pin 4   UPS TX     (replies ^D..., acks ^1 / ^0)
    GND  <- P4 pin 1
Series resistor (>= 10 k) in each DIO lead: both lines swing negative (RS-232).

Frame rules seen on the bench:
    module frames have NO terminator, so they are cut by their own length field
        ^ + kind + 3-digit length + that many characters
    UPS replies ^Dnnn<data> and acks ^1 / ^0 may or may not end in CR/LF - whatever follows
    is recorded (shown as <CR>/<LF>) so the real DSP terminator is visible in the log.

OID mapping: reply field order is from snmpCallback() in FW00509F ExCodeProtocols.c; the
OID each field feeds is INFERRED from RFC 1628 (the iSite MIB is not available).  The
correlation table shows module SNMP values next to the serial values, so a wrong mapping or
a wrong scale shows up as a mismatch.
"""
import random

CHAR_S = 10.0 / 9600          # one character time at 9600 8N1
B = "1.3.6.1.2.1.33.1."

# ----------------------------------------------------------------------------- frame parser
class SecParser:
    """Streaming SEC frame splitter for ONE direction.

    feed(chars, now_t) with chars = [(t_abs_s, byte, stop_ok)] in time order and now_t = the
    absolute time of the newest sample seen (so it can tell 'still arriving' from 'gap').
    Returns [(t_start, t_end, text, kind)] where kind is P S D 1 0 '?' (junk) or 'partial'.
    """

    def __init__(self, gap_s=0.05):
        self.buf = []
        self.gap = gap_s

    def feed(self, chars, now_t):
        self.buf.extend(chars)
        return self._parse(now_t)

    @staticmethod
    def _txt(items):
        return "".join(chr(b) if 32 <= b < 127 else "<CR>" if b == 13 else "<LF>" if b == 10
                       else "<%02X>" % b for _, b, _ in items)

    def _emit(self, out, items, kind):
        txt = self._txt(items)
        if not all(ok for _, _, ok in items):
            txt += "  [FRAMING ERROR]"
        out.append((items[0][0], items[-1][0], txt, kind))

    def _parse(self, now_t):
        b, out, i = self.buf, [], 0
        idle = (now_t - b[-1][0]) > self.gap if b else False
        while i < len(b):
            if b[i][1] != 0x5E:                                   # junk until the next '^'
                j = i
                while j < len(b) and b[j][1] != 0x5E:
                    j += 1
                if j == len(b) and not idle:
                    break
                junk = b[i:j]
                if any(x[1] not in (13, 10) for x in junk):
                    self._emit(out, junk, "?")
                i = j
                continue
            if i + 1 >= len(b):
                if idle:
                    self._emit(out, b[i:], "partial")
                    i = len(b)
                break
            kind = chr(b[i + 1][1])
            if kind in "01":
                end = i + 2
            else:
                if i + 5 > len(b):
                    if idle:
                        self._emit(out, b[i:], "partial")
                        i = len(b)
                    break
                fld = "".join(chr(x[1]) for x in b[i + 2:i + 5])
                if not fld.isdigit():
                    self._emit(out, b[i:i + 1], "?")
                    i += 1
                    continue
                end = i + 5 + int(fld)
                if end > len(b):
                    if idle:
                        self._emit(out, b[i:], "partial")
                        i = len(b)
                    break
            k = end
            while k < len(b) and k - end < 2 and b[k][1] in (13, 10):
                k += 1
            # a terminator may still be on its way: wait ~3 character times for it
            if k == len(b) and k == end and (now_t - b[end - 1][0]) < 3 * CHAR_S and not idle:
                break
            self._emit(out, b[i:k], kind)
            i = k
        self.buf = b[i:]
        return out


# ----------------------------------------------------------------------------- one DIO line
class SerialChannel:
    """Raw DIO samples of one line in, decoded SEC frames out (absolute sample clock)."""

    def __init__(self, name, pin, fs, baud=9600, polarity="auto"):
        import numpy as np
        from ad3_serial_sniffer import decode_uart
        self.np, self.decode = np, decode_uart
        self.name, self.pin, self.fs, self.baud = name, pin, fs, baud
        self.inv = {"auto": None, "inverted": True, "normal": False}[polarity]
        self.bits = np.zeros(0, np.int8)
        self.base = 0                       # absolute sample index of bits[0]
        self.parser = SecParser()
        self.edges = 0
        self.level_hi = 0.0

    def polarity_name(self):
        return "auto (not locked yet)" if self.inv is None else ("inverted" if self.inv else "normal")

    def _score(self, chars):
        good = sum(1 for _, b, ok in chars if ok and (32 <= b < 127 or b in (13, 10)))
        return good, sum(1 for _, b, ok in chars if ok and b == 0x5E)

    def feed(self, samples):
        """samples: uint16 array of all DIO pins.  Returns [(t_start, t_end, text, kind)]."""
        np = self.np
        new = ((samples >> self.pin) & 1).astype(np.int8)
        if len(new):
            self.edges += int(np.count_nonzero(new[1:] != new[:-1]))
            if len(self.bits):
                self.edges += int(self.bits[-1] != new[0])
            self.level_hi = float(new.mean())
        self.bits = np.concatenate([self.bits, new]) if len(self.bits) else new
        bitlen = self.fs / self.baud
        if self.inv is None:                                   # lock polarity on real traffic
            best = None
            for inv in (True, False):
                ch = self.decode(self.bits, self.fs, self.baud, inv)
                g, carets = self._score(ch)
                if carets and g >= 2 and (best is None or g > best[0]):
                    best = (g, inv)
            if best is None:
                keep = int(5 * self.fs)
                if len(self.bits) > keep:
                    self.base += len(self.bits) - keep
                    self.bits = self.bits[-keep:]
                return []
            self.inv = best[1]
        chars = self.decode(self.bits, self.fs, self.baud, self.inv)
        now_t = (self.base + len(self.bits)) / self.fs
        if chars:
            t0 = self.base / self.fs
            frames = self.parser.feed([(t0 + t, b, bool(ok)) for t, b, ok in chars], now_t)
            consumed = int(round(chars[-1][0] * self.fs) + 9.5 * bitlen)
        else:
            frames = self.parser.feed([], now_t)
            consumed = max(0, len(self.bits) - int(12 * bitlen))
        consumed = min(consumed, len(self.bits))
        self.bits = self.bits[consumed:]
        self.base += consumed
        return frames


# ----------------------------------------------------------------------------- reply -> OIDs
MIB_SRC = {0: 3, 1: 5, 2: 4, 5: 2}            # DSP output source -> upsOutputSource
MIB_SRC_NAME = {1: "other", 2: "none", 3: "normal", 4: "bypass", 5: "battery", 6: "booster", 7: "reducer"}
ST5_BITS = ["HsOverheat", "BadInput", "FailInv", "Overload", "BadBypass", "OutputOff", "ShutDown",
            "FailChrg", "ShutDown(2)", "FailFan", "FailFuse", "Fault"]

same = lambda v: v
div10 = lambda v: int(round(v / 10.0))
s2min = lambda v: int(v // 60)

# cmd -> list of (field label, OID suffix or None, OID name, serial->SNMP function, unit note)
POLL_FIELDS = {
    "ST1": [("battery condition", None, "", None, ""),
            ("battery status", "2.1.0", "upsBatteryStatus", same, "1 unk 2 normal 3 low 4 depleted"),
            ("charge status", None, "", None, "0 float 1 charging 2 rest 3 discharging"),
            ("seconds on battery", "2.2.0", "upsSecondsOnBattery", same, "s"),
            ("runtime (s)", "2.3.0", "upsEstimatedMinutesRemaining", s2min, "s -> min"),
            ("charge %", "2.4.0", "upsEstimatedChargeRemaining", same, "%"),
            ("battery V x10", "2.5.0", "upsBatteryVoltage", same, "0.1 V"),
            ("battery A x10", "2.6.0", "upsBatteryCurrent", same, "0.1 A"),
            ("battery temp C", "2.7.0", "upsBatteryTemperature", same, "C")],
    "ST2": [("(empty)", None, "", None, ""),
            ("input lines", "3.2.0", "upsInputNumLines", same, ""),
            ("input Hz x10", "3.3.1.2.1", "upsInputFrequency", same, "0.1 Hz"),
            ("input V x10", "3.3.1.3.1", "upsInputVoltage", div10, "0.1 V -> V")],
    "ST3": [("output source", "4.1.0", "upsOutputSource", lambda v: MIB_SRC.get(v, -v), "0 norm 1 batt 2 byp 5 off"),
            ("output Hz x10", "4.2.0", "upsOutputFrequency", same, "0.1 Hz"),
            ("output lines", "4.3.0", "upsOutputNumLines", same, ""),
            ("output V x10", "4.4.1.2.1", "upsOutputVoltage", div10, "0.1 V -> V"),
            ("output A x10", "4.4.1.3.1", "upsOutputCurrent", same, "0.1 A"),
            ("output VA/W", "4.4.1.4.1", "upsOutputPower", same, "W"),
            ("load %", "4.4.1.5.1", "upsOutputPercentLoad", same, "%")],
    "ST4": [("bypass Hz x10", "5.1.0", "upsBypassFrequency", same, "0.1 Hz"),
            ("bypass lines", "5.2.0", "upsBypassNumLines", same, ""),
            ("bypass V x10", "5.3.1.2.1", "upsBypassVoltage", div10, "0.1 V -> V"),
            ("bypass A", "5.3.1.3.1", "upsBypassCurrent", same, ""),
            ("bypass W", "5.3.1.4.1", "upsBypassPower", same, "W")],
    "NOM": [("nominal input V", "9.1.0", "upsConfigInputVoltage", same, "V"),
            ("nominal input Hz x10", "9.2.0", "upsConfigInputFreq", same, "0.1 Hz"),
            ("nominal output V", "9.3.0", "upsConfigOutputVoltage", same, "V"),
            ("nominal output Hz x10", "9.4.0", "upsConfigOutputFreq", same, "0.1 Hz"),
            ("output VA", "9.5.0", "upsConfigOutputVA", same, "VA"),
            ("output W", "9.6.0", "upsConfigOutputPower", same, "W"),
            ("low batt min", "9.7.0", "upsConfigLowBattTime", same, "min"),
            ("audible", "9.8.0", "upsConfigAudibleStatus", same, ""),
            ("low V transfer", "9.9.0", "upsConfigLowVoltageTransferPoint", same, "V"),
            ("high V transfer", "9.10.0", "upsConfigHighVoltageTransferPoint", same, "V")],
    "MAN": [("manufacturer", "1.1.0", "upsIdentManufacturer", same, "")],
    "MOD": [("model", "1.2.0", "upsIdentModel", same, "")],
    "VER": [("UPS software", "1.3.0", "upsIdentUPSSoftwareVersion", same, "")],
}
TEXT_CMDS = ("MAN", "MOD", "VER", "UID")

# extra OIDs worth reading every pass (not fed by a poll field directly)
EXTRA_OIDS = [("upsIdentAgentSoftwareVersion", "1.4.0"), ("upsAlarmsPresent", "6.1.0"),
              ("upsShutdownType", "8.1.0"), ("upsShutdownAfterDelay", "8.2.0"),
              ("upsStartupAfterDelay", "8.3.0"), ("upsRebootWithDuration", "8.4.0"),
              ("upsAutoRestart", "8.5.0")]


def all_read_oids():
    seen, out = set(), []
    for cmd, fields in POLL_FIELDS.items():
        for _, oid, name, _, _ in fields:
            if oid and oid not in seen:
                seen.add(oid)
                out.append((name, oid))
    for name, oid in EXTRA_OIDS:
        if oid not in seen:
            seen.add(oid)
            out.append((name, oid))
    return out


def reply_data(text):
    """'^D011,1,600,1200<CR>' -> ',1,600,1200' (None if not a ^D frame)."""
    if not text.startswith("^D") or len(text) < 5 or not text[2:5].isdigit():
        return None
    return text[5:5 + int(text[2:5])]


def decode_reply(cmd, data):
    """Returns [(label, raw_text, oid_suffix, oid_name, expected_snmp_value, note)]."""
    rows = []
    if cmd in TEXT_CMDS or cmd not in POLL_FIELDS and cmd != "ST5":
        f = POLL_FIELDS.get(cmd, [(cmd, None, "", None, "")])[0]
        return [(f[0], data, f[1], f[2], data if f[1] else None, f[4])]
    parts = data.split(",")
    if cmd == "ST5":
        on = []
        for i, name in enumerate(ST5_BITS):
            raw = parts[i] if i < len(parts) else ""
            rows.append(("alarm " + name, raw, None, "", None, ""))
            if raw.strip() == "1" and name != "ShutDown(2)":
                on.append(name)
        rows.append(("alarms set (count)", ",".join(on) or "none", "6.1.0", "upsAlarmsPresent", len(on),
                     "count of set bits (ShutDown counted once) - inferred"))
        return rows
    for i, (label, oid, name, fn, note) in enumerate(POLL_FIELDS[cmd]):
        raw = parts[i] if i < len(parts) else ""
        exp = None
        if oid and fn:
            try:
                exp = fn(int(raw))
            except ValueError:
                exp = None
        rows.append((label, raw, oid, name, exp, note))
    if len(parts) > len(POLL_FIELDS[cmd]):
        rows.append(("(extra fields)", ",".join(parts[len(POLL_FIELDS[cmd]):]), None, "", None, ""))
    return rows


# enums, counts and configuration: must match exactly (measurements get +/-1 for rounding/drift)
EXACT_OIDS = {"2.1.0", "3.2.0", "4.1.0", "4.3.0", "5.2.0", "6.1.0"} | {"9.%d.0" % i for i in range(1, 11)}


def values_match(expected, got, oid=None):
    if expected is None or got is None:
        return None
    if isinstance(got, str) and got.startswith("<timeout"):
        return None                      # no answer is not evidence either way
    if isinstance(got, str) and got.startswith("<"):
        return False
    if isinstance(expected, int) and isinstance(got, int):
        return expected == got if oid in EXACT_OIDS else abs(expected - got) <= 1
    return str(expected).strip() == str(got).strip()


# ----------------------------------------------------------------------------- SET -> frame
SET_OIDS = {"8.1.0": "upsShutdownType", "8.2.0": "upsShutdownAfterDelay",
            "8.3.0": "upsStartupAfterDelay", "8.4.0": "upsRebootWithDuration",
            "8.5.0": "upsAutoRestart"}


def _frame(cmd, par):
    body = "%s%s" % (cmd, par)
    return "^S%03d%s" % (len(body), body)


def expected_set_frames(oid, val):
    """(expected frame or None, [alternative frames worth flagging], note)."""
    alt = []
    if oid == "8.1.0":
        return (_frame("SDA", val) if val in (1, 2) else None), alt, \
            "1 output / 2 system" if val in (1, 2) else "out of range: no frame expected"
    if oid in ("8.2.0", "8.3.0", "8.4.0"):
        cmd, lim = {"8.2.0": ("PSD", 999), "8.3.0": ("STD", 30000), "8.4.0": ("RWD", 300)}[oid]
        other = {"8.2.0": "STD", "8.3.0": "PSD"}.get(oid)
        if val == -1:
            exp, note = _frame(cmd, -1), "cancel"
        elif val == 0:
            exp, note = _frame(cmd, 1), "0 = as soon as possible (DSP minimum is 1)"
        elif 1 <= val <= lim:
            exp, note = _frame(cmd, val), "%s %d s" % (cmd, val)
        else:
            exp, note = None, "out of range (1..%d): no frame expected" % lim
        if other and val not in (0,) and exp:
            alt.append(_frame(other, val))       # the swapped-OID-table theory (8.2.0/8.3.0 mapping)
        return exp, alt, note
    if oid == "8.5.0":
        return ({1: _frame("ATR", 1), 2: _frame("ATR", 0)}.get(val)), alt, "1 on / 2 off"
    return None, alt, "no serial mapping known"


# ----------------------------------------------------------------------------- self test
def _selftest():
    import numpy as np
    from ad3_serial_sniffer import synth
    fails = []

    def check(name, cond):
        print("  %-60s %s" % (name, "ok" if cond else "FAIL"))
        if not cond:
            fails.append(name)

    msgs = [(7, 0.10, "^P003ST2"), (6, 0.13, "^D011,1,600,1200\r"),
            (7, 0.50, "^S005PSD30"), (6, 0.53, "^1\r"),
            (7, 0.90, "^S005RWD10"), (6, 0.93, "^0"),
            (7, 1.30, "^P003MAN"), (6, 1.33, "^D019AMETEK INTELLIPOWER\r\n"),
            (7, 1.80, "^S005PSD-1")]
    for inv, fs in ((True, 200e3), (False, 200e3), (True, 50e3), (False, 50e3)):
        x = synth(fs, 9600, inv, msgs)
        x = np.concatenate([x, np.full(int(0.3 * fs), x[-1], np.uint16)])
        chans = {"module>UPS": SerialChannel("module>UPS", 7, fs), "UPS>module": SerialChannel("UPS>module", 6, fs)}
        got, pos, rnd = [], 0, random.Random(1)
        while pos < len(x):
            n = rnd.randint(50, 9000)
            for nm, ch in chans.items():
                for f in ch.feed(x[pos:pos + n]):
                    got.append((round(float(f[0]), 2), nm, f[2], f[3]))
            pos += n
        got.sort()
        want = [(0.10, "module>UPS", "^P003ST2", "P"), (0.13, "UPS>module", "^D011,1,600,1200<CR>", "D"),
                (0.50, "module>UPS", "^S005PSD30", "S"), (0.53, "UPS>module", "^1<CR>", "1"),
                (0.90, "module>UPS", "^S005RWD10", "S"), (0.93, "UPS>module", "^0", "0"),
                (1.30, "module>UPS", "^P003MAN", "P"), (1.33, "UPS>module", "^D019AMETEK INTELLIPOWER<CR><LF>", "D"),
                (1.80, "module>UPS", "^S005PSD-1", "S")]
        check("stream decode, random chunks, %s, %.0f kHz (auto-locked)" % ("inverted" if inv else "normal", fs / 1e3), got == want)
        if got != want:
            for g in got:
                print("     got", g)
    rows = decode_reply("ST2", reply_data("^D011,1,600,1200<CR>"))
    check("ST2 input V 1200 -> upsInputVoltage 120", rows[3][2] == "3.3.1.3.1" and rows[3][4] == 120)
    rows = decode_reply("ST3", "1,600,1,2400,10,210,7")
    check("ST3 source 1 -> upsOutputSource 5 (battery)", rows[0][4] == 5)
    rows = decode_reply("ST1", "0,2,0,0,9000,100,1850,2,25")
    check("ST1 runtime 9000 s -> 150 min", rows[4][4] == 150)
    rows = decode_reply("ST5", "0,1,0,0,0,0,0,0,0,0,0,0")
    check("ST5 one alarm -> upsAlarmsPresent 1", rows[-1][4] == 1)
    check("MAN text", decode_reply("MAN", "AMETEK")[0][4] == "AMETEK")
    check("PSD 30 frame", expected_set_frames("8.2.0", 30)[0] == "^S005PSD30")
    check("PSD -1 frame length 5", expected_set_frames("8.2.0", -1)[0] == "^S005PSD-1")
    check("PSD 1000 -> no frame", expected_set_frames("8.2.0", 1000)[0] is None)
    check("8.2.0 swap alt = STD", expected_set_frames("8.2.0", 30)[1] == ["^S005STD30"])
    check("8.5.0 = 2 -> ATR0", expected_set_frames("8.5.0", 2)[0] == "^S004ATR0")
    check("match tolerance", values_match(120, 121) and not values_match(120, 125))
    check("alarm count exact", values_match(0, 1, "6.1.0") is False)
    check("read list has outSource and 8.2.0", any(o == "4.1.0" for _, o in all_read_oids())
          and any(o == "8.2.0" for _, o in all_read_oids()))
    print("\nFAILED: %s" % fails if fails else "\nALL PASS")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
