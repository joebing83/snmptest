"""
Passive sniffer for the SNMP module's serial port (P4 on PC02301), using an
Analog Discovery 3 and the WaveForms SDK (dwf.dll).

Bench wiring:
    DIO7 <- P4 pin 3  UPS_RX   the module's TRANSMIT line  (what the module sends)
    DIO6 <- P4 pin 4  UPS_TX   the UPS's transmit line     (silent if no UPS attached)
    GND  <- P4 pin 1

The link is RS-232 from a MAX3232 (3.3 V supply, so about +/-5 V).  Keep a series
resistor (10k or more) in each DIO lead: a DIO pin is not rated for the negative swing.
With that, the negative idle/mark level reads 0 and a positive level reads 1, so the
logic is inverted - which is what --polarity auto normally picks.

Protocol (SEC, from the DSP firmware's snmp.c):
    poll    module -> UPS   ^P + 3-digit length + 3-letter command         + CR
    set     module -> UPS   ^S + 3-digit length + command + parameters     + CR
    reply   UPS -> module   ^D + 3-digit length + data                     + CR
    ack     UPS -> module   ^1 applied   /   ^0 rejected                   + CR

Usage:
    python ad3_serial_sniffer.py --selftest
    python ad3_serial_sniffer.py --levels                 which DIO pins carry traffic
    python ad3_serial_sniffer.py --duration 60            plain capture
    python ad3_serial_sniffer.py --duration 120 --bind 192.168.8.154 \
        --set 8.2.0=30@20 --set 8.3.0=30@60
        capture while firing SNMP SETs at known offsets, so the command and the
        serial traffic share one clock.
"""
import argparse
import csv
import datetime
import os
import sys
import threading
import time
from ctypes import c_double, c_int, c_uint16, byref, cdll, create_string_buffer

import numpy as np

# WaveForms SDK location + library name differ per OS; dwf_compat handles Windows/Linux/macOS.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dwf_compat import add_sdk_path, load_dwf  # noqa: E402
add_sdk_path()

CHANNELS = {"module>UPS": 7, "UPS>module": 6}     # name -> DIO number


# ---------------------------------------------------------------- UART decoding
def decode_uart(bits, fs, baud, invert):
    """bits: 0/1 samples of one DIO pin.  Returns [(t_s, byte, stop_bit_ok)].
    8N1, LSB first.  invert=True means the line idles low on the DIO pin."""
    s = (1 - bits) if invert else bits            # normalised: idle 1, start bit 0
    s = s.astype(np.int8)
    bit_len = fs / baud
    out = []
    falls = np.flatnonzero((s[:-1] == 1) & (s[1:] == 0)) + 1
    next_ok = 0
    for i in falls:
        if i < next_ok:
            continue
        end = i + int(bit_len * 10)
        if end >= len(s):
            break
        mid = lambda k: int(i + bit_len * (k + 0.5))
        if s[mid(0)] != 0:                        # glitch, not a real start bit
            continue
        val = 0
        for b in range(8):
            val |= int(s[mid(1 + b)]) << b
        out.append((i / fs, val, s[mid(9)] == 1))
        next_ok = int(i + bit_len * 9.5)
    return out


def to_frames(chars, gap_s=0.05):
    """Group decoded bytes into text frames, split on CR/LF or an idle gap."""
    frames, cur, t0, last = [], [], None, None
    for t, b, ok in chars:
        if cur and (t - last) > gap_s:
            frames.append((t0, cur)); cur, t0 = [], None
        if t0 is None:
            t0 = t
        cur.append((b, ok)); last = t
        if b in (0x0D, 0x0A):
            frames.append((t0, cur)); cur, t0 = [], None
    if cur:
        frames.append((t0, cur))
    out = []
    for t, c in frames:
        txt = "".join(chr(b) if 32 <= b < 127
                      else ("<CR>" if b == 13 else "<LF>" if b == 10 else "<%02X>" % b)
                      for b, _ in c)
        if not all(ok for _, ok in c):
            txt += "  [FRAMING ERROR]"
        out.append((t, txt))
    return out


def process(samples, fs, dio, baud, invert, start_wall, stats=None):
    """invert: True / False, or None = auto per channel (keep the polarity that
    yields the most clean frames; a tie goes to inverted)."""
    rows = []
    for name, pin in dio.items():
        bits = ((samples >> pin) & 1).astype(np.int8)
        if stats is not None and len(bits):
            edges = int(np.count_nonzero(bits[1:] != bits[:-1]))
            stats[name] = (edges, float(bits.mean()))
        best = None
        for inv in ([invert] if invert is not None else [True, False]):
            frames = to_frames(decode_uart(bits, fs, baud, inv))
            clean = sum(1 for _, t in frames if "FRAMING" not in t)
            if best is None or clean > best[0]:
                best = (clean, inv, frames)
        for t, txt in best[2]:
            rows.append((t, name, txt))
    rows.sort()
    return [(start_wall + datetime.timedelta(seconds=t), t, n, txt) for t, n, txt in rows]


# ---------------------------------------------------------------- self test
def synth(fs, baud, invert, msgs):
    """msgs: [(dio_pin, start_s, text)] -> uint16 sample array."""
    total = max(st for _, st, _ in msgs) + 0.5
    n = int(total * fs)
    x = np.zeros(n, dtype=np.uint16)
    bl = fs / baud
    lines = {}
    for pin, st, text in msgs:
        line = lines.setdefault(pin, np.ones(n, dtype=np.int8))   # idle 1 normalised
        pos = st * fs
        for ch in text.encode():
            frame = [0] + [(ch >> b) & 1 for b in range(8)] + [1]
            for k, v in enumerate(frame):
                a, b = int(pos + k * bl), int(pos + (k + 1) * bl)
                line[a:b] = v
            pos += 10 * bl
    for pin, line in lines.items():
        raw = (1 - line) if invert else line
        x |= (raw.astype(np.uint16) << pin)
    return x


def selftest(a):
    fs = 1e6
    for inv in (True, False):
        msgs = [(7, 0.10, "^S005PSD30\r"), (6, 0.12, "^1\r"),
                (7, 0.50, "^S005STD30\r"), (6, 0.52, "^0\r")]
        x = synth(fs, a.baud, inv, msgs)
        rows = process(x, fs, CHANNELS, a.baud, inv, datetime.datetime(2026, 1, 1))
        got = [(n, t) for _, _, n, t in rows]
        want = [("module>UPS", "^S005PSD30<CR>"), ("UPS>module", "^1<CR>"),
                ("module>UPS", "^S005STD30<CR>"), ("UPS>module", "^0<CR>")]
        print("  invert=%-5s %s" % (inv, "OK" if got == want else "FAIL %s" % got))
        if got != want:
            return 1
    # auto polarity, one channel each way
    a1 = synth(fs, a.baud, True, [(7, 0.1, "^P003ST2\r")])
    a2 = synth(fs, a.baud, False, [(6, 0.12, "^D0011\r")])
    n = max(len(a1), len(a2))
    x = np.zeros(n, np.uint16)
    x[:len(a1)] |= a1
    x[:len(a2)] |= a2
    rows = process(x, fs, CHANNELS, a.baud, None, datetime.datetime(2026, 1, 1))
    got = [(nm, t) for _, _, nm, t in rows]
    ok = got == [("module>UPS", "^P003ST2<CR>"), ("UPS>module", "^D0011<CR>")]
    print("  mixed polarity auto  %s" % ("OK" if ok else "FAIL %s" % got))
    print("selftest", "passed" if ok else "FAILED")
    return 0 if ok else 1


# ---------------------------------------------------------------- SNMP sender
OID_BASE = "1.3.6.1.2.1.33.1."
OID_NAMES = {"8.1.0": "upsShutdownType", "8.2.0": "upsShutdownAfterDelay",
             "8.3.0": "upsStartupAfterDelay", "8.4.0": "upsRebootWithDuration",
             "8.5.0": "upsAutoRestart"}


def parse_set(spec):
    """'8.2.0=30@20' -> ('8.2.0', 30, 20.0)"""
    try:
        lhs, _, at = spec.partition("@")
        oid, _, val = lhs.partition("=")
        return oid.strip(), int(val), float(at) if at else 5.0
    except Exception:
        raise argparse.ArgumentTypeError("use OID=VALUE@SECONDS, e.g. 8.2.0=30@20")


def snmp_sender(a, sets, start_mono, marks, _unused=None):
    """Fire each SNMP SET at its offset from the start of the capture."""
    sys.path.insert(0, ".")
    from isr_snmp_psd import Snmp, ERR
    c = Snmp(a.host, 161, a.community, not a.v1, bind=a.bind)
    for oid, val, at in sorted(sets, key=lambda s: s[2]):
        wait = start_mono + at - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        full = oid if oid.startswith("1.") else OID_BASE + oid
        t0 = time.monotonic()
        try:
            es, ei, _ = c.set(full, val)
            res = "%s in %.0f ms" % (ERR.get(es, es), (time.monotonic() - t0) * 1000)
        except Exception as e:
            res = "send failed: %s" % e
        txt = "SNMP SET %s (%s) = %d -> %s" % (oid, OID_NAMES.get(oid, oid), val, res)
        marks.append((time.monotonic() - start_mono, txt))
        print("  >>> %s  %s" % (datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3], txt))


# ---------------------------------------------------------------- hardware
def open_ad3():
    dwf = load_dwf()
    h = c_int()
    dwf.FDwfDeviceOpen(c_int(-1), byref(h))
    if h.value == 0:
        e = create_string_buffer(512)
        dwf.FDwfGetLastErrorMsg(e)
        sys.exit("Could not open the AD3: %s\nClose WaveForms (only one program can hold it)."
                 % e.value.decode())
    return dwf, h


def capture(a, quiet=False):
    """Record all DIO pins for a.duration seconds.  Returns (samples, fs, start_wall, marks)."""
    from dwfconstants import acqmodeRecord, trigsrcNone
    dwf, h = open_ad3()
    dwf.FDwfDeviceAutoConfigureSet(h, c_int(0))
    base = c_double()
    dwf.FDwfDigitalInInternalClockInfo(h, byref(base))
    div = max(1, int(round(base.value / a.rate)))
    fs = base.value / div
    if not quiet:
        print("AD3 digital-in %.0f MHz / %d = %.0f kHz sampling (%.0f samples per bit at %d baud)"
              % (base.value / 1e6, div, fs / 1e3, fs / a.baud, a.baud))
    dwf.FDwfDigitalInAcquisitionModeSet(h, acqmodeRecord)
    dwf.FDwfDigitalInDividerSet(h, c_int(div))
    dwf.FDwfDigitalInSampleFormatSet(h, c_int(16))
    dwf.FDwfDigitalInTriggerPositionSet(h, c_int(0))
    dwf.FDwfDigitalInTriggerSourceSet(h, trigsrcNone)

    marks = []
    stop = threading.Event()
    start_wall = datetime.datetime.now()
    start_mono = time.monotonic()

    if getattr(a, "sets", None):
        threading.Thread(target=snmp_sender, args=(a, a.sets, start_mono, marks),
                         daemon=True).start()
    if getattr(a, "marks", False) and not quiet:
        def watch_enter():
            while not stop.is_set():
                line = sys.stdin.readline()
                if line == "":          # EOF - stdin is not interactive
                    return
                if stop.is_set():
                    return
                marks.append((time.monotonic() - start_mono, "(Enter pressed)"))
                print("  MARK at", datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3])
        threading.Thread(target=watch_enter, daemon=True).start()

    dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(1))
    if not quiet:
        print("Capturing %.0f s ..." % a.duration)
    chunks, lost, corrupt = [], False, False
    avail, cl, cc, sts = c_int(), c_int(), c_int(), c_int()
    t_end = time.monotonic() + a.duration
    while time.monotonic() < t_end:
        dwf.FDwfDigitalInStatus(h, c_int(1), byref(sts))
        dwf.FDwfDigitalInStatusRecord(h, byref(avail), byref(cl), byref(cc))
        lost |= bool(cl.value)
        corrupt |= bool(cc.value)
        n = avail.value
        if n == 0:
            time.sleep(0.005)
            continue
        buf = (c_uint16 * n)()
        dwf.FDwfDigitalInStatusData(h, byref(buf), c_int(2 * n))
        chunks.append(np.frombuffer(buf, dtype=np.uint16).copy())
    stop.set()
    dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(0))
    dwf.FDwfDeviceCloseAll()
    x = np.concatenate(chunks) if chunks else np.zeros(0, np.uint16)
    if not quiet:
        expect = a.duration * fs
        if lost or corrupt:
            print("*** WARNING: samples LOST/CORRUPTED - a missing frame proves nothing."
                  " Lower --rate and repeat. ***")
        elif len(x) < 0.98 * expect:
            print("*** WARNING: kept %.1f s of %.0f s (%.0f%%) - there are gaps. ***"
                  % (len(x) / fs, a.duration, 100.0 * len(x) / expect))
        else:
            print("capture complete: %.1f s, no gaps, no lost samples" % (len(x) / fs))
    return x, fs, start_wall, marks


def levels(a):
    """Short record on every DIO pin: which carry traffic, and their idle level."""
    save, a.duration = a.duration, a.scan
    x, fs, _, _ = capture(a, quiet=True)
    a.duration = save
    if len(x) == 0:
        print("No samples captured.")
        return
    print("\nDIO  edges   high%%  idle   note        (%.1f s at %.0f kHz)"
          % (len(x) / fs, fs / 1e3))
    named = {v: k for k, v in CHANNELS.items()}
    for pin in range(16):
        bits = (x >> pin) & 1
        edges = int(np.count_nonzero(bits[1:] != bits[:-1]))
        if not edges and pin not in named:
            continue
        note = named.get(pin, "")
        if pin in named and edges == 0:
            note += "   NO TRAFFIC"
        elif edges:
            note += "   traffic"
        print("%3d %7d  %5.1f  %-5s  %s"
              % (pin, edges, 100.0 * bits.mean(), "high" if bits.mean() > 0.5 else "low", note))
    print("\nIdle low = RS-232 on a DIO pin (expected).  Idle high = TTL polarity.")
    print("The module polls every ~12.7 s, so scan 30 s or more to catch one.")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--rate", type=float, default=200e3,
                    help="sample rate Hz (default 200k = ~21 samples/bit at 9600)")
    ap.add_argument("--module-tx-dio", type=int, default=7, help="DIO on P4 pin 3")
    ap.add_argument("--ups-tx-dio", type=int, default=6, help="DIO on P4 pin 4")
    ap.add_argument("--polarity", choices=["auto", "inverted", "normal"], default="auto")
    ap.add_argument("--marks", action="store_true",
                    help="allow Enter to drop a MARK (interactive terminals only)")
    ap.add_argument("--log", default=None)
    ap.add_argument("--save-raw", default=None)
    ap.add_argument("--set", dest="sets", action="append", type=parse_set, metavar="OID=VAL@SEC",
                    help="fire this SNMP SET during the capture, e.g. --set 8.2.0=30@20")
    ap.add_argument("--host", default="192.168.8.123")
    ap.add_argument("--community", default="test3")
    ap.add_argument("--v1", action="store_true", default=True)
    ap.add_argument("--bind", default=None, help="local source IP the module's community allows")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--levels", action="store_true")
    ap.add_argument("--scan", type=float, default=30, help="seconds for --levels")
    a = ap.parse_args()
    CHANNELS["module>UPS"] = a.module_tx_dio
    CHANNELS["UPS>module"] = a.ups_tx_dio
    if a.selftest:
        sys.exit(selftest(a))
    if a.levels:
        return levels(a)

    invert = {"auto": None, "inverted": True, "normal": False}[a.polarity]
    x, fs, start_wall, marks = capture(a)
    if a.save_raw:
        np.save(a.save_raw, x)
    stats = {}
    rows = process(x, fs, CHANNELS, a.baud, invert, start_wall, stats)
    for n, (edges, hi) in sorted(stats.items()):
        print("  %-11s %d edges, high %.1f %% of the time%s"
              % (n, edges, hi * 100, "   <-- NO SIGNAL" if edges == 0 else ""))
    for t, txt in marks:
        rows.append((start_wall + datetime.timedelta(seconds=t), t, "SNMP", txt))
    rows.sort(key=lambda r: r[1])
    log = a.log or "sniff_%s.csv" % start_wall.strftime("%Y%m%d_%H%M%S")
    with open(log, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["wall_time", "t_s", "direction", "frame"])
        print()
        for wall, t, name, txt in rows:
            w.writerow([wall.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "%.4f" % t, name, txt])
            print("%s  t+%8.3f  %-11s %s" % (wall.strftime("%H:%M:%S.%f")[:-3], t, name, txt))
    print("\n%d serial frames, log: %s"
          % (sum(1 for r in rows if r[2] != "SNMP"), log))


if __name__ == "__main__":
    main()
