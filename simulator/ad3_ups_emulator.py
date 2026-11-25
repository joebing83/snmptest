"""
Pretend to be the UPS so the SNMP module thinks a DSP is attached, using an
Analog Discovery 3.  Built for the case where the real UPS is NOT connected.

    DIO7 (input)  <- P4 pin 3  UPS_RX   the module's transmit line (we listen)
    DIO6 (output) -> P4 pin 4  UPS_TX   the UPS's transmit line  (we drive)
    GND           <- P4 pin 1

*** Only drive DIO6 while the real UPS is DISCONNECTED. ***
If the UPS is plugged in, its RS-232 driver and the AD3 output fight each other.

Levels: DIO6 drives 0 / 3.3 V straight into the module's MAX3232 receiver (R1IN).
That receiver inverts and switches near 1.2-1.5 V, so 0 V reads as mark/idle and
3.3 V reads as space.  The UART we transmit is therefore INVERTED: idle low,
start bit high - the same polarity the sniffer decodes with.

Protocol (SEC, from snmp.c in the DSP firmware):
    poll     module -> UPS    ^P + 3-digit length + 3-letter command        + CR
    set      module -> UPS    ^S + 3-digit length + command + params        + CR
    reply    UPS -> module    ^D + 3-digit length + data                    + CR
    set ack  UPS -> module    ^1 (applied) or ^0 (rejected)                 + CR

Usage:
    python ad3_ups_emulator.py --test-tx          verify the transmitter (no module needed)
    python ad3_ups_emulator.py --run 120          answer polls for 120 s, log everything
    python ad3_ups_emulator.py --run 180 --bind 192.168.8.154 --set 8.2.0=30@120
                                                  same, and fire an SNMP SET at t+120 s
    python ad3_ups_emulator.py --run 120 --silent listen only, never reply (control run)
"""
import argparse
import csv
import datetime
import os
import sys
import threading
import time
from ctypes import c_double, c_int, c_ubyte, c_uint16, byref, cdll, create_string_buffer

import numpy as np

# WaveForms SDK location + library name differ per OS; dwf_compat handles Windows/Linux/macOS.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dwf_compat import add_sdk_path, load_dwf  # noqa: E402
add_sdk_path()

sys.path.insert(0, ".")
from ad3_serial_sniffer import decode_uart, to_frames, parse_set, snmp_sender  # noqa: E402

RX_DIO = 7          # module TX  (we listen)
TX_DIO = 6          # UPS TX     (we drive)
BAUD = 9600
EOL = "\r"
ACK_EOL = "\r"      # terminator after the ^1 SET ack (--ack-eol)

# Canned UPS replies: the DATA part only, the ^Dnnn header is computed.
# Shaped to look like a healthy single-phase 120 V in / 120 V out unit on AC.
# Field layouts follow snmp.c (values are scaled x10 where the firmware does that).
REPLIES = {
    "ST1": ",1,600,1200,50,600",        # output: lines, freq x10, volts x10, load %, ...
    "ST2": ",1,600,1190",               # input:  lines, freq x10, volts x10
    "ST3": ",1,2740,0,100,250",         # battery: volts x10, current, charge %, temp
    "ST4": ",0,0,0,0,0,0,0,0",          # alarms / flags
    "ST5": ",3",                        # output source: 3 = normal (on AC)
    "ST6": ",0",
    "ST7": ",0",
    "MAN": "AMETEK INTELLIPOWER",
    "MOD": "FA11000",
    "VER": "RevE",
    "UID": "EMULATED",
    "NOM": ",1200,600,1200,600,3000,3000",
    "BTS": ",600",
    "ATR": ",0",
    "SDA": ",1",
    "PSD": "0",
    "STD": "0",
    "RWD": "0",
    "OTC": ",0",
    "OTD": ",0",
    "AP1": ",0",
    "AP2": ",0",
    "STR": ",0",
    "UBR": ",9600",
    "XD1": ",0",
}


def frame_reply(cmd):
    data = REPLIES.get(cmd)
    if data is None:
        return None
    return "^D%03d%s%s" % (len(data), data, EOL)


# ---------------------------------------------------------------- transmitter
def uart_bits(text, invert=True):
    """Physical bit list, 8N1, one entry per bit.  invert=True -> idle low."""
    bits = []
    for ch in text.encode():
        frame = [0] + [(ch >> b) & 1 for b in range(8)] + [1]   # normalised
        bits.extend((1 - v) if invert else v for v in frame)
    return bits


def tx_send(dwf, h, text, hz_sys, invert=True, idle_pad=4):
    """Transmit text on TX_DIO.  Blocks until the pattern is clocked out."""
    bits = uart_bits(text, invert) + [0 if invert else 1] * idle_pad
    n = len(bits)
    buf = (c_ubyte * ((n + 7) // 8))()
    for i, b in enumerate(bits):
        if b:
            buf[i // 8] |= 1 << (i % 8)             # LSB of byte 0 is the first bit
    dwf.FDwfDigitalOutReset(h)
    dwf.FDwfDigitalOutEnableSet(h, c_int(TX_DIO), c_int(1))
    dwf.FDwfDigitalOutTypeSet(h, c_int(TX_DIO), c_int(1))                   # Custom
    dwf.FDwfDigitalOutIdleSet(h, c_int(TX_DIO), c_int(1 if invert else 2))  # 1=Low 2=High
    dwf.FDwfDigitalOutDividerSet(h, c_int(TX_DIO), c_int(int(round(hz_sys / BAUD))))
    dwf.FDwfDigitalOutDataSet(h, c_int(TX_DIO), byref(buf), c_int(n))
    dwf.FDwfDigitalOutRepeatSet(h, c_int(1))
    dwf.FDwfDigitalOutRunSet(h, c_double(n / float(BAUD)))
    dwf.FDwfDigitalOutConfigure(h, c_int(1))
    time.sleep(n / float(BAUD) + 0.003)
    dwf.FDwfDigitalOutConfigure(h, c_int(0))


# ---------------------------------------------------------------- device
def open_ad3():
    dwf = load_dwf()
    h = c_int()
    dwf.FDwfDeviceOpen(c_int(-1), byref(h))
    if h.value == 0:
        e = create_string_buffer(512)
        dwf.FDwfGetLastErrorMsg(e)
        sys.exit("Could not open the AD3: %s\nClose WaveForms first." % e.value.decode())
    return dwf, h


def start_rx(dwf, h, rate):
    from dwfconstants import acqmodeRecord, trigsrcNone
    base = c_double()
    dwf.FDwfDigitalInInternalClockInfo(h, byref(base))
    div = max(1, int(round(base.value / rate)))
    fs = base.value / div
    dwf.FDwfDigitalInAcquisitionModeSet(h, acqmodeRecord)
    dwf.FDwfDigitalInDividerSet(h, c_int(div))
    dwf.FDwfDigitalInSampleFormatSet(h, c_int(16))
    dwf.FDwfDigitalInTriggerPositionSet(h, c_int(0))
    dwf.FDwfDigitalInTriggerSourceSet(h, trigsrcNone)
    dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(1))
    return fs


def drain_rx(dwf, h):
    avail, lost, corrupt, sts = c_int(), c_int(), c_int(), c_int()
    dwf.FDwfDigitalInStatus(h, c_int(1), byref(sts))
    dwf.FDwfDigitalInStatusRecord(h, byref(avail), byref(lost), byref(corrupt))
    n = avail.value
    if n == 0:
        return np.zeros(0, np.uint16), bool(lost.value or corrupt.value)
    buf = (c_uint16 * n)()
    dwf.FDwfDigitalInStatusData(h, byref(buf), c_int(2 * n))
    return np.frombuffer(buf, dtype=np.uint16).copy(), bool(lost.value or corrupt.value)


# ---------------------------------------------------------------- self test
def test_tx(a):
    """Drive DIO6 and read it back with the AD3's own logic analyser."""
    dwf, h = open_ad3()
    hz = c_double()
    dwf.FDwfDigitalOutInternalClockInfo(h, byref(hz))
    print("DigitalOut clock %.1f MHz, baud %d, divider %d"
          % (hz.value / 1e6, BAUD, round(hz.value / BAUD)))
    dwf.FDwfDeviceAutoConfigureSet(h, c_int(0))
    fs = start_rx(dwf, h, a.rate)
    chunks, lost_flag, stop = [], [False], threading.Event()

    def drainer():
        while not stop.is_set():
            c, l = drain_rx(dwf, h)
            if len(c):
                chunks.append(c)
            lost_flag[0] |= l
            time.sleep(0.005)
    th = threading.Thread(target=drainer, daemon=True)
    th.start()
    time.sleep(0.2)
    msg = frame_reply("ST2")
    print("Transmitting %r on DIO%d and reading it back at %.0f kHz ..."
          % (msg, TX_DIO, fs / 1e3))
    tx_send(dwf, h, msg, hz.value, invert=not a.normal)
    time.sleep(0.2)
    stop.set(); th.join(timeout=2)
    dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(0))
    dwf.FDwfDeviceCloseAll()
    x = np.concatenate(chunks) if chunks else np.zeros(0, np.uint16)
    if len(x) == 0:
        print("FAIL: no samples read back.")
        return 1
    bits = ((x >> TX_DIO) & 1).astype(np.int8)
    got = to_frames(decode_uart(bits, fs, BAUD, invert=not a.normal))
    want = msg.replace(chr(13), "<CR>")
    print("readback: %d samples, %d edges"
          % (len(x), int(np.count_nonzero(bits[1:] != bits[:-1]))))
    for _, t in got:
        print("  decoded: %s" % t)
    ok = any(t == want for _, t in got)
    print("sent    : %s" % want)
    print("TX self-test:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


# ---------------------------------------------------------------- live emulator
def parse_sec(chars):
    """Pull complete SEC frames out of a decoded character stream.

    The module does NOT terminate its frames with CR, so a frame is recognised by
    its own length field instead:  ^ + kind + 3-digit length + that many characters.
    chars is [(t_s, byte, stop_ok)].  Yields (frame_text, index_of_last_char).
    """
    s = "".join(chr(b) if 32 <= b < 127 else "\x00" for _, b, _ in chars)
    out, i = [], 0
    while True:
        k = s.find("^", i)
        if k < 0 or k + 5 > len(s):
            break
        lenfld = s[k + 2:k + 5]
        if not lenfld.isdigit():
            i = k + 1
            continue
        end = k + 5 + int(lenfld)
        if end > len(s):
            break                      # still arriving - leave it for the next pass
        out.append((s[k:end], end - 1))
        i = end
    return out


def handle(msg):
    """What the UPS would answer.  Returns (reply_or_None, note)."""
    if not msg.startswith("^"):
        return None, "not a SEC frame"
    kind, body = msg[1:2], msg[2:]
    if len(body) < 3 or not body[:3].isdigit():
        return None, "bad length field"
    cmd, params = body[3:6], body[6:]
    if kind == "P":
        r = frame_reply(cmd)
        return r, ("poll %s" % cmd) if r else ("poll %s - no canned reply" % cmd)
    if kind == "S":
        return "^1" + ACK_EOL, "*** SET %s %s ***" % (cmd, params)
    return None, "unknown frame type %r" % kind


def run(a):
    dwf, h = open_ad3()
    hz = c_double()
    dwf.FDwfDigitalOutInternalClockInfo(h, byref(hz))
    dwf.FDwfDeviceAutoConfigureSet(h, c_int(0))
    fs = start_rx(dwf, h, a.rate)
    invert = not a.normal
    print("UPS emulator: listen DIO%d, reply DIO%d, %d baud, %.0f kHz sampling%s"
          % (RX_DIO, TX_DIO, BAUD, fs / 1e3, "   [SILENT - will not reply]" if a.silent else ""))
    print("*** the real UPS must be disconnected ***\n")

    rows = []
    start_wall = datetime.datetime.now()
    start_mono = time.monotonic()
    marks = []
    if a.sets:
        threading.Thread(target=snmp_sender, args=(a, a.sets, start_mono, marks),
                         daemon=True).start()

    def log(direction, text):
        t = time.monotonic() - start_mono
        rows.append((t, direction, text))
        print("t+%8.3f  %-11s %s" % (t, direction, text))

    # A dedicated drainer thread keeps the AD3 record buffer empty.  The main loop
    # only decodes, so slow decoding can never cost us samples.
    pending = []
    plock = threading.Lock()
    stop = threading.Event()
    lost_flag = [False]

    def drainer():
        while not stop.is_set():
            c, l = drain_rx(dwf, h)
            lost_flag[0] |= l
            if len(c):
                with plock:
                    pending.append(c)
            time.sleep(0.002)
    threading.Thread(target=drainer, daemon=True).start()

    buf = np.zeros(0, np.uint16)
    bit_len = fs / BAUD
    tail = int(0.25 * fs)          # samples kept after the last complete frame
    n_poll = n_set = n_samp = 0
    t_end = time.monotonic() + a.run
    next_beat = time.monotonic() + 15
    while time.monotonic() < t_end:
        with plock:
            got, pending[:] = list(pending), []
        if not got:
            time.sleep(0.003)
            if time.monotonic() > next_beat:
                next_beat += 15
                print("    ... %.0f s, %d polls, %.1f Ms sampled"
                      % (time.monotonic() - start_mono, n_poll, n_samp / 1e6))
            continue
        n_samp += sum(len(c) for c in got)
        buf = np.concatenate([buf] + got) if len(buf) else np.concatenate(got)
        bits = ((buf >> RX_DIO) & 1).astype(np.int8)
        chars = decode_uart(bits, fs, BAUD, invert)
        cut = 0
        for msg, end_char in parse_sec(chars):
            cut = max(cut, int(chars[end_char][0] * fs) + int(12 * bit_len))
            log("module>UPS", msg)
            reply, note = handle(msg)
            if msg.startswith("^P"):
                n_poll += 1
            elif msg.startswith("^S"):
                n_set += 1
            if reply and not a.silent:
                tx_send(dwf, h, reply, hz.value, invert)
                log("UPS>module", reply.replace(chr(13), "<CR>") + "   (" + note + ")")
            else:
                log("note", note + ("  [silent mode, not sent]" if a.silent and reply else ""))
        if cut:
            buf = buf[cut:]
        elif len(buf) > int(1.0 * fs):        # nothing decodable, keep only the tail
            buf = buf[-tail:]
    stop.set()
    time.sleep(0.05)
    any_lost = lost_flag[0]
    dwf.FDwfDigitalInConfigure(h, c_int(0), c_int(0))
    dwf.FDwfDeviceCloseAll()
    print("\n%.1f M samples seen (%.0f kHz nominal)" % (n_samp / 1e6, fs / 1e3))

    for t, txt in marks:
        rows.append((t, "SNMP", txt))
    rows.sort(key=lambda r: r[0])
    log_name = a.log or "emu_%s.csv" % start_wall.strftime("%Y%m%d_%H%M%S")
    with open(log_name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["wall_time", "t_s", "direction", "frame"])
        for t, d, txt in rows:
            w.writerow([(start_wall + datetime.timedelta(seconds=t)).strftime(
                "%Y-%m-%d %H:%M:%S.%f")[:-3], "%.4f" % t, d, txt])
    print("\n%d polls answered, %d SETs seen from the module." % (n_poll, n_set))
    if any_lost:
        print("*** samples were lost - a missing frame is not proof of absence ***")
    print("log: %s" % log_name)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test-tx", action="store_true")
    ap.add_argument("--run", type=float, default=0, help="run the emulator for N seconds")
    ap.add_argument("--rate", type=float, default=200e3)
    ap.add_argument("--normal", action="store_true", help="TTL polarity instead of inverted")
    ap.add_argument("--silent", action="store_true", help="listen only, never reply")
    ap.add_argument("--log", default=None)
    ap.add_argument("--set", dest="sets", action="append", type=parse_set, metavar="OID=VAL@SEC")
    ap.add_argument("--host", default="192.168.8.123")
    ap.add_argument("--community", default="test3")
    ap.add_argument("--v1", action="store_true", default=True)
    ap.add_argument("--bind", default=None)
    ap.add_argument("--ack-eol", choices=["cr", "none", "crlf", "lf"], default="cr",
                    help="terminator after the ^1 SET ack (default cr)")
    a = ap.parse_args()
    global ACK_EOL
    ACK_EOL = {"cr": "\r", "none": "", "crlf": "\r\n", "lf": "\n"}[a.ack_eol]
    if a.test_tx:
        sys.exit(test_tx(a))
    if a.run:
        return run(a)
    ap.error("use --test-tx or --run SECONDS")


if __name__ == "__main__":
    main()
