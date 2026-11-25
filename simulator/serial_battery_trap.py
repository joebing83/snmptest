"""Serial-only trap trigger: the AD3 emulates the UPS on the module's serial port (DIO6/DIO7), runs healthy
long enough for the module to sync, then simulates a utility failure (UPS on battery, discharging) so the
module should raise SNMP traps to whatever trap receiver is configured on its web page (e.g. the Pi).
No SNMP is used from this PC.

    python serial_battery_trap.py                  settle 30 s, outage, battery LOW at +45 s, restore at +90 s
    python serial_battery_trap.py --settle 30 --low 45 --restore 90
    python serial_battery_trap.py --pi 10.x.x.x    also send ACTION markers to the Pi monitor (UDP 9999)

Only run with the REAL UPS disconnected from the module's serial port (the AD3 drives the line).
"""
import argparse
import os
import socket
import sys
import time
import tkinter as tk

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ups_sim_app as A  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--settle", type=float, default=30.0, help="healthy seconds before the outage")
    ap.add_argument("--low", type=float, default=45.0, help="seconds after outage to force battery LOW (0=skip)")
    ap.add_argument("--restore", type=float, default=90.0, help="seconds after outage to restore utility")
    ap.add_argument("--pi", default="", help="Pi IP to receive ACTION markers")
    ap.add_argument("--marker-port", type=int, default=9999)
    a = ap.parse_args()

    root = tk.Tk()
    root.withdraw()
    app = A.App(root, echo=True)
    app.mode_v.set("AD3 serial")
    app.mode_changed()
    app.read_cfg()
    app.cfg["answer"] = True
    if a.pi:
        msock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        orig = app.log

        def fwd(kind, text, err=False, t_mono=None):
            orig(kind, text, err, t_mono)
            if kind in ("sim", "set"):
                try:
                    msock.sendto(text.encode("utf-8", "replace"), (a.pi, a.marker_port))
                except OSError:
                    pass
        app.log = fwd

    app.toggle_backend()            # start AD3 emulation (no trap listener, no SNMP)
    t_out = a.settle
    print("Healthy for %.0f s, then utility FAIL at +%.0f s" % (a.settle, t_out), flush=True)
    root.after(int(t_out * 1000), lambda: (print(">>> UTILITY FAIL now: %s" % time.strftime("%H:%M:%S"), flush=True),
                                           app.act("Utility FAIL -> on battery", ac_ok=False)))
    if a.low > 0:
        root.after(int((t_out + a.low) * 1000), lambda: (print(">>> BATTERY LOW now: %s" % time.strftime("%H:%M:%S"), flush=True),
                                                         app.act("Battery LOW (soc 10%)", soc=10.0)))
    root.after(int((t_out + a.restore) * 1000), lambda: (print(">>> UTILITY RESTORED now: %s" % time.strftime("%H:%M:%S"), flush=True),
                                                         app.act("Utility RESTORED", ac_ok=True, soc=100.0)))

    def finish():
        app.reset_all()
        print("done; log:", app.csv_path, flush=True)
        app.close()
        root.quit()
    root.after(int((t_out + a.restore + 15) * 1000), finish)
    root.mainloop()


if __name__ == "__main__":
    main()
