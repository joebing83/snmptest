# snmptest - SNMP tools for the iSite PRO module

**New: SNMP function test** (every OID, control and trap of agent 1.10.28062):
`sh function_test/run.sh` - see [function_test/README.md](function_test/README.md).

## SNMP trap monitor

`trap_monitor.py` is a single file, Python 3.7+, **no dependencies**. It prints every SNMP v1/v2c trap
it receives (decoded with RFC 1628 UPS-MIB names), logs to CSV, and optionally polls the module.

## On the Pi

```bash
sudo apt install -y git                     # only if git is missing
git clone https://github.com/joebing83/snmptest.git
cd snmptest
sh setup.sh                                 # installs Python 3 if missing, runs the self-test (PASS)
sudo python3 trap_monitor.py                # UDP 162 needs root
```

`setup.sh` is the only setup step: the monitor uses the Python standard library only, so there is
nothing to `pip install`. Run `sh setup.sh --lowport` instead if you want to run without sudo.

No root: `python3 trap_monitor.py --port 1162`, then set the module's trap receiver port to 1162.
Or allow python to bind low ports once: `sudo setcap cap_net_bind_service=+ep "$(readlink -f "$(command -v python3)")"`.

The start-up banner prints the Pi's IP. **Set the module's trap receiver (web page: Network Advanced >
SNMP > Trap Receivers) to that IP, port 162, community `test3`.** The Pi is not the old bench PC
(192.168.8.154), so the receiver address must be changed (or give the Pi that address).

### Options
| Option | Meaning |
|---|---|
| `--port 162` | trap port |
| `--community test3` | expected community; a mismatch is flagged on the line (traps still shown) |
| `--poll 192.168.8.123` | also read the UPS OIDs; prints a `STATE` line on change and after every trap. The module's SNMP access list must allow the Pi's IP. |
| `--marker-port 9999` | UDP port where the bench PC sends scenario markers (0 = off) |
| `--send-test HOST` | send two sample traps to another running monitor |
| `--no-color` | plain output |

With `--poll`, a `POLL` line shows when the module's own `snmpOutTraps` counter rises, and the exit
summary compares traps sent by the module with traps received here. That separates "module never sent it"
from "sent but never arrived" (receiver IP, firewall, wrong port).

### Console example
```
16:59:18.661  ACTION ACTION: Utility FAIL -> on battery
16:59:18.863  TRAP   192.168.8.123  upsTrapOnBattery  v1 community=test3  (+0.2 s after: Utility FAIL -> on battery)
                    upsSecondsOnBattery (s) = 0
16:59:19.100  STATE  battery=2 (normal)  out source=5 (battery)  in V=0 ...
                    active alarms: alarm: OnBattery (2), alarm: InputBad (6)
```

## Bench setup
* The Analog Discovery 3 emulates the UPS serial link on the bench PC (`run_trap_test.py` there, not in this repo).
  Start the Pi monitor first, then on the PC: `python run_trap_test.py --pi <Pi IP>`.
  The PC sends each scenario step to the Pi marker port, so the Pi console shows step and trap together.
* Logs go to `logs/traps_YYYYmmdd_HHMMSS.csv` (git-ignored).

---

# UPS simulator (`simulator/`)

`ups_sim_app.py` emulates the UPS on the module's **serial** port using an Analog Discovery 3, so the
module believes a healthy UPS is attached. You then click a scenario button (utility fail, battery low,
overload, fan fail ...) and watch which SNMP traps the module raises. No SNMP is sent from the PC/Pi.

Only run the AD3 modes with the **real UPS disconnected** from the module's serial port.

## Install on a Raspberry Pi

```bash
git clone https://github.com/joebing83/snmptest.git
cd snmptest/simulator
./setup_pi.sh                 # apt installs python3-tk + python3-numpy, then self-tests
python3 ups_sim_app.py        # Mode "AD3 serial" -> Start -> Scenarios tab
```

`setup_pi.sh --no-ad3` skips the WaveForms SDK if you only want virtual mode.

### WaveForms SDK
The AD3 modes need Digilent's SDK, which has no apt repo, so the script cannot fetch it. Download the
`arm64` builds of **both** `digilent.adept.runtime` and `digilent.waveforms` from
<https://digilent.com/reference/software/waveforms/waveforms-3/start>, drop the `.deb` files next to
`setup_pi.sh`, and re-run it. 64-bit Raspberry Pi OS is the safe choice: Digilent ships arm64, not armhf.

### Headless Pi
The GUI needs a desktop (run it on the Pi's screen, over VNC, or `ssh -X`). With no display, use the
scripted outage instead, which needs no GUI:

```bash
python3 serial_battery_trap.py                 # healthy 30 s, outage, battery low, restore
python3 serial_battery_trap.py --pi <Pi IP>    # also send step markers to trap_monitor
```

## Files
| File | Role |
|---|---|
| `ups_sim_app.py` | the GUI: scenarios, live state, serial log, trap listener |
| `ups_model.py` | UPS/DSP model and the SEC serial protocol (no GUI, no hardware) |
| `serial_battery_trap.py` | headless discharge scenario |
| `ad3_ups_emulator.py`, `ad3_serial_sniffer.py` | AD3 UART transmit/receive |
| `sniff_core.py` | frame decoding and the OID map |
| `isr_snmp_psd.py`, `isr_snmp_monitor.py` | SNMP client and trap decoding |
| `dwf_compat.py` | finds the WaveForms library on Windows, Linux and macOS |

## Self-tests (no hardware)
```bash
python3 ups_model.py          # protocol/model self-test -> ALL PASS
python3 dwf_compat.py         # reports whether the AD3 SDK was found
python3 ups_sim_app.py --smoke
```
