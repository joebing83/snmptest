# snmptest - SNMP trap monitor for the iSite PRO module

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
