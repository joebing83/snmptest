# ISR301 SNMP function test (iSite PRO agent 1.10.28062)

Tests every OID, control function and trap the iSite PRO agent 1.10.28062 supports, one test per function.
Python 3.7+ standard library only: nothing to install.

## On the Pi

```bash
git clone https://github.com/joebing83/snmptest.git      # first time
cd snmptest && git pull                                   # later: get updates
sh function_test/run.sh
```

The first run asks for the module IP address and community and saves them in
`function_test/monitor_settings.json` (not in git, so `git pull` never overwrites it). It works out the Pi's own
address and shows the menu:

| Choice | Runs | Effect on the UPS |
|---|---|---|
| 1 | Read-only: every OID (G), tree walks (K), PPC vs RFC cross-checks (X), access checks (A) | none |
| 2 | 1 + text writes, restored afterwards (W) + guided trap steps (T) | none; you pull and restore AC when it asks |
| 3 | 2 + control functions (C) | **output goes off and on: dummy load only, on AC** |
| 4 | Offline self-test against a built-in fake module | none (no UPS needed) |
| 5 | Change the module address / community | - |

Shortcuts: `sh function_test/run.sh 1`, or add test-script options after the number, for example
`sh function_test/run.sh 3 --only C-2,C-3 --psd-watch 300`.

## Before choices 2 and 3, on the module web page

* **SNMP community**: the manager / source address must be the Pi's IP (the run prints it). The module ignores
  requests from any other address, so choice 1 shows "No SNMP answer" until this is set.
* **Trap receiver**: the Pi's IP, port 162, same community.
* Stop `trap_monitor.py` if it is running: both use UDP 162. The launcher uses sudo for port 162 unless you ran
  `sh setup.sh --lowport` once.

## Results

Each run writes `function_test/function_test_logs/run_<date>_<time>/`:
`report.md` (read this), `results.csv`, `control_watch.csv` (status during C tests), `traps.csv`.

Result words: PASS, FAIL, PARTIAL (SNMP accepted it but the UPS did not act), KNOWN (an open defect already
logged from the bench), WARN, INFO, SKIP. The run exits with code 1 only for FAIL.

To send results back: copy the run folder off the Pi, e.g. from the PC
`scp -r pi@<Pi IP>:snmptest/function_test/function_test_logs/run_<date>_<time> .`

## Files

| File | |
|---|---|
| `run.sh` | launcher (settings, menu, sudo for port 162) |
| `isr_snmp_function_test.py` | the test; `python3 isr_snmp_function_test.py --help` for every option |
| `isitepro_oid_catalog.py` | the supported OIDs, controls and traps the test checks against |
| `isr_snmp_psd.py` | SNMP encoding helpers |
