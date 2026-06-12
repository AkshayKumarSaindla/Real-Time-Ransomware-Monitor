# TODO - Real-Time Ransomware Monitor (Fix Monitoring)

## 1. Root cause analysis
- [ ] Identify why GUI not showing events (GUI log only after ML prediction; exceptions are swallowed; raw events not forwarded to GUI).


## 2. Watchdog monitoring reliability
- [ ] Add import guard for watchdog not installed (pip instructions).
- [ ] Ensure observer.schedule() + observer.start() called and verified.
- [ ] Ensure all events (created/modified/deleted/moved/renamed) are emitted to GUI log.
- [ ] Add debug messages: Observer Started Successfully, Monitoring Folder, File Created/Modified/Deleted/Renamed.

## 3. Threat scoring engine (0-100) and classification
- [ ] Compute Threat Score from indicators: rapid modifications, bulk ops, renames, suspicious extensions, event rate, suspicious process names, unknown executable activity.
- [ ] Classify threat levels: LOW (0-20), MEDIUM (21-50), HIGH (51-80), CRITICAL (81-100).

## 4. Dashboard updates
- [ ] Monitoring status label: green/active, red/stopped.
- [ ] Live counters: Files Scanned, Safe Files, Suspicious Files, Quarantined Files.
- [ ] Threat Level + Threat Score live.
- [ ] Detection logs displayed.

## 5. Detection actions
- [ ] On HIGH: show warning popup + log event.
- [ ] On CRITICAL: move suspicious files to quarantine, create incident log, block further processing.

## 6. Quarantine system
- [ ] Ensure quarantine/ dir exists and stores quarantined files with metadata (reason/score/timestamp).

## 7. Generate Test Activity button
- [ ] Add button that safely creates/updates/renames/deletes files inside test_environment.
- [ ] Ensure activity triggers MEDIUM->HIGH->CRITICAL threat levels.
- [ ] Must not delete entire test_environment automatically.

## 8. Logging + PDF reporting
- [ ] Write logs/detection_log.csv with required fields.
- [ ] Extend/ensure PDF export uses ransomware_report.pdf path.

## 9. Windows 11 compatibility
- [ ] Validate watchdog recursive monitoring and file permissions.

## 10. Deliverables
- [ ] Provide corrected complete code for: main.py, monitoring.py, gui/dashboard.py, monitor/watchdog_monitor.py, monitor/watchdog_handler.py, ransomware_simulator.py (and any other affected).

