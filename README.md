# Real-Time Ransomware Monitor (Python 3.8 + Tkinter)

A real-time ransomware-behavior monitor using **watchdog** and a **Random Forest** model. Includes:
- Tkinter dashboard (“Real-Time Ransomware Monitor”)
- Quarantine system (move suspicious files + restore/delete)
- CSV logging + PDF reports (reportlab)
- Real-time malware statistics chart (matplotlib)
- Local IP + public IP logging

## Windows 11
Tested to run on Windows 11 with Python 3.8.

## Setup
1. Create/activate Python 3.8 environment.
2. Install dependencies:

```bat
pip install -r requirements.txt
```

## Train model
Run once to generate:
- `models/ransomware_rf_model.pkl`
- `models/feature_scaler.pkl`

```bat
python training/train_model.py
```

## Run GUI
```bat
python main.py
```

## Notes
- This project uses **file system events** to approximate ransomware behavior.
- Some OS-level behaviors (true registry hooks, CryptoAPI tracing) require privileged instrumentation; this project implements safe, best-effort indicators from observable file and process-related signals.

## Folders
- `quarantine/` stores quarantined files
- `logs/` stores `detections.csv` and runtime logs
- `reports/` stores generated PDF reports
- `models/` stores trained ML artifacts

