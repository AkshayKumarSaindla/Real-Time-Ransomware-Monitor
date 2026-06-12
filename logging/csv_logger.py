import csv
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


class CSVDetectionLogger:
    """Thread-safe CSV logging for detections and monitoring events."""

    def __init__(self, csv_path: str):
        self.csv_path = csv_path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(csv_path), exist_ok=True)
        self._ensure_header()

    def _ensure_header(self):
        if os.path.exists(self.csv_path) and os.path.getsize(self.csv_path) > 0:
            return

        header = [
            "timestamp",
            "event_type",
            "file_path",
            "md5",
            "prediction",
            "score",
            "features_summary",
            "threat_level",
            "extra_json",
        ]
        with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(header)

    def log_event(
        self,
        event_type: str,
        file_path: str,
        md5: str,
        prediction: str,
        score: str,
        features_summary: str,
        threat_level: str,
        extra: Optional[Dict[str, Any]] = None,
    ):
        row = [
            time.strftime("%Y-%m-%d %H:%M:%S"),
            event_type,
            file_path,
            md5,
            prediction,
            score,
            features_summary,
            threat_level,
            "" if not extra else __import__("json").dumps(extra, ensure_ascii=False),
        ]

        with self._lock:
            with open(self.csv_path, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(row)

