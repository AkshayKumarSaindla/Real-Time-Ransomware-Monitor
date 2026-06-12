import queue
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Callable, Optional

from detection.feature_extractor import FeatureExtractor
from detection.model import RansomwareDetector
from detection.quarantine_path import QuarantinePathManager
from monitor.detection_threshold import ThreatThresholds
from monitor.watchdog_handler import FileEvent, WatchdogEventHandler


@dataclass
class ThreatResult:
    threat_score: int
    threat_level: str


def _classify_threat(threat_score: int) -> str:
    s = int(max(0, min(100, threat_score)))
    if s <= 20:
        return "LOW"
    if s <= 50:
        return "MEDIUM"
    if s <= 80:
        return "HIGH"
    return "CRITICAL"


class FileBehaviorMonitor:
    """Watchdog-driven real-time monitoring + detection.

    Pushes:
    - raw_event updates (created/modified/deleted/renamed)
    - detection updates (ML + computed threat)
    - debug/error updates for GUI + terminal
    """

    def __init__(
        self,
        watch_dir: str,
        extractor: FeatureExtractor,
        detector: RansomwareDetector,
        quarantine_dir: str,
        logger,
        on_update: Callable[[dict], None],
    ):
        self.watch_dir = watch_dir
        self.extractor = extractor
        self.detector = detector
        self.quarantine_dir = quarantine_dir
        self.logger = logger
        self.on_update = on_update

        self._event_queue: queue.Queue = queue.Queue()
        self.observers = []  # one Observer per drive
        self._handler = WatchdogEventHandler(self._event_queue)

        self._worker_thread = None
        self._stop_event = threading.Event()

        self._quarantine_manager = QuarantinePathManager(quarantine_dir)
        self._thresholds = ThreatThresholds()

        self._recent_event_times = []
        self._recent_events_lock = threading.Lock()

    def start(self, drives: Optional[list[str]] = None):
        """Start observers.

        drives: list of root paths like ["C:\\", "D:\\"].
        If None, fall back to self.watch_dir for backward compatibility.
        """
        from watchdog.observers import Observer

        self._stop_event.clear()
        self.observers = []

        if not drives:
            drives = [self.watch_dir]

        for drive in drives:
            obs = Observer()
            try:
                # Add debugging message per drive
                self._safe_gui_update({"type": "debug", "message": f"Monitoring Drive: {drive}"})
                obs.schedule(self._handler, drive, recursive=True)
                obs.start()
                self.observers.append(obs)
                self._safe_gui_update({"type": "debug", "message": "Observer Started Successfully"})
            except PermissionError as e:
                self._safe_gui_update({"type": "error", "message": f"PermissionError scheduling: {drive}", "trace": str(e)})
                try:
                    obs.stop()
                    obs.join(timeout=1)
                except Exception:
                    pass
            except Exception as e:
                self._safe_gui_update({"type": "error", "message": f"Failed to start observer for: {drive}", "trace": str(e)})
                try:
                    obs.stop()
                    obs.join(timeout=1)
                except Exception:
                    pass

        self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker_thread.start()

    def stop(self):
        self._stop_event.set()
        for obs in list(self.observers):
            try:
                obs.stop()
                obs.join(timeout=3)
            except Exception:
                pass
        self.observers = []
        self._safe_gui_update({"type": "debug", "message": "Observer Stopped Successfully"})

    def _safe_gui_update(self, update: dict):
        try:
            self.on_update(update)
        except Exception:
            pass

    def _worker_loop(self):
        while not self._stop_event.is_set():
            try:
                ev: FileEvent = self._event_queue.get(timeout=0.35)
            except queue.Empty:
                continue

            try:
                self._process_event(ev)
            except Exception:
                err = traceback.format_exc()
                self._safe_gui_update({"type": "error", "message": "Worker error", "trace": err})
                try:
                    print(err)
                except Exception:
                    pass

    def _process_event(self, ev: FileEvent):
        # Raw event -> GUI log + counters
        file_for_log = ev.dest_path if ev.dest_path else ev.src_path
        self._safe_gui_update(
            {
                "type": "raw_event",
                "event_type": ev.event_type,
                "file_path": file_for_log,
            }
        )

        # Required debug messages
        if ev.event_type == "created":
            self._safe_gui_update({"type": "debug", "message": "File Created"})
        elif ev.event_type == "modified":
            self._safe_gui_update({"type": "debug", "message": "File Modified"})
        elif ev.event_type == "deleted":
            self._safe_gui_update({"type": "debug", "message": "File Deleted"})
        elif ev.event_type == "renamed":
            self._safe_gui_update({"type": "debug", "message": "File Renamed"})

        target_path = ev.src_path
        if ev.event_type == "renamed" and ev.dest_path:
            target_path = ev.dest_path

        if not target_path:
            return

        now = time.time()
        with self._recent_events_lock:
            self._recent_event_times.append(now)
            cutoff = now - 10.0
            self._recent_event_times = [t for t in self._recent_event_times if t >= cutoff]

        self.extractor.push_event(event_type=ev.event_type, file_path=target_path)

        # Features + prediction
        try:
            features = self.extractor.extract_features_for_path(target_path)
        except Exception:
            features = {}

        try:
            pred = self.detector.predict(features)
        except Exception as e:
            self._safe_gui_update({"type": "error", "message": f"Prediction failed: {e}", "trace": traceback.format_exc()})
            pred = {"prediction": "benign", "score": "", "is_malicious": False}

        is_malicious = bool(pred.get("is_malicious", False))
        ml_score = pred.get("score", "")
        ml_score_f = float(ml_score) if ml_score not in (None, "") else 0.0

        threat = self._compute_threat(features=features, is_malicious=is_malicious, ml_score=ml_score_f)

        action_taken = "none"
        quarantined_path = ""
        if threat.threat_level == "CRITICAL":
            action_taken = "quarantined"
            try:
                rec = self._quarantine_manager.quarantine(target_path)
                quarantined_path = rec.quarantined_path if rec else ""
            except Exception as e:
                self._safe_gui_update({"type": "error", "message": f"Quarantine failed: {e}", "trace": traceback.format_exc()})
                quarantined_path = ""

            if quarantined_path:
                self._safe_gui_update({"type": "quarantine", "file_path": quarantined_path, "threat_score": threat.threat_score, "threat_level": threat.threat_level})

        update = {
            "type": "detection",
            "event_type": ev.event_type,
            "file_path": target_path,
            "prediction": pred.get("prediction"),
            "threat_score": threat.threat_score,
            "threat_level": threat.threat_level,
            "ml_score": pred.get("score", ""),
            "action_taken": action_taken,
        }

        self.logger.log_event(
            event_type="detection",
            file_path=target_path,
            md5="",
            prediction=pred.get("prediction"),
            score=str(pred.get("score", "")),
            features_summary=str(list(features.keys())[:3]),
            threat_level=threat.threat_level,
            extra={"event_type": ev.event_type, "action_taken": action_taken},
        )

        self._safe_gui_update(update)

    def _compute_threat(self, features: dict, is_malicious: bool, ml_score: float) -> ThreatResult:
        # Normalize indicators into 0-1 and combine to 0-100
        with self._recent_events_lock:
            event_rate = len(self._recent_event_times) / 10.0  # events/sec over last ~10s

        rapid = float(features.get("rapid_modifications_rate", 0.0))
        bulk = float(features.get("bulk_operations_count", 0.0))
        crypto_flag = float(features.get("crypto_api_indicator", 0.0))
        ext_risk = float(features.get("extension_risk", 0.0))
        suspicious_proc_flag = float(features.get("suspicious_process_flag", 0.0))
        registry_flag = float(features.get("registry_change_flag", 0.0))

        rapid_n = min(1.0, rapid / max(0.0001, float(self._thresholds.rapid_modifications_rate)))
        bulk_n = min(1.0, bulk / max(1.0, float(self._thresholds.bulk_operations_count)))
        crypto_n = min(1.0, crypto_flag / max(0.0001, float(self._thresholds.crypto_api_indicator)))
        ext_n = min(1.0, ext_risk / max(0.0001, float(self._thresholds.extension_risk)))

        suspicious_n = 1.0 if suspicious_proc_flag >= 0.5 else 0.0
        registry_n = 1.0 if registry_flag >= 0.5 else 0.0

        event_rate_n = min(1.0, max(0.0, (event_rate - 0.2) / (2.0 - 0.2)))
        ml_n = 1.0 if is_malicious else 0.0

        score = 0.0
        score += 22.0 * rapid_n
        score += 22.0 * bulk_n
        score += 18.0 * crypto_n
        score += 18.0 * ext_n
        score += 10.0 * event_rate_n
        score += 5.0 * (0.5 * suspicious_n + 0.5 * registry_n)
        score += 5.0 * ml_n

        threat_score = int(max(0, min(100, round(score))))
        return ThreatResult(threat_score=threat_score, threat_level=_classify_threat(threat_score))

