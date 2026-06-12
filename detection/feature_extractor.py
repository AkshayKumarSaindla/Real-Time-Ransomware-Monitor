import os
import time
from collections import deque


class FeatureExtractor:
    """Extract ransomware-behavior features from filesystem events in a rolling window."""

    def __init__(self, window_seconds: int = 30):
        self.window_seconds = window_seconds
        self._events = deque()  # (ts, event_type, file_path)

    def reset(self):
        self._events.clear()

    def push_event(self, event_type: str, file_path: str):
        now = time.time()
        self._events.append((now, event_type, file_path))
        self._prune()

    def _prune(self):
        cutoff = time.time() - self.window_seconds
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def extract_features_for_path(self, file_path: str) -> dict:
        self._prune()

        now = time.time()
        # Rolling metrics
        total = len(self._events)
        if total == 0:
            total = 1

        # Rapid file modifications: count modify/moved within window
        mod_events = [e for e in self._events if e[1] in ("modified", "created", "moved")]
        rapid_rate = len(mod_events) / max(1.0, self.window_seconds)

        # Bulk operations: high event count
        bulk_count = len(self._events)

        # Registry change heuristic: paths or filenames indicating registry exports
        lower = (file_path or "").lower()
        registry_flag = 1.0 if any(x in lower for x in ["regedit", "reg.exe", "reg\\", ".reg", "registry", "hkey", "export"]) else 0.0


        # Suspicious process execution heuristic: when a new executable is created in watched dir
        suspicious_process = 1.0 if lower.endswith((".exe", ".dll", ".bat", ".cmd", ".ps1")) else 0.0

        # Crypto indicator heuristic: scan file for crypto/key-related strings (best-effort)
        crypto_flag = self._scan_crypto_indicator(file_path)

        file_size = self._safe_file_size(file_path)

        ext = os.path.splitext(file_path or "")[1].lower().strip(".")
        extension_risk = self._extension_risk(ext)

        return {
            "rapid_modifications_rate": float(rapid_rate),
            "bulk_operations_count": float(bulk_count),
            "suspicious_process_flag": float(suspicious_process),
            "registry_change_flag": float(registry_flag),
            "crypto_api_indicator": float(crypto_flag),
            "file_size_bytes": float(file_size),
            "extension_risk": float(extension_risk),
        }

    def _safe_file_size(self, file_path: str) -> int:
        try:
            return os.path.getsize(file_path)
        except Exception:
            return 0

    def _extension_risk(self, ext: str) -> float:
        risky = {
            "encrypted": 1.0,
            "locked": 1.0,
            "crypt": 0.9,
            "wallet": 0.7,
            "key": 0.9,
            "aes": 0.8,
            "enc": 0.9,
            "dat": 0.5,
            "bak": 0.3,
            "tmp": 0.2,
        }
        return float(risky.get(ext, 0.1))

    def _scan_crypto_indicator(self, file_path: str) -> float:
        if not file_path:
            return 0.0
        try:
            # Read small prefix to avoid heavy IO
            with open(file_path, "rb") as f:
                data = f.read(8192)
            # ASCII-ish string scan
            text = data.decode("utf-8", errors="ignore").lower()
            indicators = [
                "cryptapi",
                "crypt",
                "crypto",
                "encrypt",
                "decrypt",
                "aes",
                "rsa",
                "chacha",
                "key",
                "privatekey",
                "publickey",
                "wallet",
                "ransom",
                "decryptor",
            ]

            hits = sum(1 for ind in indicators if ind in text)
            return 1.0 if hits >= 2 else 0.0
        except Exception:
            return 0.0

