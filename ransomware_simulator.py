"""SAFE educational ransomware behavior simulator.

This script is intentionally harmless:
- It ONLY creates/modifies/renames/deletes dummy files inside ./test_environment/
- It NEVER encrypts, damages, deletes, locks, or exfiltrates any real user data.

It generates behavioral events similar to ransomware so your detection dashboard can:
- detect rapid modifications
- detect bulk file operations
- detect suspicious extensions and crypto markers
- quarantine suspicious files
- trigger threat levels from LOW -> MEDIUM -> HIGH -> CRITICAL

Logs:
- logs/simulator_activity.csv

Run:
    python ransomware_simulator.py

Stop:
    Press Ctrl+C in the terminal.
"""

import csv
import os
import random
import shutil
import signal
import string
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional


PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TEST_ENV_DIR = os.path.join(PROJECT_DIR, "test_environment")
LOG_DIR = os.path.join(PROJECT_DIR, "logs")
LOG_CSV = os.path.join(LOG_DIR, "simulator_activity.csv")


def _ensure_dirs(test_env_dir: str) -> None:
    os.makedirs(test_env_dir, exist_ok=True)
    os.makedirs(LOG_DIR, exist_ok=True)


@dataclass
class SimulatorConfig:
    event_rate_per_sec: float = 25.0
    file_batch_size: int = 3
    file_dir_count: int = 4
    base_file_count: int = 60
    run_seconds: Optional[int] = None  # None = run until stopped

    # For dashboard tests: do not wipe the entire test_environment on stop.
    preserve_environment_on_stop: bool = True

    # Important: simulator must write to the same directory the watchdog monitors.
    test_env_dir: Optional[str] = None


class RansomwareSimulator:
    def __init__(self, config: SimulatorConfig):
        self.config = config
        self.running = False
        self._start_time = None

        self._dirs: List[str] = []
        self._known_files: List[str] = []

        self._ext_locked = [".locked", ".encrypted", ".crypt"]
        self._suspicious_process_names = [
            "cipher.exe",
            "decryptor.exe",
            "encryptor.exe",
            "ransomware_sim.exe",
            "dropper.exe",
            "cmd.exe",
            "powershell.exe",
            "regedit.exe",
            "reg.exe",
        ]

    def start_simulation(self):
        test_env_dir = self.config.test_env_dir or DEFAULT_TEST_ENV_DIR
        self._test_env_dir = test_env_dir

        _ensure_dirs(test_env_dir)

        self.running = True
        self._start_time = time.time()

        self._prepare_environment()
        self._init_csv_logger()
        self._log("simulation_start", "", "", "")

        try:
            while self.running:
                if self.config.run_seconds is not None and (time.time() - self._start_time) >= self.config.run_seconds:
                    break
                self._generate_burst()
                time.sleep(0.001)
        finally:
            self.stop_simulation()

    def stop_simulation(self):
        if not self.running:
            return
        self.running = False
        self._log("simulation_stop", "", "", "")

        # Preserve by default so monitoring still has activity to consume.
        if not self.config.preserve_environment_on_stop:
            self._cleanup_test_environment()

    def _prepare_environment(self) -> None:
        self._dirs = []
        test_env_dir = getattr(self, "_test_env_dir", None) or DEFAULT_TEST_ENV_DIR

        for i in range(self.config.file_dir_count):
            p = os.path.join(test_env_dir, f"workdir_{i}")
            os.makedirs(p, exist_ok=True)
            self._dirs.append(p)

        self._known_files = []
        for _ in range(self.config.base_file_count):
            d = random.choice(self._dirs)
            fp = os.path.join(d, self._random_filename(ext_bias_locked=random.random() < 0.25))
            self._write_dummy_file(fp)
            self._known_files.append(fp)

    def _generate_burst(self) -> None:
        batch = max(1, int(self.config.file_batch_size))

        # Rapid creates
        for _ in range(batch):
            d = random.choice(self._dirs)
            fp = os.path.join(d, self._random_filename(ext_bias_locked=random.random() < 0.35))
            self._write_dummy_file(fp)
            self._known_files.append(fp)
            self._log(
                "created",
                fp,
                self._pick_suspicious_process(),
                self._maybe_crypto_marker_text_for_log(),
            )

        # Renames: ransomware-like extensions to trigger high/critical
        rename_count = max(1, batch // 2)
        rename_targets = random.sample(self._known_files, min(rename_count, len(self._known_files)))
        for src in rename_targets:
            if not os.path.exists(src):
                continue
            base, _ = os.path.splitext(src)
            dst = base + random.choice(self._ext_locked)
            try:
                os.rename(src, dst)
                if src in self._known_files:
                    self._known_files.remove(src)
                self._known_files.append(dst)
                self._log(
                    "renamed",
                    dst,
                    self._pick_suspicious_process(),
                    "marker_encrypt_decrypt",
                )
            except Exception:
                pass

        # High modification activity
        mod_count = max(1, batch)
        for _ in range(mod_count):
            if not self._known_files:
                continue
            fp = random.choice(self._known_files)
            if not os.path.exists(fp):
                continue
            try:
                with open(fp, "ab") as f:
                    f.write(self._random_payload_bytes())
                self._log(
                    "modified",
                    fp,
                    self._pick_suspicious_process(),
                    "cryptapi:Encrypt;CryptoAPI;RSA_AES;KEY_STREAM",
                )
            except Exception:
                pass

        # Mass renames proxy: rename a few more in-place quickly
        extra_renames = max(0, batch // 3)
        for _ in range(extra_renames):
            if not self._known_files:
                break
            src = random.choice(self._known_files)
            if not os.path.exists(src):
                continue
            base, _ = os.path.splitext(src)
            dst = base + random.choice(self._ext_locked)
            if dst == src:
                continue
            try:
                os.rename(src, dst)
                if src in self._known_files:
                    self._known_files.remove(src)
                self._known_files.append(dst)
                self._log(
                    "renamed",
                    dst,
                    self._pick_suspicious_process(),
                    "bulk_rename_marker",
                )
            except Exception:
                pass

        # Deletions: delete some files safely to emit delete events
        del_count = max(1, batch // 4)
        del_targets = random.sample(self._known_files, min(del_count, len(self._known_files))) if self._known_files else []
        for fp in del_targets:
            if not os.path.exists(fp):
                continue
            try:
                os.remove(fp)
                if fp in self._known_files:
                    self._known_files.remove(fp)
                self._log("deleted", fp, self._pick_suspicious_process(), "delete_marker")
            except Exception:
                pass

        # Occasional registry-like marker file (still only a dummy file)
        if random.random() < 0.25:
            test_env_dir = getattr(self, "_test_env_dir", None) or DEFAULT_TEST_ENV_DIR
            reg_marker_path = os.path.join(test_env_dir, f"registry_export_{uuid.uuid4().hex}.reg")
            try:
                with open(reg_marker_path, "wb") as f:
                    f.write(
                        b"Windows Registry Editor Version 5.00\n"
                        b"[HKEY_CURRENT_USER\\Software\\Demo]\n"
                        b"\"Key\"=hex:01,02,03\n"
                    )
                self._known_files.append(reg_marker_path)
                self._log(
                    "registry_change",
                    reg_marker_path,
                    "regedit.exe",
                    "reg export hkey export",
                )
            except Exception:
                pass

        # Approximate event rate
        target_delay = 1.0 / max(1.0, float(self.config.event_rate_per_sec))
        time.sleep(target_delay)

    def _cleanup_test_environment(self) -> None:
        test_env_dir = getattr(self, "_test_env_dir", None) or DEFAULT_TEST_ENV_DIR
        try:
            if os.path.exists(test_env_dir):
                shutil.rmtree(test_env_dir)
        except Exception:
            pass

    def _init_csv_logger(self) -> None:
        os.makedirs(LOG_DIR, exist_ok=True)
        # Always overwrite header for fresh activity
        if os.path.exists(LOG_CSV):
            try:
                os.remove(LOG_CSV)
            except Exception:
                pass

        header = ["timestamp", "event_type", "file_path", "simulated_process", "payload_marker"]
        with open(LOG_CSV, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(header)

    def _log(self, event_type: str, file_path: str, simulated_process: str, payload_marker: str) -> None:
        try:
            with open(LOG_CSV, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(
                    [datetime.now().strftime("%Y-%m-%d %H:%M:%S"), event_type, file_path, simulated_process, payload_marker]
                )
        except Exception:
            pass

    def _random_filename(self, ext_bias_locked: bool = False) -> str:
        stem = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
        if ext_bias_locked:
            ext = random.choice(self._ext_locked)
        else:
            ext = random.choice([".txt", ".doc", ".jpg", ".png", ".pdf", ".xlsx"])
        return stem + ext

    def _write_dummy_file(self, path: str) -> None:
        try:
            with open(path, "wb") as f:
                f.write(self._random_payload_bytes())
        except Exception:
            pass

    def _random_payload_bytes(self) -> bytes:
        if random.random() < 0.65:
            text = "CryptoAPI CryptEncrypt Encrypt decrypt KEY KEYSTREAM AES RSA cryptapi"
        else:
            text = "benign payload demo data"
        junk = "".join(random.choices(string.ascii_letters + string.digits, k=200))
        return (text + "\n" + junk).encode("utf-8")

    def _maybe_crypto_marker_text_for_log(self) -> str:
        if random.random() < 0.6:
            return "cryptapi Encrypt CryptoAPI RSA_AES KEY"
        return "marker_normal"

    def _pick_suspicious_process(self) -> str:
        return random.choice(self._suspicious_process_names)


def _parse_args():
    import argparse

    p = argparse.ArgumentParser(description="SAFE ransomware behavior simulator")
    p.add_argument("--event-rate", type=float, default=35.0, help="Approximate events per second")
    p.add_argument("--batch-size", type=int, default=8, help="Files created per burst")
    p.add_argument("--dir-count", type=int, default=4, help="Number of subdirectories under test_environment")
    p.add_argument("--base-files", type=int, default=40, help="Initial seeded file count")
    p.add_argument("--run-seconds", type=int, default=4, help="Run time in seconds")
    p.add_argument("--wipe", action="store_true", help="If set, deletes test_environment on stop")
    return p.parse_args()


def main():
    args = _parse_args()
    cfg = SimulatorConfig(
        event_rate_per_sec=float(args.event_rate),
        file_batch_size=int(args.batch_size),
        file_dir_count=int(args.dir_count),
        base_file_count=int(args.base_files),
        run_seconds=int(args.run_seconds),
        preserve_environment_on_stop=not bool(args.wipe),
    )

    sim = RansomwareSimulator(cfg)

    def _handle_sig(_sig, _frame):
        sim.stop_simulation()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    sim.start_simulation()


if __name__ == "__main__":
    main()

