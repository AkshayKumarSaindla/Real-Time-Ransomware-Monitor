import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox

from detection.feature_extractor import FeatureExtractor
from detection.model import RansomwareDetector
from gui.quarantine_window import QuarantineWindow
from gui.stats_window import show_detection_chart
from monitor.watchdog_monitor import FileBehaviorMonitor

import importlib.util as _importlib_util
import pathlib as _pathlib

_csv_logger_path = _pathlib.Path(__file__).resolve().parents[1] / "logging" / "csv_logger.py"
_spec = _importlib_util.spec_from_file_location("rt_csv_logger", str(_csv_logger_path))
_rt_csv_logger = _importlib_util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(_rt_csv_logger)
CSVDetectionLogger = _rt_csv_logger.CSVDetectionLogger

_pdf_report_path = _pathlib.Path(__file__).resolve().parents[1] / "reports" / "pdf_report.py"
_spec_pdf = _importlib_util.spec_from_file_location("rt_pdf_report", str(_pdf_report_path))
_rt_pdf_report = _importlib_util.module_from_spec(_spec_pdf)
assert _spec_pdf and _spec_pdf.loader
_spec_pdf.loader.exec_module(_rt_pdf_report)
PDFReportExporter = _rt_pdf_report.PDFReportExporter

from utils.ip_info import get_local_ip, get_public_ip


def _threat_color(threat_level: str) -> str:
    tl = (threat_level or "").upper()
    return {
        "LOW": "#22c55e",
        "MEDIUM": "#f59e0b",
        "HIGH": "#f97316",
        "CRITICAL": "#ef4444",
    }.get(tl, "#e2e8f0")


class RansomwareMonitorApp:
    """Tkinter dashboard: Start/Stop, live log, counters, chart, quarantine, exports."""

    def __init__(self):
        self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.models_dir = os.path.join(self.base_dir, "models")
        self.logs_dir = os.path.join(self.base_dir, "logs")
        self.reports_dir = os.path.join(self.base_dir, "reports")
        self.quarantine_dir = os.path.join(self.base_dir, "quarantine")

        os.makedirs(self.logs_dir, exist_ok=True)
        os.makedirs(self.reports_dir, exist_ok=True)
        os.makedirs(self.quarantine_dir, exist_ok=True)

        self.root = tk.Tk()
        self.root.title("Real-Time Ransomware Monitor")
        self.root.geometry("1280x760")
        self.root.configure(bg="#0f172a")

        self._build_styles()
        self._build_layout()

        self.monitor = None
        self.detector = None
        self.extractor = FeatureExtractor(window_seconds=30)
        self.logger = CSVDetectionLogger(os.path.join(self.logs_dir, "detection_log.csv"))
        self.report_exporter = PDFReportExporter(self.reports_dir)

        self.safe_files = 0
        self.malicious_files = 0
        self.quarantined_files = 0
        self.files_scanned = 0

        self.threat_score = 0
        self.threat_level = "LOW"

        self._chart_counts = {"benign": 0, "malicious": 0}

        self._bootstrap_ips()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        self.fg = "#e2e8f0"
        self.subtle = "#94a3b8"

        style.configure("Card.TFrame", background="#111c34")
        style.configure("TButton", font=("Segoe UI", 10), padding=8)
        style.configure("TLabel", font=("Segoe UI", 10), background="#0f172a", foreground=self.fg)

        style.configure("Green.TLabel", foreground="#22c55e")
        style.configure("Red.TLabel", foreground="#ef4444")
        style.configure("Amber.TLabel", foreground="#f59e0b")
        style.configure("Blue.TLabel", foreground="#60a5fa")

    def _build_layout(self):
        title = tk.Label(
            self.root,
            text="Real-Time Ransomware Monitor",
            font=("Segoe UI", 20, "bold"),
            bg="#0f172a",
            fg="#38bdf8",
        )
        title.pack(pady=14)

        top_cards = tk.Frame(self.root, bg="#0f172a")
        top_cards.pack(fill="x", padx=18)

        # Status + counters (preserve existing card layout; add missing cards)
        self.monitor_status_var = tk.StringVar(value="Monitoring Stopped")
        self.threat_level_var = tk.StringVar(value="LOW")
        self.safe_var = tk.StringVar(value="0")
        self.mal_var = tk.StringVar(value="0")
        self.scanned_var = tk.StringVar(value="0")
        self.quarantined_var = tk.StringVar(value="0")

        self._make_stat_card(top_cards, "Monitoring Status", self.monitor_status_var, row=0, col=0, fg_override="#ef4444")
        self._make_stat_card(top_cards, "Threat Level", self.threat_level_var, row=0, col=1, fg_override=_threat_color("LOW"))
        self._make_stat_card(top_cards, "Files Scanned", self.scanned_var, row=0, col=2, fg_override="#60a5fa")
        self._make_stat_card(top_cards, "Quarantined Files", self.quarantined_var, row=0, col=3, fg_override="#ef4444")

        self._make_stat_card(top_cards, "Safe Files", self.safe_var, row=1, col=0, fg_override="#22c55e")
        self._make_stat_card(top_cards, "Malicious Files", self.mal_var, row=1, col=1, fg_override="#f59e0b")

        # empty placeholders to keep grid structure
        dummy = tk.Frame(top_cards, bg="#0f172a")
        dummy.grid(row=1, column=2, padx=10, pady=6, sticky="nsew")
        dummy2 = tk.Frame(top_cards, bg="#0f172a")
        dummy2.grid(row=1, column=3, padx=10, pady=6, sticky="nsew")

        # Buttons bar (preserve buttons; add Generate Test Activity)
        btn_bar = tk.Frame(self.root, bg="#0f172a")
        btn_bar.pack(fill="x", padx=18, pady=12)

        self.start_btn = ttk.Button(btn_bar, text="Start Monitoring", command=self.start_monitoring)
        self.stop_btn = ttk.Button(btn_bar, text="Stop Monitoring", command=self.stop_monitoring, state="disabled")
        self.test_btn = ttk.Button(btn_bar, text="Generate Test Activity", command=self.generate_test_activity)
        self.chart_btn = ttk.Button(btn_bar, text="Show Detection Chart", command=self.show_chart)
        self.export_pdf_btn = ttk.Button(btn_bar, text="Export Report to PDF", command=self.export_pdf)
        self.quarantine_btn = ttk.Button(btn_bar, text="View Quarantine", command=self.open_quarantine)

        self.start_btn.pack(side="left", padx=10)
        self.stop_btn.pack(side="left", padx=10)
        self.test_btn.pack(side="left", padx=10)
        self.chart_btn.pack(side="left", padx=10)
        self.export_pdf_btn.pack(side="left", padx=10)
        self.quarantine_btn.pack(side="left", padx=10)

        # Log area (preserve layout)
        log_frame = ttk.Frame(self.root, style="Card.TFrame")
        log_frame.pack(fill="both", expand=True, padx=18, pady=16)

        log_header = tk.Label(log_frame, text="Detection Logs", bg="#111c34", fg="#e2e8f0", font=("Segoe UI", 13, "bold"))
        log_header.pack(anchor="w", padx=14, pady=10)

        self.log_text = tk.Text(log_frame, height=22, bg="#0b1224", fg="#e2e8f0", insertbackground="#e2e8f0")
        self.log_text.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self.log_text.configure(state="disabled")

        self.log_scroll = ttk.Scrollbar(log_frame, command=self.log_text.yview)
        self.log_text.config(yscrollcommand=self.log_scroll.set)
        self.log_scroll.place(relx=0.985, rely=0.13, relheight=0.78)

    def _make_stat_card(self, parent, label, var, row, col, fg_override="#60a5fa"):
        card = ttk.Frame(parent, style="Card.TFrame")
        card.grid(row=row, column=col, padx=10, pady=6, sticky="nsew")

        lbl = tk.Label(card, text=label, bg="#111c34", fg=self.subtle, font=("Segoe UI", 11, "bold"))
        lbl.pack(anchor="w", padx=14, pady=(12, 4))

        val = tk.Label(card, textvariable=var, bg="#111c34", fg=fg_override, font=("Segoe UI", 22, "bold"))
        val.pack(anchor="w", padx=14, pady=(0, 12))

        if label == "Monitoring Status":
            self._status_value_label = val
        if label == "Threat Level":
            self._threat_value_label = val

        return card

    def _append_log(self, msg: str):
        def _do():
            self.log_text.configure(state="normal")
            self.log_text.insert("end", msg + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")

        self.root.after(0, _do)

    def _bootstrap_ips(self):
        try:
            local_ip = get_local_ip()
        except Exception:
            local_ip = "Unavailable"
        try:
            public_ip = get_public_ip()
        except Exception:
            public_ip = "Unavailable"

        try:
            self.logger.log_event(
                event_type="ip_info",
                file_path="",
                md5="",
                prediction="",
                score="",
                features_summary="",
                threat_level="",
                extra={"local_ip": local_ip, "public_ip": public_ip},
            )
        except Exception:
            pass

        self._append_log(f"[IP] Local IP: {local_ip} | Public IP: {public_ip}")

    def _set_monitoring_status(self, active: bool):
        self.monitor_status_var.set("Monitoring Active" if active else "Monitoring Stopped")
        self._status_value_label.configure(fg="#22c55e" if active else "#ef4444")

    def _reset_counters(self):
        self.safe_files = 0
        self.malicious_files = 0
        self.quarantined_files = 0
        self.files_scanned = 0
        self.threat_score = 0
        self.threat_level = "LOW"
        self._chart_counts = {"benign": 0, "malicious": 0}
        self._sync_ui()

    def _sync_ui(self):
        self.safe_var.set(str(self.safe_files))
        self.mal_var.set(str(self.malicious_files))
        self.quarantined_var.set(str(self.quarantined_files))
        self.scanned_var.set(str(self.files_scanned))
        self.threat_level_var.set(self.threat_level)
        self._threat_value_label.configure(fg=_threat_color(self.threat_level))

    def start_monitoring(self):
        # Verify watchdog install exists at runtime.
        try:
            from watchdog.observers import Observer  # noqa: F401
        except Exception as e:
            messagebox.showerror(
                "watchdog not installed",
                "watchdog is required. Install with:\n\npip install watchdog\n\nError: " + str(e),
            )
            return

        try:
            self.detector = RansomwareDetector(models_dir=self.models_dir)
            self.detector.ensure_model_trained()
        except Exception as e:
            messagebox.showerror("Model missing", f"Random Forest model not found/ready. Train it first.\n\n{e}")
            return

        self.extractor.reset()
        self._reset_counters()

        # Detect all drive roots via psutil (drive-wide monitoring)
        drives = []
        try:
            import psutil

            for p in psutil.disk_partitions(all=True):
                if p.device:
                    drives.append(str(p.device))
        except Exception as e:
            messagebox.showerror("Drive detection failed", f"psutil missing or failed: {e}\nInstall: pip install psutil")
            return

        drives = sorted(set(drives))
        if not drives:
            messagebox.showerror("No drives found", "Could not detect drives via psutil.disk_partitions")
            return

        try:
            self.monitor = FileBehaviorMonitor(
                watch_dir=self._get_watch_dir(),
                extractor=self.extractor,
                detector=self.detector,
                quarantine_dir=self.quarantine_dir,
                logger=self.logger,
                on_update=self._handle_monitor_update,
            )
            self._append_log("[+] Monitoring Drives:\n" + "\n".join(drives))
            self.monitor.start(drives=drives)
        except Exception as e:
            self._set_monitoring_status(False)
            messagebox.showerror("Monitoring Failed", str(e))
            return

        self._set_monitoring_status(True)
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.test_btn.configure(state="normal")
        self._append_log(f"[+] Monitoring started on: {watch_dir}")

    def stop_monitoring(self):
        try:
            if self.monitor:
                self.monitor.stop()
        except Exception as e:
            self._append_log(f"[ERROR] Stop failed: {e}")
        finally:
            self.monitor = None
            self._set_monitoring_status(False)
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            self.test_btn.configure(state="disabled")
            self._append_log("[!] Monitoring stopped")

    def _get_watch_dir(self) -> str:
        import pathlib

        test_env = pathlib.Path(self.base_dir) / "test_environment"
        test_env.mkdir(parents=True, exist_ok=True)
        return str(test_env)

    def _handle_monitor_update(self, update: dict):
        # marshal via Tk thread
        def _apply():
            utype = update.get("type")
            if utype == "raw_event":
                self.files_scanned += 1
                self._sync_ui()
                et = update.get("event_type")
                fp = update.get("file_path") or ""
                self._append_log(f"[{et.upper()}] {fp}")
                return

            if utype == "debug":
                self._append_log(f"[DEBUG] {update.get('message','')}")
                return

            if utype == "error":
                msg = update.get("message", "")
                trace = update.get("trace", "")
                self._append_log(f"[ERROR] {msg}")
                if trace:
                    self._append_log(trace)
                return

            if utype == "detection":
                self.files_scanned += 1
                pred = (update.get("prediction") or "").lower()
                if pred == "benign":
                    self.safe_files += 1
                    self._chart_counts["benign"] += 1
                else:
                    self.malicious_files += 1
                    self._chart_counts["malicious"] += 1

                tl = update.get("threat_level")
                if tl:
                    self.threat_level = tl

                if update.get("action_taken") == "quarantined":
                    self.quarantined_files += 1

                self._sync_ui()
                fp = update.get("file_path", "")
                self._append_log(
                    f"[DETECTION:{update.get('event_type','')}] {fp} | Threat={self.threat_level} | Prediction={pred}"
                )
                return

            if utype == "quarantine":
                self.quarantined_files += 1
                self._sync_ui()
                self._append_log(f"[QUARANTINE] {update.get('file_path','')}")
                return

        self.root.after(0, _apply)

    def generate_test_activity(self):
        if not self.monitor:
            messagebox.showwarning("Start first", "Click Start Monitoring before generating test activity.")
            return

        def _run():
            try:
                self._append_log("[+] Generating test activity...")
                from ransomware_simulator import RansomwareSimulator, SimulatorConfig

                watch_dir = self._get_watch_dir()
                cfg = SimulatorConfig(
                    event_rate_per_sec=55.0,
                    file_batch_size=10,
                    file_dir_count=4,
                    base_file_count=60,
                    run_seconds=5,
                    preserve_environment_on_stop=True,
                    test_env_dir=watch_dir,
                )
                sim = RansomwareSimulator(cfg)
                sim.start_simulation()
            except Exception as e:
                self._append_log(f"[ERROR] Test activity failed: {e}")

        threading.Thread(target=_run, daemon=True).start()

    def show_chart(self):
        try:
            show_detection_chart(self._chart_counts, parent=self.root)
        except Exception:
            pass

    def export_pdf(self):
        try:
            pdf_path = self.report_exporter.export_from_csv(self.logger.csv_path)
            self._append_log(f"[+] PDF report exported: {pdf_path}")
            messagebox.showinfo("Export complete", f"PDF exported to:\n{pdf_path}")
        except Exception as e:
            messagebox.showerror("PDF export failed", str(e))

    def open_quarantine(self):
        QuarantineWindow(
            self.root,
            quarantine_dir=self.quarantine_dir,
            on_restore=None,
            on_delete=None,
        )

    def _on_close(self):
        try:
            if self.monitor:
                self.monitor.stop()
        except Exception:
            pass
        self.root.destroy()

    def run(self):
        self.test_btn.configure(state="disabled")
        self.root.mainloop()

