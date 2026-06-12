import os
import tkinter as tk
from tkinter import ttk, messagebox

from detection.quarantine_path import QuarantineRecord, QuarantinePathManager


class QuarantineWindow(tk.Toplevel):
    """New Tk window showing quarantined files with restore/delete actions."""

    def __init__(self, master, quarantine_dir: str, on_restore=None, on_delete=None):
        super().__init__(master)
        self.title("Quarantine")
        self.geometry("900x520")
        self.configure(bg="#0f172a")

        self.quarantine_dir = quarantine_dir
        self.manager = QuarantinePathManager(quarantine_dir)
        self.on_restore = on_restore
        self.on_delete = on_delete

        self._build_ui()
        self.refresh_list()

    def _build_ui(self):
        header = tk.Label(self, text="Quarantined Files", font=("Segoe UI", 16, "bold"), bg="#0f172a", fg="#38bdf8")
        header.pack(pady=14)

        frame = ttk.Frame(self, padding=12)
        frame.pack(fill="both", expand=True)

        cols = ("file", "size")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", height=14)
        self.tree.heading("file", text="File")
        self.tree.heading("size", text="Size (bytes)")
        self.tree.column("file", width=620, anchor="w")
        self.tree.column("size", width=160, anchor="center")
        self.tree.pack(fill="both", expand=True)

        btns = tk.Frame(self, bg="#0f172a")
        btns.pack(pady=12)

        self.restore_btn = ttk.Button(btns, text="Restore File", command=self.restore_selected)
        self.delete_btn = ttk.Button(btns, text="Delete File", command=self.delete_selected)
        self.refresh_btn = ttk.Button(btns, text="Refresh", command=self.refresh_list)

        self.restore_btn.pack(side="left", padx=10)
        self.delete_btn.pack(side="left", padx=10)
        self.refresh_btn.pack(side="left", padx=10)

    def refresh_list(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        if not os.path.exists(self.quarantine_dir):
            return

        for name in sorted(os.listdir(self.quarantine_dir)):
            q_path = os.path.join(self.quarantine_dir, name)
            if os.path.isfile(q_path):
                size = 0
                try:
                    size = os.path.getsize(q_path)
                except Exception:
                    size = 0
                self.tree.insert("", "end", values=(name, size), iid=name)

    def _get_selected_name(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return sel[0]

    def restore_selected(self):
        name = self._get_selected_name()
        if not name:
            messagebox.showwarning("No selection", "Select a file to restore.")
            return

        q_path = os.path.join(self.quarantine_dir, name)
        if not os.path.exists(q_path):
            return

        # We cannot reliably reconstruct original path in this simplified quarantine system.
        # We restore to the Downloads folder as a safe default.
        downloads = os.path.join(os.path.expanduser("~"), "Downloads")
        os.makedirs(downloads, exist_ok=True)
        dest = os.path.join(downloads, name.replace("__", "_"))

        try:
            os.replace(q_path, dest)
        except Exception as e:
            messagebox.showerror("Restore failed", str(e))
            return

        if self.on_restore:
            self.on_restore(dest)

        self.refresh_list()

    def delete_selected(self):
        name = self._get_selected_name()
        if not name:
            messagebox.showwarning("No selection", "Select a file to delete.")
            return

        q_path = os.path.join(self.quarantine_dir, name)
        if not os.path.exists(q_path):
            return

        if not messagebox.askyesno("Confirm", f"Delete quarantined file?\n\n{name}"):
            return

        try:
            os.remove(q_path)
        except Exception as e:
            messagebox.showerror("Delete failed", str(e))
            return

        if self.on_delete:
            self.on_delete(q_path)

        self.refresh_list()

