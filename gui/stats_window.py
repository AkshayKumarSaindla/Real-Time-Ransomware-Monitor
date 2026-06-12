import tkinter as tk
from tkinter import ttk

import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt


def show_detection_chart(chart_counts: dict, parent=None):
    """Show matplotlib bar chart: No Malicious vs Malicious."""

    benign = int(chart_counts.get("benign", 0))
    malicious = int(chart_counts.get("malicious", 0))

    # New window
    win = tk.Toplevel(parent) if parent is not None else tk.Tk()
    win.title("Malware Detection Statistics")
    win.geometry("640x480")

    fig, ax = plt.subplots(figsize=(6, 4.5), dpi=100)
    labels = ["No Malicious File Detected", "Malicious File Detected"]
    values = [benign, malicious]

    colors = ["#60a5fa", "#ef4444"]
    ax.bar(labels, values, color=colors)
    ax.set_title("Malware Detection Statistics")
    ax.set_ylabel("Count")
    ax.grid(axis="y", alpha=0.25)
    ax.set_ylim(0, max(values) + 1 if values else 1)

    # Render
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

    canvas = FigureCanvasTkAgg(fig, master=win)
    canvas.draw()
    canvas.get_tk_widget().pack(fill="both", expand=True)

    # If win created as root, do not start mainloop.
    return win

