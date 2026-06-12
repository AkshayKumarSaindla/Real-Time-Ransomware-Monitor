import os
import datetime

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


class PDFReportExporter:
    def __init__(self, reports_dir: str):
        self.reports_dir = reports_dir
        os.makedirs(self.reports_dir, exist_ok=True)

    def export_from_csv(self, csv_path: str) -> str:
        if not os.path.exists(csv_path):
            raise FileNotFoundError(csv_path)

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = os.path.join(self.reports_dir, f"detection_report_{ts}.pdf")

        c = canvas.Canvas(out_path, pagesize=letter)
        width, height = letter

        # Simple layout: headline + recent entries
        c.setFont("Helvetica-Bold", 14)
        c.drawString(50, height - 50, "Real-Time Ransomware Monitor Report")

        c.setFont("Helvetica", 10)
        c.drawString(50, height - 70, f"Generated: {datetime.datetime.now().isoformat(timespec='seconds')}")
        c.drawString(50, height - 90, f"CSV Source: {os.path.basename(csv_path)}")

        y = height - 120

        # Read csv lines
        with open(csv_path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()

        # Show header and last 40 lines
        tail = lines[-40:] if len(lines) > 40 else lines

        c.setFont("Courier", 7)
        for line in tail:
            if y < 40:
                c.showPage()
                c.setFont("Courier", 7)
                y = height - 40
            c.drawString(50, y, line[:150])
            y -= 12

        c.save()
        return out_path

