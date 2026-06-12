"""Entry point for the Tkinter dashboard."""

from gui.dashboard import RansomwareMonitorApp


def main():
    app = RansomwareMonitorApp()
    app.run()


if __name__ == "__main__":
    main()

