import queue
from dataclasses import dataclass
from typing import Optional

from watchdog.events import FileSystemEventHandler


@dataclass
class FileEvent:
    # created/modified/deleted/moved/renamed
    event_type: str
    src_path: str
    dest_path: Optional[str] = None


class WatchdogEventHandler(FileSystemEventHandler):
    """Push watchdog events into a queue."""

    def __init__(self, event_queue: queue.Queue):
        super().__init__()
        self.event_queue = event_queue

    def _enqueue(self, event: FileEvent) -> None:
        try:
            self.event_queue.put(event)
        except Exception:
            pass

    def on_created(self, event):
        if getattr(event, "is_directory", False):
            return
        self._enqueue(FileEvent(event_type="created", src_path=event.src_path))

    def on_deleted(self, event):
        if getattr(event, "is_directory", False):
            return
        self._enqueue(FileEvent(event_type="deleted", src_path=event.src_path))

    def on_modified(self, event):
        if getattr(event, "is_directory", False):
            return
        self._enqueue(FileEvent(event_type="modified", src_path=event.src_path))

    def on_moved(self, event):
        if getattr(event, "is_directory", False):
            return
        # watchdog can represent renames as moved events.
        self._enqueue(
            FileEvent(
                event_type="renamed",
                src_path=event.src_path,
                dest_path=getattr(event, "dest_path", None),
            )
        )

