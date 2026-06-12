import os
import shutil
import uuid
from dataclasses import dataclass
from typing import Optional


@dataclass
class QuarantineRecord:
    original_path: str
    quarantined_path: str
    file_name: str
    size_bytes: int


class QuarantinePathManager:
    """Central place to manage quarantine file naming and movement."""

    def __init__(self, quarantine_dir: str):
        self.quarantine_dir = quarantine_dir
        os.makedirs(self.quarantine_dir, exist_ok=True)

    def quarantine(self, src_path: str) -> Optional[QuarantineRecord]:
        if not src_path or not os.path.exists(src_path):
            return None

        file_name = os.path.basename(src_path)
        # Use uuid to avoid collisions
        q_name = f"{file_name}__{uuid.uuid4().hex}"
        q_path = os.path.join(self.quarantine_dir, q_name)

        try:
            size = os.path.getsize(src_path)
        except Exception:
            size = 0

        # Move to quarantine
        shutil.move(src_path, q_path)
        return QuarantineRecord(
            original_path=src_path,
            quarantined_path=q_path,
            file_name=file_name,
            size_bytes=size,
        )

