"""Thread runner shared by the disk and startup pages."""

from __future__ import annotations

import time
from collections.abc import Callable
from threading import Event

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import QWidget


class Job(QThread):
    progress = Signal(int, int)
    phase = Signal(str)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, work: Callable[[Job], object], parent: QWidget) -> None:
        super().__init__(parent)
        self.work = work
        self.cancelled = Event()
        self.last_update = 0.0

    def report(self, done: int, total: int) -> None:
        now = time.monotonic()
        if now - self.last_update >= 0.08 or done == total:
            self.last_update = now
            self.progress.emit(done, total)

    def run(self) -> None:
        try:
            self.completed.emit(self.work(self))
        except Exception as error:
            self.failed.emit(str(error) or type(error).__name__)
