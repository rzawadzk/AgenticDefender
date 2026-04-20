"""File tailer collector — follows a log file like `tail -F`.

Handles rotation via inode tracking. Each new line becomes a log.ingested
event. Point this at /var/log/auth.log, application logs, etc.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class FileTailCollector(DefenderPlugin):
    name = "file_tail_collector"
    phase = PluginPhase.HUNT

    async def setup(self) -> None:
        self._path = Path(self.config.get("path", "/var/log/auth.log"))
        self._poll_interval = float(self.config.get("poll_interval_seconds", 1.0))
        self._start_from_end = bool(self.config.get("start_from_end", True))
        self._task: asyncio.Task[None] | None = None

        if not self._path.exists():
            self.logger.warning("File does not exist: %s (will poll for it)", self._path)

        self._task = asyncio.create_task(self._tail_loop(), name=f"tail-{self._path}")
        self.logger.info("Tailing %s (interval=%ss)", self._path, self._poll_interval)

    async def teardown(self) -> None:
        if self._task:
            self._task.cancel()

    async def handle_event(self, event: SecurityEvent) -> None:
        return

    async def _tail_loop(self) -> None:
        file = None
        inode = None
        try:
            while True:
                try:
                    stat = self._path.stat()
                    if file is None or stat.st_ino != inode:
                        # First open or rotation
                        if file:
                            file.close()
                        file = self._path.open("r", errors="replace")
                        inode = stat.st_ino
                        if self._start_from_end and file.tell() == 0:
                            file.seek(0, os.SEEK_END)
                            self._start_from_end = False  # only on first open
                        self.logger.info("Opened %s (inode=%d)", self._path, inode)

                    for line in file:
                        line = line.rstrip()
                        if line:
                            await self.emit(
                                "log.ingested",
                                {"raw": line, "source": str(self._path), "transport": "file"},
                                severity=Severity.INFO,
                            )
                except FileNotFoundError:
                    if file:
                        file.close()
                        file = None
                        inode = None

                await asyncio.sleep(self._poll_interval)
        except asyncio.CancelledError:
            if file:
                file.close()
            raise
