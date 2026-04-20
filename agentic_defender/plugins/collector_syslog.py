"""Syslog UDP collector — listens on :514 (or configured port) and
publishes each datagram as a log.ingested event.

Supports RFC 3164 and RFC 5424 loosely — we don't try to fully parse,
we just extract the raw line and attach source metadata.
"""

from __future__ import annotations

import asyncio
from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


class _SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_line) -> None:
        self._on_line = on_line

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        line = data.decode("utf-8", errors="replace").rstrip()
        if line:
            asyncio.create_task(self._on_line(line, addr[0]))


@registry.register
class SyslogCollector(DefenderPlugin):
    name = "syslog_collector"
    phase = PluginPhase.HUNT  # collectors run at the front of the pipeline

    async def setup(self) -> None:
        self._host = self.config.get("host", "0.0.0.0")
        self._port = int(self.config.get("port", 5514))  # non-privileged default
        self._transport: asyncio.DatagramTransport | None = None

        loop = asyncio.get_running_loop()
        self._transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _SyslogProtocol(self._handle_line),
            local_addr=(self._host, self._port),
        )
        self.logger.info("Syslog UDP listening on %s:%d", self._host, self._port)

    async def teardown(self) -> None:
        if self._transport:
            self._transport.close()

    async def handle_event(self, event: SecurityEvent) -> None:
        # Collector doesn't react to bus events; satisfies ABC
        return

    async def _handle_line(self, line: str, sender: str) -> None:
        await self.emit(
            "log.ingested",
            {"raw": line, "source": sender, "transport": "syslog"},
            severity=Severity.INFO,
        )
