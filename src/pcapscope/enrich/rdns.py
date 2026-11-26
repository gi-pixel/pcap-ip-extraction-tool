"""Online reverse-DNS enricher using the system resolver."""

from __future__ import annotations

import socket
from typing import Any

from ..models import IPStats


class ReverseDNSEnricher:
    name = "rdns"
    service = "system reverse DNS"
    requires_network = True

    def __init__(self) -> None:
        self._skip: set[str] = set()

    def prepare(self, stats: list[IPStats]) -> None:
        # Skip IPs that already carry a name from the capture. Per the batch-2
        # addendum, capture-derived names take precedence over reverse DNS.
        self._skip = {s.ip for s in stats if any(s.names.values())}

    def enrich(self, ip: str) -> dict[str, Any] | None:
        if ip in self._skip:
            return None
        try:
            name, _, _ = socket.gethostbyaddr(ip)
        except (socket.herror, socket.gaierror, OSError):
            return None
        return {"rdns": name}