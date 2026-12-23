"""Asyncio UDP DNS sinkhole server with TTL-honoring cache and upstream forwarding."""

import asyncio
import time

from blocklist import Blocklist
from forwarder import forward_dns
from parse import build_blocked_response, extract_min_ttl, is_query, parse_question
from stats import StatsDB


class SinkholeProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        blocklist: Blocklist,
        stats: StatsDB | None = None,
        upstream: tuple[str, int] = ("1.1.1.1", 53),
        upstream_timeout: float = 2.0,
        max_cache_entries: int = 4096,
    ) -> None:
        self.blocklist = blocklist
        self.stats = stats
        self.upstream = upstream
        self.upstream_timeout = upstream_timeout
        self.max_cache_entries = max_cache_entries
        self.cache: dict[tuple[str, int, int], tuple[float, bytes]] = {}
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not is_query(data):
            return
        asyncio.create_task(self._handle(data, addr))

    def _evict_expired(self, now: float) -> None:
        if len(self.cache) >= self.max_cache_entries:
            expired = [k for k, (exp, _) in self.cache.items() if exp <= now]
            for k in expired:
                self.cache.pop(k, None)
            if len(self.cache) >= self.max_cache_entries:
                self.cache.pop(next(iter(self.cache)))

    async def _handle(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        try:
            _tx_id, qname, qtype, qclass, _ = parse_question(data)
        except ValueError:
            return

        blocked = self.blocklist.is_blocked(qname)
        if self.stats:
            self.stats.record(addr[0], qname, blocked)

        if blocked:
            self.transport.sendto(build_blocked_response(data), addr)
            return

        cache_key = (qname, qtype, qclass)
        now = time.monotonic()
        cached = self.cache.get(cache_key)
        if cached is not None:
            if cached[0] > now:
                resp = data[:2] + cached[1][2:]
                self.transport.sendto(resp, addr)
                return
            self.cache.pop(cache_key, None)

        try:
            resp = await forward_dns(data, upstream=self.upstream, timeout=self.upstream_timeout)
            ttl = extract_min_ttl(resp)
            if ttl > 0:
                self._evict_expired(now)
                self.cache[cache_key] = (now + float(ttl), resp)
            self.transport.sendto(resp, addr)
        except (asyncio.TimeoutError, OSError):
            pass


async def run_server(
    host: str = "127.0.0.1",
    port: int = 5353,
    blocklist: Blocklist | None = None,
    upstream: tuple[str, int] = ("1.1.1.1", 53),
) -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: SinkholeProtocol(blocklist or Blocklist(), StatsDB(), upstream),
        local_addr=(host, port),
    )
    try:
        await asyncio.Future()
    finally:
        transport.close()
