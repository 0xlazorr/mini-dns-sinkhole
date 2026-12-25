"""Asyncio UDP/TCP DNS sinkhole server with TTL-honoring cache and upstream forwarding."""

import argparse
import asyncio
from collections.abc import Callable
import struct
import time
from enum import Enum
from pathlib import Path

from blocklist import Blocklist
from forwarder import forward_dns
from parse import (
    MAX_UDP_PAYLOAD,
    build_blocked_response,
    extract_min_ttl,
    get_edns_udp_size,
    is_query,
    parse_question,
    truncate_udp_response,
)
from stats import StatsDB


class QueryState(Enum):
    RECEIVED = "received"
    PARSED = "parsed"
    BLOCKED = "blocked"
    CACHE_HIT = "cache_hit"
    FORWARDING = "forwarding"
    RESPONDED = "responded"
    FAILED = "failed"


_QUERY_TRANSITIONS: dict[QueryState, frozenset[QueryState]] = {
    QueryState.RECEIVED: frozenset({QueryState.PARSED, QueryState.FAILED}),
    QueryState.PARSED: frozenset(
        {QueryState.BLOCKED, QueryState.CACHE_HIT, QueryState.FORWARDING, QueryState.FAILED}
    ),
    QueryState.BLOCKED: frozenset({QueryState.RESPONDED, QueryState.FAILED}),
    QueryState.CACHE_HIT: frozenset({QueryState.RESPONDED, QueryState.FAILED}),
    QueryState.FORWARDING: frozenset({QueryState.RESPONDED, QueryState.FAILED}),
    QueryState.RESPONDED: frozenset(),
    QueryState.FAILED: frozenset(),
}


class QueryFSM:
    """Explicit finite state machine tracking a single DNS query lifecycle."""

    def __init__(self) -> None:
        self._state = QueryState.RECEIVED

    @property
    def state(self) -> QueryState:
        return self._state

    def transition(self, next_state: QueryState) -> QueryState:
        if next_state not in _QUERY_TRANSITIONS[self._state]:
            raise ValueError(f"Illegal query transition: {self._state.value} -> {next_state.value}")
        self._state = next_state
        return self._state


class SinkholeResolver:
    """Shared DNS sinkhole resolver used by both UDP and TCP listeners."""

    def __init__(
        self,
        blocklist: Blocklist,
        stats: StatsDB | None = None,
        upstream: tuple[str, int] = ("1.1.1.1", 53),
        upstream_timeout: float = 2.0,
        max_cache_entries: int = 4096,
        max_concurrent: int = 256,
    ) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        if upstream_timeout <= 0:
            raise ValueError("upstream_timeout must be > 0")
        self.blocklist = blocklist
        self.stats = stats
        self.upstream = upstream
        self.upstream_timeout = upstream_timeout
        self.max_cache_entries = max(0, max_cache_entries)
        self.max_concurrent = max_concurrent
        self.cache: dict[tuple[str, int, int], tuple[float, bytes]] = {}
        self.semaphore = asyncio.Semaphore(self.max_concurrent)

    def _evict_expired(self, now: float) -> None:
        if self.max_cache_entries <= 0:
            self.cache.clear()
            return
        if len(self.cache) >= self.max_cache_entries:
            expired = [k for k, (exp, _) in self.cache.items() if exp <= now]
            for k in expired:
                self.cache.pop(k, None)
            while len(self.cache) >= self.max_cache_entries and self.cache:
                self.cache.pop(next(iter(self.cache)))

    @staticmethod
    def _fit_udp_response(query: bytes, resp: bytes) -> bytes:
        edns_size = get_edns_udp_size(query)
        max_udp = max(MAX_UDP_PAYLOAD, edns_size) if edns_size is not None else MAX_UDP_PAYLOAD
        if len(resp) > max_udp:
            return truncate_udp_response(resp, max_size=max_udp)
        return resp

    async def resolve(
        self,
        data: bytes,
        client_ip: str,
        *,
        is_tcp: bool = False,
    ) -> bytes | None:
        fsm = QueryFSM()
        if not is_query(data):
            fsm.transition(QueryState.FAILED)
            return None

        try:
            _tx_id, qname, qtype, qclass, _ = parse_question(data)
        except (ValueError, struct.error):
            fsm.transition(QueryState.FAILED)
            return None
        fsm.transition(QueryState.PARSED)

        blocked = self.blocklist.is_blocked(qname)
        if self.stats is not None:
            self.stats.record(client_ip, qname, blocked)

        if blocked:
            fsm.transition(QueryState.BLOCKED)
            resp = build_blocked_response(data)
            if not is_tcp:
                resp = self._fit_udp_response(data, resp)
            fsm.transition(QueryState.RESPONDED)
            return resp

        cache_key = (qname, qtype, qclass)
        now = time.monotonic()
        if self.max_cache_entries > 0:
            cached = self.cache.get(cache_key)
            if cached is not None:
                if cached[0] > now:
                    fsm.transition(QueryState.CACHE_HIT)
                    resp = data[:2] + cached[1][2:]
                    if not is_tcp:
                        resp = self._fit_udp_response(data, resp)
                    fsm.transition(QueryState.RESPONDED)
                    return resp
                self.cache.pop(cache_key, None)

        fsm.transition(QueryState.FORWARDING)
        try:
            resp = await forward_dns(data, upstream=self.upstream, timeout=self.upstream_timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError, ValueError, struct.error):
            fsm.transition(QueryState.FAILED)
            return None

        ttl = extract_min_ttl(resp)
        if ttl > 0 and self.max_cache_entries > 0:
            now_after = time.monotonic()
            self._evict_expired(now_after)
            if len(self.cache) < self.max_cache_entries:
                self.cache[cache_key] = (now_after + float(ttl), resp)

        if not is_tcp:
            resp = self._fit_udp_response(data, resp)
        fsm.transition(QueryState.RESPONDED)
        return resp


class SinkholeProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        blocklist: Blocklist,
        stats: StatsDB | None = None,
        upstream: tuple[str, int] = ("1.1.1.1", 53),
        upstream_timeout: float = 2.0,
        max_cache_entries: int = 4096,
        max_concurrent: int = 256,
        resolver: SinkholeResolver | None = None,
    ) -> None:
        self.resolver = resolver or SinkholeResolver(
            blocklist=blocklist,
            stats=stats,
            upstream=upstream,
            upstream_timeout=upstream_timeout,
            max_cache_entries=max_cache_entries,
            max_concurrent=max_concurrent,
        )
        self.blocklist = self.resolver.blocklist
        self.stats = self.resolver.stats
        self.upstream = self.resolver.upstream
        self.upstream_timeout = self.resolver.upstream_timeout
        self.max_cache_entries = self.resolver.max_cache_entries
        self.cache = self.resolver.cache
        self.transport: asyncio.DatagramTransport | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not is_query(data):
            return
        if len(self._tasks) >= self.resolver.max_concurrent:
            return
        task = asyncio.create_task(self._handle(data, addr))
        self._tasks.add(task)
        task.add_done_callback(self._on_task_done)

    def _on_task_done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if not task.cancelled():
            task.exception()

    def _evict_expired(self, now: float) -> None:
        self.resolver._evict_expired(now)

    async def _handle(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        async with self.resolver.semaphore:
            resp = await self.resolver.resolve(data, addr[0], is_tcp=False)
            if resp is not None and self.transport is not None and not self.transport.is_closing():
                self.transport.sendto(resp, addr)

    async def close(self) -> None:
        """Cancel and drain all tracked in-flight UDP handler tasks."""
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()


async def handle_tcp_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    resolver: SinkholeResolver,
    client_timeout: float = 5.0,
) -> None:
    """Handle one TCP DNS connection framed with 2-byte big-endian message lengths."""
    peer = writer.get_extra_info("peername")
    client_ip = str(peer[0]) if peer else "unknown"
    try:
        while True:
            try:
                async with asyncio.timeout(client_timeout):
                    len_bytes = await reader.readexactly(2)
                    (msg_len,) = struct.unpack(">H", len_bytes)
                    if msg_len < 12:
                        break
                    data = await reader.readexactly(msg_len)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ValueError, struct.error):
                break

            if not is_query(data):
                break

            async with resolver.semaphore:
                resp = await resolver.resolve(data, client_ip, is_tcp=True)

            if resp is None or len(resp) > 65535:
                break

            try:
                async with asyncio.timeout(client_timeout):
                    writer.write(struct.pack(">H", len(resp)) + resp)
                    await writer.drain()
            except (asyncio.TimeoutError, OSError):
                break
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def start_tcp_server(
    host: str = "127.0.0.1",
    port: int = 5353,
    blocklist: Blocklist | None = None,
    stats: StatsDB | None = None,
    upstream: tuple[str, int] = ("1.1.1.1", 53),
    upstream_timeout: float = 2.0,
    max_cache_entries: int = 4096,
    max_concurrent: int = 256,
    client_timeout: float = 5.0,
    resolver: SinkholeResolver | None = None,
) -> asyncio.Server:
    """Start an asyncio TCP DNS listener and return the running asyncio.Server."""
    active_resolver = resolver or SinkholeResolver(
        blocklist=blocklist or Blocklist(),
        stats=stats,
        upstream=upstream,
        upstream_timeout=upstream_timeout,
        max_cache_entries=max_cache_entries,
        max_concurrent=max_concurrent,
    )
    active_clients = 0

    async def _on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal active_clients
        if active_clients >= active_resolver.max_concurrent:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            return
        active_clients += 1
        try:
            await handle_tcp_client(reader, writer, active_resolver, client_timeout=client_timeout)
        finally:
            active_clients -= 1

    return await asyncio.start_server(_on_connect, host=host, port=port)


async def run_tcp_server(
    host: str = "127.0.0.1",
    port: int = 5353,
    blocklist: Blocklist | None = None,
    stats: StatsDB | None = None,
    upstream: tuple[str, int] = ("1.1.1.1", 53),
    upstream_timeout: float = 2.0,
    max_cache_entries: int = 4096,
    max_concurrent: int = 256,
    client_timeout: float = 5.0,
    stop_event: asyncio.Event | None = None,
    on_ready: Callable[[tuple[str, int]], None] | None = None,
) -> None:
    """Run a standalone TCP DNS sinkhole server until cancelled or stop_event is set."""
    owns_stats = stats is None
    active_stats = stats if stats is not None else StatsDB()
    server = await start_tcp_server(
        host=host,
        port=port,
        blocklist=blocklist or Blocklist(),
        stats=active_stats,
        upstream=upstream,
        upstream_timeout=upstream_timeout,
        max_cache_entries=max_cache_entries,
        max_concurrent=max_concurrent,
        client_timeout=client_timeout,
    )
    try:
        if on_ready is not None and server.sockets:
            sockname = server.sockets[0].getsockname()
            on_ready((str(sockname[0]), int(sockname[1])))
        if stop_event is not None:
            await stop_event.wait()
        else:
            await server.serve_forever()
    finally:
        server.close()
        await server.wait_closed()
        if owns_stats:
            active_stats.close()


async def run_server(
    host: str = "127.0.0.1",
    port: int = 5353,
    blocklist: Blocklist | None = None,
    upstream: tuple[str, int] = ("1.1.1.1", 53),
    stats: StatsDB | None = None,
    upstream_timeout: float = 2.0,
    max_cache_entries: int = 4096,
    max_concurrent: int = 256,
    client_timeout: float = 5.0,
    stop_event: asyncio.Event | None = None,
    on_ready: Callable[[tuple[str, int], tuple[str, int]], None] | None = None,
) -> None:
    """Run dual UDP and TCP DNS sinkhole servers sharing blocklist, cache, and SQLite stats."""
    owns_stats = stats is None
    active_stats = stats if stats is not None else StatsDB()
    resolver = SinkholeResolver(
        blocklist=blocklist or Blocklist(),
        stats=active_stats,
        upstream=upstream,
        upstream_timeout=upstream_timeout,
        max_cache_entries=max_cache_entries,
        max_concurrent=max_concurrent,
    )
    loop = asyncio.get_running_loop()
    transport: asyncio.DatagramTransport | None = None
    protocol: SinkholeProtocol | None = None
    tcp_server: asyncio.Server | None = None
    try:
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: SinkholeProtocol(resolver.blocklist, resolver=resolver),
            local_addr=(host, port),
        )
        udp_addr = transport.get_extra_info("sockname")
        bound_port = int(udp_addr[1]) if port == 0 else port
        tcp_server = await start_tcp_server(
            host=host,
            port=bound_port,
            resolver=resolver,
            client_timeout=client_timeout,
        )
        if on_ready is not None and tcp_server.sockets:
            tcp_addr = tcp_server.sockets[0].getsockname()
            on_ready((str(udp_addr[0]), int(udp_addr[1])), (str(tcp_addr[0]), int(tcp_addr[1])))
        if stop_event is not None:
            await stop_event.wait()
        else:
            await asyncio.Future()
    finally:
        if tcp_server is not None:
            tcp_server.close()
            await tcp_server.wait_closed()
        if transport is not None:
            transport.close()
        if protocol is not None:
            await protocol.close()
        if owns_stats:
            active_stats.close()


def parse_upstream(value: str) -> tuple[str, int]:
    """Parse 'host:port', '[ipv6]:port', or 'host' (defaulting to port 53)."""
    text = value.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise argparse.ArgumentTypeError("Invalid bracketed IPv6 upstream address")
        host = text[1:end]
        rest = text[end + 1 :]
        if not rest:
            return host, 53
        if not rest.startswith(":"):
            raise argparse.ArgumentTypeError("Invalid upstream port syntax")
        port_str = rest[1:]
    elif text.count(":") == 1:
        host, port_str = text.rsplit(":", 1)
    else:
        return text, 53

    try:
        port = int(port_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid upstream port: {port_str}") from exc
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError("Upstream port must be between 1 and 65535")
    if not host:
        raise argparse.ArgumentTypeError("Upstream host cannot be empty")
    return host, port


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mini-dns-sinkhole",
        description="Asyncio UDP/TCP DNS sinkhole with domain suffix blocklists and SQLite stats.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5353, help="Bind UDP/TCP port (default: 5353)")
    parser.add_argument(
        "--upstream",
        type=parse_upstream,
        default=("1.1.1.1", 53),
        help="Upstream DNS server as host[:port] (default: 1.1.1.1:53)",
    )
    parser.add_argument(
        "--blocklist",
        type=Path,
        default=None,
        help="Optional hosts-format blocklist file",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        help="Domain to allowlist (repeatable)",
    )
    parser.add_argument(
        "--db",
        default=":memory:",
        help="SQLite path for query statistics (default: :memory:)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Upstream query timeout in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--max-cache-entries",
        type=int,
        default=4096,
        help="Maximum cached DNS responses; 0 disables cache (default: 4096)",
    )
    parser.add_argument(
        "--max-concurrent",
        type=int,
        default=256,
        help="Maximum concurrent DNS requests (default: 256)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    allow_set = set(args.allow)
    if args.blocklist is not None:
        blocklist = Blocklist.from_hosts_file(args.blocklist, allowlist=allow_set)
    else:
        blocklist = Blocklist(allowlist=allow_set)
    stats = StatsDB(args.db)
    try:
        asyncio.run(
            run_server(
                host=args.host,
                port=args.port,
                blocklist=blocklist,
                upstream=args.upstream,
                stats=stats,
                upstream_timeout=args.timeout,
                max_cache_entries=args.max_cache_entries,
                max_concurrent=args.max_concurrent,
            )
        )
    except KeyboardInterrupt:
        pass
    finally:
        stats.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
