"""Asyncio upstream DNS forwarder over UDP with automatic TCP fallback on truncation."""

import asyncio
import struct
from enum import Enum


class ForwardState(Enum):
    IDLE = "idle"
    UDP_SENT = "udp_sent"
    TCP_FALLBACK = "tcp_fallback"
    COMPLETED = "completed"
    FAILED = "failed"


_FORWARD_TRANSITIONS: dict[ForwardState, frozenset[ForwardState]] = {
    ForwardState.IDLE: frozenset({ForwardState.UDP_SENT, ForwardState.FAILED}),
    ForwardState.UDP_SENT: frozenset(
        {ForwardState.TCP_FALLBACK, ForwardState.COMPLETED, ForwardState.FAILED}
    ),
    ForwardState.TCP_FALLBACK: frozenset({ForwardState.COMPLETED, ForwardState.FAILED}),
    ForwardState.COMPLETED: frozenset(),
    ForwardState.FAILED: frozenset(),
}


class ForwardFSM:
    """Explicit finite state machine for upstream UDP->TCP DNS forwarding."""

    def __init__(self) -> None:
        self._state = ForwardState.IDLE

    @property
    def state(self) -> ForwardState:
        return self._state

    def transition(self, next_state: ForwardState) -> ForwardState:
        if next_state not in _FORWARD_TRANSITIONS[self._state]:
            raise ValueError(f"Illegal forward transition: {self._state.value} -> {next_state.value}")
        self._state = next_state
        return self._state


class _UpstreamUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, expected_tx_id: int, fut: asyncio.Future[bytes]) -> None:
        self.expected_tx_id = expected_tx_id
        self.fut = fut

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < 12:
            return
        tx_id, flags = struct.unpack(">HH", data[:4])
        if tx_id == self.expected_tx_id and (flags & 0x8000) != 0:
            if not self.fut.done():
                self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)


async def forward_udp(
    packet: bytes, upstream: tuple[str, int] = ("1.1.1.1", 53), timeout: float = 2.0
) -> bytes:
    if len(packet) < 12:
        raise ValueError("DNS query packet shorter than 12 bytes")
    tx_id = struct.unpack(">H", packet[:2])[0]
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UpstreamUDPProtocol(tx_id, fut), remote_addr=upstream
    )
    try:
        transport.sendto(packet)
        async with asyncio.timeout(timeout):
            return await fut
    finally:
        transport.close()


async def forward_tcp(
    packet: bytes, upstream: tuple[str, int] = ("1.1.1.1", 53), timeout: float = 2.0
) -> bytes:
    if len(packet) < 12 or len(packet) > 65535:
        raise ValueError("DNS query packet length out of range")
    expected_tx_id = struct.unpack(">H", packet[:2])[0]
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(upstream[0], upstream[1])
            writer.write(struct.pack(">H", len(packet)) + packet)
            await writer.drain()
            len_bytes = await reader.readexactly(2)
            (resp_len,) = struct.unpack(">H", len_bytes)
            if resp_len < 12:
                raise ValueError("DNS TCP response shorter than 12 bytes")
            resp = await reader.readexactly(resp_len)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    resp_tx_id, resp_flags = struct.unpack(">HH", resp[:4])
    if resp_tx_id != expected_tx_id:
        raise ValueError("DNS TCP response TXID mismatch")
    if (resp_flags & 0x8000) == 0:
        raise ValueError("DNS TCP response missing QR bit")
    return resp


async def forward_dns(
    packet: bytes, upstream: tuple[str, int] = ("1.1.1.1", 53), timeout: float = 2.0
) -> bytes:
    """Query upstream via UDP, falling back to TCP if the TC (truncated) bit is set."""
    fsm = ForwardFSM()
    try:
        fsm.transition(ForwardState.UDP_SENT)
        resp = await forward_udp(packet, upstream=upstream, timeout=timeout)
        if len(resp) >= 4:
            flags = struct.unpack(">H", resp[2:4])[0]
            if flags & 0x0200:  # TC == 1
                fsm.transition(ForwardState.TCP_FALLBACK)
                resp = await forward_tcp(packet, upstream=upstream, timeout=timeout)
        fsm.transition(ForwardState.COMPLETED)
        return resp
    except BaseException:
        if fsm.state not in (ForwardState.COMPLETED, ForwardState.FAILED):
            fsm.transition(ForwardState.FAILED)
        raise
