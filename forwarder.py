"""Asyncio upstream DNS forwarder over UDP with automatic TCP fallback on truncation."""

import asyncio
import struct


class _UpstreamUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, expected_tx_id: int, fut: asyncio.Future[bytes]) -> None:
        self.expected_tx_id = expected_tx_id
        self.fut = fut

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) >= 2 and struct.unpack(">H", data[:2])[0] == self.expected_tx_id:
            if not self.fut.done():
                self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)


async def forward_udp(
    packet: bytes, upstream: tuple[str, int] = ("1.1.1.1", 53), timeout: float = 2.0
) -> bytes:
    tx_id = struct.unpack(">H", packet[:2])[0]
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UpstreamUDPProtocol(tx_id, fut), remote_addr=upstream
    )
    try:
        transport.sendto(packet)
        return await asyncio.wait_for(fut, timeout=timeout)
    finally:
        transport.close()


async def forward_tcp(
    packet: bytes, upstream: tuple[str, int] = ("1.1.1.1", 53), timeout: float = 2.0
) -> bytes:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(upstream[0], upstream[1]), timeout=timeout
    )
    try:
        writer.write(struct.pack(">H", len(packet)) + packet)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        (resp_len,) = struct.unpack(">H", len_bytes)
        return await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def forward_dns(
    packet: bytes, upstream: tuple[str, int] = ("1.1.1.1", 53), timeout: float = 2.0
) -> bytes:
    """Query upstream via UDP, falling back to TCP if the TC (truncated) bit is set."""
    resp = await forward_udp(packet, upstream=upstream, timeout=timeout)
    if len(resp) >= 4:
        flags = struct.unpack(">H", resp[2:4])[0]
        if flags & 0x0200:  # TC == 1
            return await forward_tcp(packet, upstream=upstream, timeout=timeout)
    return resp
