"""Tests for Mini DNS Sinkhole."""

import asyncio
import socket
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blocklist import Blocklist
from forwarder import forward_udp
from parse import (
    QTYPE_A,
    QTYPE_AAAA,
    build_blocked_response,
    decode_name,
    extract_min_ttl,
    is_query,
    parse_question,
)
from server import SinkholeProtocol
from stats import StatsDB


def make_query(domain: str, qtype: int = QTYPE_A, tx_id: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + labels + struct.pack(">HH", qtype, 1)


def make_a_response(query: bytes, ip: str = "93.184.216.34", ttl: int = 45, tc: bool = False) -> bytes:
    tx_id, _, _, _, q_end = parse_question(query)
    flags = 0x8180 | (0x0200 if tc else 0)
    header = struct.pack(">HHHHHH", tx_id, flags, 1, 1, 0, 0)
    ans = struct.pack(">HHHIH", 0xC00C, QTYPE_A, 1, ttl, 4) + socket.inet_aton(ip)
    return header + query[12:q_end] + ans


def test_parse_question_compression_and_blocked_response():
    pkt = make_query("www.example.com", QTYPE_A, tx_id=0xABCD)
    assert is_query(pkt) is True
    tx_id, qname, qtype, qclass, _ = parse_question(pkt)
    assert (tx_id, qname, qtype, qclass) == (0xABCD, "www.example.com", QTYPE_A, 1)

    resp = build_blocked_response(pkt)
    assert is_query(resp) is False
    assert extract_min_ttl(resp) == 60
    r_tx, r_flags, qd, an, _, _ = struct.unpack(">HHHHHH", resp[:12])
    assert r_tx == 0xABCD and (r_flags & 0x8000) == 0x8000 and qd == 1 and an == 1
    assert resp[-4:] == socket.inet_aton("0.0.0.0")

    # Pointer loop detection (0xC00C pointing to itself at offset 12)
    loop_pkt = struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    with pytest.raises(ValueError, match="loop"):
        decode_name(loop_pkt, 12)


def test_aaaa_blocked_returns_empty_noerror():
    pkt = make_query("ads.example.com", QTYPE_AAAA, tx_id=0x5555)
    resp = build_blocked_response(pkt)
    _, _, qd, an, _, _ = struct.unpack(">HHHHHH", resp[:12])
    assert qd == 1 and an == 0


def test_blocklist_hosts_parsing_suffix_and_allowlist(tmp_path: Path):
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "# comment\n0.0.0.0 0.0.0.0\n127.0.0.1 localhost\n0.0.0.0 ads.example.com tracker.net\n",
        encoding="utf-8",
    )
    bl = Blocklist.from_hosts_file(hosts, allowlist={"cdn.ads.example.com"})
    assert "0.0.0.0" not in bl.domains
    assert bl.is_blocked("ads.example.com") is True
    assert bl.is_blocked("sub.ads.example.com") is True
    assert bl.is_blocked("tracker.net") is True
    assert bl.is_blocked("cdn.ads.example.com") is False
    assert bl.is_blocked("example.com") is False


def test_parallel_50_queries_and_stats():
    async def _run():
        loop = asyncio.get_running_loop()

        class MockUpstream(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(make_a_response(data, "93.184.216.34", ttl=30), addr)

        up_transport, _ = await loop.create_datagram_endpoint(MockUpstream, local_addr=("127.0.0.1", 0))
        up_port = up_transport.get_extra_info("sockname")[1]

        stats = StatsDB()
        bl = Blocklist({"ads.bad.test"})
        sh_transport, _ = await loop.create_datagram_endpoint(
            lambda: SinkholeProtocol(bl, stats=stats, upstream=("127.0.0.1", up_port), upstream_timeout=0.5),
            local_addr=("127.0.0.1", 0),
        )
        sh_port = sh_transport.get_extra_info("sockname")[1]

        try:
            tasks = []
            for i in range(50):
                dom = "sub.ads.bad.test" if i % 2 == 0 else f"host{i % 5}.good.test"
                q = make_query(dom, QTYPE_A, tx_id=1000 + i)
                tasks.append(forward_udp(q, upstream=("127.0.0.1", sh_port), timeout=1.5))
            responses = await asyncio.gather(*tasks)
            assert len(responses) == 50
            assert responses[0][-4:] == socket.inet_aton("0.0.0.0")
            assert responses[1][-4:] == socket.inet_aton("93.184.216.34")
            assert stats.top_clients(5)[0] == ("127.0.0.1", 50)
            assert stats.top_domains(1)[0] == ("sub.ads.bad.test", 25)
        finally:
            sh_transport.close()
            up_transport.close()

    asyncio.run(_run())
