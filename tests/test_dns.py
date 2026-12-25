"""Tests for Mini DNS Sinkhole."""

import asyncio
import socket
import sqlite3
import struct
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blocklist import Blocklist
from forwarder import ForwardFSM, ForwardState, forward_dns, forward_tcp, forward_udp
from parse import (
    MAX_UDP_PAYLOAD,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_OPT,
    build_blocked_response,
    decode_name,
    extract_min_ttl,
    get_edns_udp_size,
    is_query,
    parse_question,
    truncate_udp_response,
)
from server import (
    QueryFSM,
    QueryState,
    SinkholeProtocol,
    SinkholeResolver,
    build_arg_parser,
    parse_upstream,
    run_server,
    run_tcp_server,
)
from stats import StatsDB


def make_query(
    domain: str,
    qtype: int = QTYPE_A,
    tx_id: int = 0x1234,
    qclass: int = 1,
    edns_udp_size: int | None = None,
) -> bytes:
    arcount = 1 if edns_udp_size is not None else 0
    header = struct.pack(">HHHHHH", tx_id, 0x0100, 1, 0, 0, arcount)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = labels + struct.pack(">HH", qtype, qclass)
    if edns_udp_size is None:
        return header + question
    # OPT pseudo-RR: root name (0x00), type=41, class=udp_size, ttl=0, rdlen=0
    opt_rr = b"\x00" + struct.pack(">HHIH", QTYPE_OPT, edns_udp_size, 0, 0)
    return header + question + opt_rr


def make_a_response(
    query: bytes,
    ip: str = "93.184.216.34",
    ttl: int = 45,
    tc: bool = False,
    rcode: int = 0,
    answer_count: int = 1,
) -> bytes:
    tx_id, _, _, qclass, q_end = parse_question(query)
    flags = 0x8180 | (0x0200 if tc else 0) | (rcode & 0x000F)
    header = struct.pack(">HHHHHH", tx_id, flags, 1, answer_count, 0, 0)
    ans = b"".join(
        struct.pack(">HHHIH", 0xC00C, QTYPE_A, qclass, ttl, 4) + socket.inet_aton(ip)
        for _ in range(answer_count)
    )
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

    # Multi-hop valid compression pointer: "sub" -> "example.com" at offset 12
    base_name = b"\x07example\x03com\x00"
    compressed_name = b"\x03sub\xc0\x0c"
    comp_pkt = struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + base_name + compressed_name
    decoded, end_off = decode_name(comp_pkt, 12 + len(base_name))
    assert decoded == "sub.example.com"
    assert end_off == len(comp_pkt)

    # Pointer loop detection (0xC00C pointing to itself at offset 12)
    loop_pkt = struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    with pytest.raises(ValueError, match="loop"):
        decode_name(loop_pkt, 12)

    # Negative and out-of-bounds offsets
    with pytest.raises(ValueError, match="out of bounds"):
        decode_name(pkt, -1)
    with pytest.raises(ValueError, match="out of bounds"):
        decode_name(pkt, len(pkt))


def test_build_blocked_response_echoes_qclass_and_aaaa_empty():
    pkt_ch = make_query("ads.example.com", QTYPE_A, tx_id=0x4444, qclass=3)
    resp_ch = build_blocked_response(pkt_ch)
    _, _, _, _, q_end = parse_question(resp_ch)
    _name_ptr, rtype, rclass, _ttl, rdlen = struct.unpack(">HHHIH", resp_ch[q_end : q_end + 12])
    assert (rtype, rclass, rdlen) == (QTYPE_A, 3, 4)

    pkt_aaaa = make_query("ads.example.com", QTYPE_AAAA, tx_id=0x5555)
    resp_aaaa = build_blocked_response(pkt_aaaa)
    _, _, qd, an, _, _ = struct.unpack(">HHHHHH", resp_aaaa[:12])
    assert qd == 1 and an == 0


def test_extract_min_ttl_rejects_errors_tc_and_malformed():
    q = make_query("example.com", QTYPE_A, tx_id=0x1111)
    # Valid response
    assert extract_min_ttl(make_a_response(q, ttl=120)) == 120
    # Non-zero RCODEs (SERVFAIL=2, NXDOMAIN=3, REFUSED=5) must return 0
    assert extract_min_ttl(make_a_response(q, ttl=120, rcode=2)) == 0
    assert extract_min_ttl(make_a_response(q, ttl=120, rcode=3)) == 0
    assert extract_min_ttl(make_a_response(q, ttl=120, rcode=5)) == 0
    # Truncated response (TC=1) must return 0
    assert extract_min_ttl(make_a_response(q, ttl=120, tc=True)) == 0
    # Query packet (QR=0) must return 0
    assert extract_min_ttl(q) == 0
    # Short or truncated RDATA / unparseable packet must return 0
    assert extract_min_ttl(b"\x00\x01") == 0
    valid = make_a_response(q, ttl=120)
    assert extract_min_ttl(valid[:-2]) == 0
    # Corrupted compression pointer in question section
    corrupt = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    assert extract_min_ttl(corrupt) == 0


def test_edns_and_udp_truncation():
    q_plain = make_query("big.example.com", QTYPE_A, tx_id=0x2222)
    q_edns = make_query("big.example.com", QTYPE_A, tx_id=0x2222, edns_udp_size=4096)
    assert get_edns_udp_size(q_plain) is None
    assert get_edns_udp_size(q_edns) == 4096

    big_resp = make_a_response(q_plain, ip="192.0.2.1", ttl=60, answer_count=40)
    assert len(big_resp) > MAX_UDP_PAYLOAD

    truncated = truncate_udp_response(big_resp, max_size=MAX_UDP_PAYLOAD)
    assert len(truncated) <= MAX_UDP_PAYLOAD
    tx_id, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", truncated[:12])
    assert tx_id == 0x2222
    assert (flags & 0x0200) != 0  # TC=1
    assert (qd, an, ns, ar) == (1, 0, 0, 0)
    # Question section preserved cleanly
    _, qname, qtype, qclass, q_end = parse_question(truncated)
    assert (qname, qtype, qclass) == ("big.example.com", QTYPE_A, 1)
    assert q_end == len(truncated)


def test_blocklist_hosts_parsing_suffix_allowlist_and_empty_inputs(tmp_path: Path):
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

    # Empty / dot-only strings must be ignored
    before_domains = set(bl.domains)
    before_allow = set(bl.allowlist)
    bl.block("")
    bl.block("...")
    bl.block("   ")
    bl.allow("")
    bl.allow("...")
    assert bl.domains == before_domains
    assert bl.allowlist == before_allow


def test_stats_db_close_and_context_manager():
    with StatsDB() as stats:
        stats.record("127.0.0.1", "example.com", False)
        assert stats.top_domains(5) == [("example.com", 1)]
    # Calling close() again is idempotent
    stats.close()
    with pytest.raises(sqlite3.ProgrammingError):
        stats.record("127.0.0.1", "after-close.test", False)


def test_fsm_transitions():
    qfsm = QueryFSM()
    assert qfsm.state == QueryState.RECEIVED
    qfsm.transition(QueryState.PARSED)
    qfsm.transition(QueryState.FORWARDING)
    qfsm.transition(QueryState.RESPONDED)
    with pytest.raises(ValueError, match="Illegal query transition"):
        qfsm.transition(QueryState.PARSED)

    ffsm = ForwardFSM()
    assert ffsm.state == ForwardState.IDLE
    ffsm.transition(ForwardState.UDP_SENT)
    ffsm.transition(ForwardState.TCP_FALLBACK)
    ffsm.transition(ForwardState.COMPLETED)
    with pytest.raises(ValueError, match="Illegal forward transition"):
        ffsm.transition(ForwardState.UDP_SENT)


def test_forward_tcp_validation_and_timeout():
    async def _run():
        mode = {"behavior": "ok"}

        async def mock_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                raw_len = await reader.readexactly(2)
                (qlen,) = struct.unpack(">H", raw_len)
                query = await reader.readexactly(qlen)
                beh = mode["behavior"]
                if beh == "ok":
                    resp = make_a_response(query, "203.0.113.10", ttl=60)
                    writer.write(struct.pack(">H", len(resp)) + resp)
                elif beh == "bad_txid":
                    resp = make_a_response(query, "203.0.113.10", ttl=60)
                    wrong = struct.pack(">H", 0x9999) + resp[2:]
                    writer.write(struct.pack(">H", len(wrong)) + wrong)
                elif beh == "qr_zero":
                    writer.write(struct.pack(">H", len(query)) + query)
                elif beh == "short_len":
                    writer.write(struct.pack(">H", 4) + b"abcd")
                elif beh == "incomplete":
                    writer.write(struct.pack(">H", 40) + b"short")
                elif beh == "slow":
                    await asyncio.sleep(0.5)
                await writer.drain()
            except (asyncio.IncompleteReadError, OSError):
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        srv = await asyncio.start_server(mock_tcp, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        q = make_query("tcp.example.com", QTYPE_A, tx_id=0x1357)
        try:
            resp = await forward_tcp(q, upstream=("127.0.0.1", port), timeout=1.0)
            assert resp[-4:] == socket.inet_aton("203.0.113.10")

            mode["behavior"] = "bad_txid"
            with pytest.raises(ValueError, match="TXID"):
                await forward_tcp(q, upstream=("127.0.0.1", port), timeout=1.0)

            mode["behavior"] = "qr_zero"
            with pytest.raises(ValueError, match="QR"):
                await forward_tcp(q, upstream=("127.0.0.1", port), timeout=1.0)

            mode["behavior"] = "short_len"
            with pytest.raises(ValueError, match="shorter than 12"):
                await forward_tcp(q, upstream=("127.0.0.1", port), timeout=1.0)

            mode["behavior"] = "incomplete"
            with pytest.raises(asyncio.IncompleteReadError):
                await forward_tcp(q, upstream=("127.0.0.1", port), timeout=1.0)

            mode["behavior"] = "slow"
            with pytest.raises(asyncio.TimeoutError):
                await forward_tcp(q, upstream=("127.0.0.1", port), timeout=0.05)
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run())


def test_forward_dns_tcp_fallback_on_tc():
    async def _run():
        loop = asyncio.get_running_loop()
        calls = {"udp": 0, "tcp": 0}

        class TruncatingUDP(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                calls["udp"] += 1
                self.transport.sendto(make_a_response(data, "198.51.100.1", ttl=30, tc=True), addr)

        async def full_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                (qlen,) = struct.unpack(">H", await reader.readexactly(2))
                query = await reader.readexactly(qlen)
                calls["tcp"] += 1
                resp = make_a_response(query, "198.51.100.2", ttl=30, tc=False)
                writer.write(struct.pack(">H", len(resp)) + resp)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        udp_transport, _ = await loop.create_datagram_endpoint(
            TruncatingUDP, local_addr=("127.0.0.1", 0)
        )
        port = udp_transport.get_extra_info("sockname")[1]
        tcp_srv = await asyncio.start_server(full_tcp, "127.0.0.1", port)
        try:
            q = make_query("fallback.example.com", QTYPE_A, tx_id=0x2468)
            resp = await forward_dns(q, upstream=("127.0.0.1", port), timeout=1.0)
            assert calls == {"udp": 1, "tcp": 1}
            assert resp[-4:] == socket.inet_aton("198.51.100.2")
        finally:
            tcp_srv.close()
            await tcp_srv.wait_closed()
            udp_transport.close()

    asyncio.run(_run())


def test_cache_hit_expiry_eviction_disabled_and_no_servfail_cache():
    async def _run():
        loop = asyncio.get_running_loop()
        upstream_calls = {"count": 0}
        behavior = {"rcode": 0, "ttl": 60}

        class MockUpstream(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                upstream_calls["count"] += 1
                resp = make_a_response(
                    data, "192.0.2.55", ttl=behavior["ttl"], rcode=behavior["rcode"]
                )
                self.transport.sendto(resp, addr)

        up_transport, _ = await loop.create_datagram_endpoint(
            MockUpstream, local_addr=("127.0.0.1", 0)
        )
        up_port = up_transport.get_extra_info("sockname")[1]
        try:
            # 1. Cache hit + TXID rewrite + eviction with max_cache_entries=2
            resolver = SinkholeResolver(
                Blocklist(),
                upstream=("127.0.0.1", up_port),
                upstream_timeout=1.0,
                max_cache_entries=2,
            )
            q1a = make_query("a.example.test", QTYPE_A, tx_id=0x0001)
            q1b = make_query("a.example.test", QTYPE_A, tx_id=0x0002)
            r1a = await resolver.resolve(q1a, "127.0.0.1")
            r1b = await resolver.resolve(q1b, "127.0.0.1")
            assert r1a is not None and r1b is not None
            assert upstream_calls["count"] == 1  # Second query served from cache
            assert struct.unpack(">H", r1b[:2])[0] == 0x0002

            # Force expiry and verify upstream is queried again
            key_a = ("a.example.test", QTYPE_A, 1)
            resolver.cache[key_a] = (time.monotonic() - 1.0, resolver.cache[key_a][1])
            await resolver.resolve(q1a, "127.0.0.1")
            assert upstream_calls["count"] == 2

            # Eviction when exceeding max_cache_entries=2
            await resolver.resolve(make_query("b.example.test", tx_id=0x0003), "127.0.0.1")
            await resolver.resolve(make_query("c.example.test", tx_id=0x0004), "127.0.0.1")
            assert len(resolver.cache) == 2
            assert key_a not in resolver.cache

            # 2. SERVFAIL must NOT be cached
            behavior["rcode"] = 2
            upstream_calls["count"] = 0
            q_sf = make_query("fail.example.test", tx_id=0x0005)
            await resolver.resolve(q_sf, "127.0.0.1")
            await resolver.resolve(q_sf, "127.0.0.1")
            assert upstream_calls["count"] == 2
            assert ("fail.example.test", QTYPE_A, 1) not in resolver.cache

            # 3. max_cache_entries <= 0 disables cache safely without StopIteration
            behavior["rcode"] = 0
            upstream_calls["count"] = 0
            no_cache_resolver = SinkholeResolver(
                Blocklist(),
                upstream=("127.0.0.1", up_port),
                upstream_timeout=1.0,
                max_cache_entries=0,
            )
            q_nc = make_query("nocache.example.test", tx_id=0x0006)
            await no_cache_resolver.resolve(q_nc, "127.0.0.1")
            await no_cache_resolver.resolve(q_nc, "127.0.0.1")
            assert upstream_calls["count"] == 2
            assert len(no_cache_resolver.cache) == 0
        finally:
            up_transport.close()

    asyncio.run(_run())


def test_udp_truncation_vs_edns_and_tcp_listener():
    async def _run():
        loop = asyncio.get_running_loop()

        class BigUDPUpstream(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                # Return TC=1 over UDP to trigger TCP fallback to big response
                self.transport.sendto(make_a_response(data, "198.51.100.9", ttl=60, tc=True), addr)

        async def big_tcp_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                (qlen,) = struct.unpack(">H", await reader.readexactly(2))
                query = await reader.readexactly(qlen)
                # 40 A records -> > 650 bytes (> 512)
                resp = make_a_response(query, "198.51.100.9", ttl=60, answer_count=40)
                writer.write(struct.pack(">H", len(resp)) + resp)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        up_udp, _ = await loop.create_datagram_endpoint(BigUDPUpstream, local_addr=("127.0.0.1", 0))
        up_port = up_udp.get_extra_info("sockname")[1]
        up_tcp = await asyncio.start_server(big_tcp_upstream, "127.0.0.1", up_port)

        stop_event = asyncio.Event()
        ready = asyncio.Event()
        bound: dict[str, tuple[str, int]] = {}

        def _on_ready(udp_addr: tuple[str, int], tcp_addr: tuple[str, int]) -> None:
            bound["udp"] = udp_addr
            bound["tcp"] = tcp_addr
            ready.set()

        stats = StatsDB()
        bl = Blocklist({"blocked.test"})
        server_task = asyncio.create_task(
            run_server(
                host="127.0.0.1",
                port=0,
                blocklist=bl,
                upstream=("127.0.0.1", up_port),
                stats=stats,
                upstream_timeout=1.0,
                stop_event=stop_event,
                on_ready=_on_ready,
            )
        )
        try:
            await asyncio.wait_for(ready.wait(), timeout=2.0)
            udp_port = bound["udp"][1]
            tcp_port = bound["tcp"][1]

            # Non-EDNS0 UDP client receives truncated response (<= 512, TC=1)
            q_plain = make_query("huge.good.test", QTYPE_A, tx_id=0x7001)
            r_udp_plain = await forward_udp(q_plain, upstream=("127.0.0.1", udp_port), timeout=1.0)
            assert len(r_udp_plain) <= MAX_UDP_PAYLOAD
            _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", r_udp_plain[:12])
            assert (flags & 0x0200) != 0 and qd == 1 and an == 0

            # EDNS0 UDP client advertising 4096 receives full >512 response from shared cache
            q_edns = make_query("huge.good.test", QTYPE_A, tx_id=0x7002, edns_udp_size=4096)
            r_udp_edns = await forward_udp(q_edns, upstream=("127.0.0.1", udp_port), timeout=1.0)
            assert len(r_udp_edns) > MAX_UDP_PAYLOAD
            _, flags_e, _, an_e, _, _ = struct.unpack(">HHHHHH", r_udp_edns[:12])
            assert (flags_e & 0x0200) == 0 and an_e == 40

            # TCP client receives full >512 response AND blocked query over same connection
            reader, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
            try:
                q_tcp1 = make_query("huge.good.test", QTYPE_A, tx_id=0x7003)
                writer.write(struct.pack(">H", len(q_tcp1)) + q_tcp1)
                await writer.drain()
                (rlen1,) = struct.unpack(">H", await reader.readexactly(2))
                r_tcp1 = await reader.readexactly(rlen1)
                assert len(r_tcp1) > MAX_UDP_PAYLOAD

                q_tcp2 = make_query("sub.blocked.test", QTYPE_A, tx_id=0x7004)
                writer.write(struct.pack(">H", len(q_tcp2)) + q_tcp2)
                await writer.drain()
                (rlen2,) = struct.unpack(">H", await reader.readexactly(2))
                r_tcp2 = await reader.readexactly(rlen2)
                assert r_tcp2[-4:] == socket.inet_aton("0.0.0.0")
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            stop_event.set()
            await server_task
            stats.close()
            up_tcp.close()
            await up_tcp.wait_closed()
            up_udp.close()

    asyncio.run(_run())


def test_standalone_run_tcp_server_and_cli_parsing():
    async def _run():
        stop_event = asyncio.Event()
        ready = asyncio.Event()
        addr_box: list[tuple[str, int]] = []

        def _on_ready(addr: tuple[str, int]) -> None:
            addr_box.append(addr)
            ready.set()

        bl = Blocklist({"sink.test"})
        task = asyncio.create_task(
            run_tcp_server(
                host="127.0.0.1",
                port=0,
                blocklist=bl,
                stop_event=stop_event,
                on_ready=_on_ready,
            )
        )
        try:
            await asyncio.wait_for(ready.wait(), timeout=2.0)
            q = make_query("ad.sink.test", QTYPE_A, tx_id=0x8888)
            resp = await forward_tcp(q, upstream=addr_box[0], timeout=1.0)
            assert resp[-4:] == socket.inet_aton("0.0.0.0")
        finally:
            stop_event.set()
            await task

    asyncio.run(_run())

    assert parse_upstream("8.8.8.8:5353") == ("8.8.8.8", 5353)
    assert parse_upstream("1.1.1.1") == ("1.1.1.1", 53)
    assert parse_upstream("[::1]:5300") == ("::1", 5300)
    args = build_arg_parser().parse_args(
        ["--host", "127.0.0.1", "--port", "5354", "--upstream", "9.9.9.9:53", "--max-cache-entries", "0"]
    )
    assert (args.host, args.port, args.upstream, args.max_cache_entries) == (
        "127.0.0.1",
        5354,
        ("9.9.9.9", 53),
        0,
    )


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
        proto: SinkholeProtocol | None = None

        def _factory() -> SinkholeProtocol:
            nonlocal proto
            proto = SinkholeProtocol(
                bl, stats=stats, upstream=("127.0.0.1", up_port), upstream_timeout=0.5
            )
            return proto

        sh_transport, _ = await loop.create_datagram_endpoint(
            _factory, local_addr=("127.0.0.1", 0)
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
            assert proto is not None and len(proto._tasks) == 0
        finally:
            if proto is not None:
                await proto.close()
            sh_transport.close()
            up_transport.close()
            stats.close()

    asyncio.run(_run())


def test_server_handles_malformed_upstream_and_bounded_concurrency():
    async def _run():
        loop = asyncio.get_running_loop()

        class TruncatingUDP(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(make_a_response(data, "198.51.100.1", ttl=30, tc=True), addr)

        async def broken_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                (qlen,) = struct.unpack(">H", await reader.readexactly(2))
                await reader.readexactly(qlen)
                # Send truncated frame to trigger IncompleteReadError in forward_tcp
                writer.write(struct.pack(">H", 64) + b"\x00\x01")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        up_udp, _ = await loop.create_datagram_endpoint(TruncatingUDP, local_addr=("127.0.0.1", 0))
        up_port = up_udp.get_extra_info("sockname")[1]
        up_tcp = await asyncio.start_server(broken_tcp, "127.0.0.1", up_port)
        try:
            resolver = SinkholeResolver(
                Blocklist(),
                upstream=("127.0.0.1", up_port),
                upstream_timeout=0.5,
                max_concurrent=1,
            )
            q = make_query("broken.upstream.test", QTYPE_A, tx_id=0x9001)
            # Must catch IncompleteReadError cleanly and return None
            assert await resolver.resolve(q, "127.0.0.1") is None

            # Bounded concurrency on UDP protocol drops excess tasks when at capacity
            proto = SinkholeProtocol(Blocklist(), upstream=("127.0.0.1", up_port), max_concurrent=1)
            gate = asyncio.Event()

            async def _stalled_handle(data, addr):
                await gate.wait()

            proto._handle = _stalled_handle  # type: ignore[method-assign]
            proto.datagram_received(q, ("127.0.0.1", 55555))
            proto.datagram_received(q, ("127.0.0.1", 55556))
            assert len(proto._tasks) == 1
            gate.set()
            await proto.close()
            assert len(proto._tasks) == 0
        finally:
            up_tcp.close()
            await up_tcp.wait_closed()
            up_udp.close()

    asyncio.run(_run())

