"""DNS wire-format parser, compression pointer decoder, TTL extractor, and response builder."""

import socket
import struct

QTYPE_A = 1
QTYPE_AAAA = 28


def is_query(packet: bytes) -> bool:
    """Return True if packet is at least 12 bytes and has QR == 0 (query)."""
    if len(packet) < 12:
        return False
    flags = struct.unpack(">H", packet[2:4])[0]
    return (flags & 0x8000) == 0


def decode_name(packet: bytes, offset: int, max_jumps: int = 16) -> tuple[str, int]:
    """Decode a DNS domain name supporting RFC 1035 compression pointers."""
    labels: list[str] = []
    idx = offset
    end_offset: int | None = None
    jumps = 0
    total_len = 0

    while True:
        if idx >= len(packet):
            raise ValueError("Truncated DNS name")
        length = packet[idx]
        if length == 0:
            idx += 1
            if end_offset is None:
                end_offset = idx
            break

        top_bits = length & 0xC0
        if top_bits == 0xC0:
            if idx + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[idx + 1]
            if ptr < 12 or ptr >= len(packet):
                raise ValueError("Out-of-bounds DNS compression pointer")
            if end_offset is None:
                end_offset = idx + 2
            jumps += 1
            if jumps > max_jumps:
                raise ValueError("DNS compression pointer loop detected")
            idx = ptr
            continue

        if top_bits != 0:
            raise ValueError("Invalid DNS label length prefix bits")

        idx += 1
        if idx + length > len(packet):
            raise ValueError("Truncated DNS label")
        total_len += length + 1
        if total_len > 255:
            raise ValueError("DNS name exceeds maximum wire length")
        labels.append(packet[idx : idx + length].decode("ascii", errors="replace"))
        idx += length

    assert end_offset is not None
    return ".".join(labels).lower(), end_offset


def parse_question(packet: bytes) -> tuple[int, str, int, int, int]:
    """Parse DNS header + first question.

    Returns (tx_id, qname, qtype, qclass, question_end_offset).
    """
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")

    tx_id, _flags, qdcount, _an, _ns, _ar = struct.unpack(">HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS packet has no questions")

    qname, idx = decode_name(packet, 12)
    if idx + 4 > len(packet):
        raise ValueError("Truncated DNS question trailer")

    qtype, qclass = struct.unpack(">HH", packet[idx : idx + 4])
    idx += 4
    return tx_id, qname, qtype, qclass, idx


def extract_min_ttl(packet: bytes, default_ttl: int = 60, max_ttl: int = 3600) -> int:
    """Extract minimum RR TTL across Answer and Authority sections of a DNS response."""
    if len(packet) < 12:
        return 0
    _tx_id, _flags, qdcount, ancount, nscount, _arcount = struct.unpack(">HHHHHH", packet[:12])
    idx = 12
    try:
        for _ in range(qdcount):
            _, idx = decode_name(packet, idx)
            if idx + 4 > len(packet):
                return default_ttl
            idx += 4

        ttls: list[int] = []
        for _ in range(ancount + nscount):
            _, idx = decode_name(packet, idx)
            if idx + 10 > len(packet):
                break
            _rtype, _rclass, ttl, rdlength = struct.unpack(">HHIH", packet[idx : idx + 10])
            idx += 10
            if idx + rdlength > len(packet):
                break
            idx += rdlength
            ttls.append(max(0, min(ttl, max_ttl)))
        return min(ttls) if ttls else default_ttl
    except ValueError:
        return default_ttl


def build_blocked_response(query_packet: bytes) -> bytes:
    """Build a DNS response returning 0.0.0.0 (for A) or empty NOERROR (for AAAA/other)."""
    tx_id, _qname, qtype, _qclass, q_end = parse_question(query_packet)
    req_flags = struct.unpack(">H", query_packet[2:4])[0]
    rd = req_flags & 0x0100
    resp_flags = 0x8080 | rd
    question_section = query_packet[12:q_end]

    if qtype == QTYPE_A:
        header = struct.pack(">HHHHHH", tx_id, resp_flags, 1, 1, 0, 0)
        answer = struct.pack(">HHHIH", 0xC00C, QTYPE_A, 1, 60, 4) + socket.inet_aton("0.0.0.0")
        return header + question_section + answer

    header = struct.pack(">HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + question_section
