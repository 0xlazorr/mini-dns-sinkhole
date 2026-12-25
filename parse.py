"""DNS wire-format parser, compression pointer decoder, TTL extractor, and response builder."""

import socket
import struct

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_OPT = 41
MAX_UDP_PAYLOAD = 512


def is_query(packet: bytes) -> bool:
    """Return True if packet is at least 12 bytes and has QR == 0 (query)."""
    if len(packet) < 12:
        return False
    flags = struct.unpack(">H", packet[2:4])[0]
    return (flags & 0x8000) == 0


def decode_name(packet: bytes, offset: int, max_jumps: int = 16) -> tuple[str, int]:
    """Decode a DNS domain name supporting RFC 1035 compression pointers."""
    if offset < 0 or offset >= len(packet):
        raise ValueError("DNS name offset out of bounds")

    labels: list[str] = []
    idx = offset
    end_offset: int | None = None
    jumps = 0
    total_len = 0

    while True:
        if idx < 0 or idx >= len(packet):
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


def get_edns_udp_size(packet: bytes) -> int | None:
    """Return EDNS0 requestor UDP payload size if an OPT record is present, else None."""
    if len(packet) < 12:
        return None
    _tx_id, _flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", packet[:12])
    if arcount == 0:
        return None

    idx = 12
    try:
        for _ in range(qdcount):
            _, idx = decode_name(packet, idx)
            if idx + 4 > len(packet):
                return None
            idx += 4

        for _ in range(ancount + nscount):
            _, idx = decode_name(packet, idx)
            if idx + 10 > len(packet):
                return None
            _rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", packet[idx : idx + 10])
            idx += 10
            if idx + rdlength > len(packet):
                return None
            idx += rdlength

        for _ in range(arcount):
            name, idx = decode_name(packet, idx)
            if idx + 10 > len(packet):
                return None
            rtype, rclass, _ttl, rdlength = struct.unpack(">HHIH", packet[idx : idx + 10])
            idx += 10
            if idx + rdlength > len(packet):
                return None
            idx += rdlength
            if rtype == QTYPE_OPT and name == "":
                return max(MAX_UDP_PAYLOAD, rclass)
    except (ValueError, struct.error):
        return None
    return None


def truncate_udp_response(response: bytes, max_size: int = MAX_UDP_PAYLOAD) -> bytes:
    """Truncate a DNS response exceeding max_size for UDP by setting TC=1 and preserving header+question."""
    if len(response) < 12:
        raise ValueError("DNS response shorter than 12 bytes")
    if len(response) <= max_size:
        return response

    tx_id, flags, qdcount, _an, _ns, _ar = struct.unpack(">HHHHHH", response[:12])
    trunc_flags = flags | 0x0200  # Set TC=1

    idx = 12
    try:
        for _ in range(qdcount):
            _, idx = decode_name(response, idx)
            if idx + 4 > len(response):
                raise ValueError("Truncated DNS question")
            idx += 4
    except (ValueError, struct.error):
        return struct.pack(">HHHHHH", tx_id, trunc_flags, 0, 0, 0, 0)

    if idx <= max_size:
        header = struct.pack(">HHHHHH", tx_id, trunc_flags, qdcount, 0, 0, 0)
        return header + response[12:idx]

    return struct.pack(">HHHHHH", tx_id, trunc_flags, 0, 0, 0, 0)


def extract_min_ttl(packet: bytes, default_ttl: int = 60, max_ttl: int = 3600) -> int:
    """Extract minimum RR TTL across Answer and Authority sections of a cacheable DNS response.

    Returns 0 for non-response packets, non-zero RCODE, truncated (TC=1), or unparseable packets.
    """
    if len(packet) < 12:
        return 0

    _tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", packet[:12])
    is_response = (flags & 0x8000) != 0
    is_truncated = (flags & 0x0200) != 0
    rcode = flags & 0x000F
    if not is_response or is_truncated or rcode != 0:
        return 0

    idx = 12
    try:
        for _ in range(qdcount):
            _, idx = decode_name(packet, idx)
            if idx + 4 > len(packet):
                return 0
            idx += 4

        ttls: list[int] = []
        for _ in range(ancount + nscount):
            _, idx = decode_name(packet, idx)
            if idx + 10 > len(packet):
                return 0
            _rtype, _rclass, ttl, rdlength = struct.unpack(">HHIH", packet[idx : idx + 10])
            idx += 10
            if idx + rdlength > len(packet):
                return 0
            idx += rdlength
            ttls.append(max(0, min(ttl, max_ttl)))

        for _ in range(arcount):
            _, idx = decode_name(packet, idx)
            if idx + 10 > len(packet):
                return 0
            rtype, _rclass, ttl, rdlength = struct.unpack(">HHIH", packet[idx : idx + 10])
            idx += 10
            if idx + rdlength > len(packet):
                return 0
            idx += rdlength
            # Check EDNS0 extended RCODE upper 8 bits in OPT TTL field
            if rtype == QTYPE_OPT and (ttl >> 24) != 0:
                return 0

        if ttls:
            return min(ttls)
        return max(0, min(default_ttl, max_ttl))
    except (ValueError, struct.error):
        return 0


def build_blocked_response(query_packet: bytes) -> bytes:
    """Build a DNS response returning 0.0.0.0 (for A) or empty NOERROR (for AAAA/other)."""
    tx_id, _qname, qtype, qclass, q_end = parse_question(query_packet)
    req_flags = struct.unpack(">H", query_packet[2:4])[0]
    rd = req_flags & 0x0100
    resp_flags = 0x8080 | rd
    question_section = query_packet[12:q_end]

    if qtype == QTYPE_A:
        header = struct.pack(">HHHHHH", tx_id, resp_flags, 1, 1, 0, 0)
        answer = struct.pack(">HHHIH", 0xC00C, QTYPE_A, qclass, 60, 4) + socket.inet_aton("0.0.0.0")
        return header + question_section + answer

    header = struct.pack(">HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + question_section
