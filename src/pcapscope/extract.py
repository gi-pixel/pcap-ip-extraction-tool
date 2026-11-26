"""Extract a PacketRecord from raw link-layer bytes."""

from __future__ import annotations

import socket

import dpkt

from .models import NameHint, PacketRecord
from .names import parse_dns_payload, parse_sni_payload

# Protocol numbers from IP headers.
_PROTO_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMP"}  # 58 = ICMPv6

ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_IPV6 = 0x86DD
ETH_TYPE_VLAN = 0x8100
ETH_TYPE_QINQ = 0x88A8

# dpkt.DLT_* values we support.
_SUPPORTED_LINKTYPES = {
    0,    # NULL / loopback (BSD)
    1,    # Ethernet
    101,  # RAW IP
    108,  # LOOP (OpenBSD)
    113,  # Linux SLL
}

_PROTO_PORT_OFFSETS = {6: 0, 17: 0}  # TCP, UDP: src and dst are the first 4 bytes


class UnsupportedLinktype(Exception):
    """Raised when the capture's link type is not supported."""

    def __init__(self, linktype: int) -> None:
        self.linktype = linktype
        super().__init__(f"unsupported link type {linktype}")


class MalformedPacket(Exception):
    """Raised when a packet's bytes cannot be parsed."""


def extract_record(
    timestamp: float, raw_bytes: bytes, linktype: int
) -> PacketRecord | None:
    """Parse one packet.

    Returns None for non-IP packets (ARP, etc.). Raises MalformedPacket for
    packets that are IP-shaped but cannot be parsed, so the caller can count
    them without crashing.
    """
    if linktype not in _SUPPORTED_LINKTYPES:
        raise UnsupportedLinktype(linktype)

    payload = _strip_link_layer(raw_bytes, linktype)
    if payload is None:
        return None
    if not payload:
        raise MalformedPacket("Empty IP payload after link-layer strip")

    version = payload[0] >> 4
    if version == 4:
        return _extract_ipv4(timestamp, payload)
    if version == 6:
        return _extract_ipv6(timestamp, payload)
    raise MalformedPacket(f"Unknown IP version nibble {version}")


def _strip_link_layer(raw: bytes, linktype: int) -> bytes | None:
    """Strip the link-layer header and return the IP payload (or None)."""
    if not raw:
        raise MalformedPacket("Empty packet")

    if linktype == 1:  # Ethernet
        return _strip_ethernet(raw)
    if linktype in (0, 108):  # NULL / LOOP
        if len(raw) < 4:
            raise MalformedPacket("Truncated loopback header")
        return raw[4:]
    if linktype == 101:  # RAW IP
        return raw
    if linktype == 113:  # Linux SLL (16-byte header)
        if len(raw) < 16:
            raise MalformedPacket("Truncated SLL header")
        proto = int.from_bytes(raw[14:16], "big")
        if proto not in (ETH_TYPE_IPV4, ETH_TYPE_IPV6):
            return None
        return raw[16:]
    raise MalformedPacket(f"Unsupported link type {linktype}")


def _strip_ethernet(raw: bytes) -> bytes | None:
    if len(raw) < 14:
        raise MalformedPacket("Truncated Ethernet header")
    ethertype = int.from_bytes(raw[12:14], "big")
    offset = 14
    # Handle 802.1Q / QinQ VLAN tags.
    while ethertype in (ETH_TYPE_VLAN, ETH_TYPE_QINQ):
        if len(raw) < offset + 4:
            raise MalformedPacket("Truncated VLAN tag")
        ethertype = int.from_bytes(raw[offset + 2 : offset + 4], "big")
        offset += 4
    if ethertype == ETH_TYPE_IPV4 or ethertype == ETH_TYPE_IPV6:
        return raw[offset:]
    return None  # ARP, etc.


def _extract_ipv4(timestamp: float, payload: bytes) -> PacketRecord:
    captured = len(payload)

    if captured < 20:
        raise MalformedPacket(
            f"IPv4 packet too short for header: {captured} bytes"
        )
    ihl = (payload[0] & 0x0F) * 4
    if ihl < 20:
        raise MalformedPacket(f"IPv4 IHL below minimum: {ihl} bytes")
    if ihl > captured:
        raise MalformedPacket(
            f"IPv4 header length {ihl} exceeds captured {captured} bytes"
        )

    try:
        ip = dpkt.ip.IP(payload)
    except Exception as exc:
        raise MalformedPacket(f"Malformed IPv4 packet: {exc}") from exc

    total_len = ip.len
    if total_len == 0:
        byte_count = captured
    elif total_len < ihl:
        raise MalformedPacket(
            f"IPv4 total length {total_len} below header length {ihl}"
        )
    else:
        byte_count = total_len

    src = socket.inet_ntop(socket.AF_INET, ip.src)
    dst = socket.inet_ntop(socket.AF_INET, ip.dst)
    protocol = _PROTO_NAMES.get(ip.p, "OTHER")

    src_port: int | None = None
    dst_port: int | None = None
    if ip.p in (6, 17) and not _is_non_first_fragment(ip):
        ports = _read_transport_ports(payload, ihl)
        if ports is not None:
            src_port, dst_port = ports

    name_hints: list[NameHint] = []
    is_dns_response = False
    is_client_hello = False
    if src_port is not None and dst_port is not None:
        name_hints, is_dns_response, is_client_hello = _names_from_transport(
            payload, ihl, ip.p, src_port, dst_port, dst
        )

    return PacketRecord(
        timestamp, src, dst, protocol, byte_count, src_port, dst_port,
        name_hints=name_hints,
        is_dns_response=is_dns_response,
        is_client_hello=is_client_hello,
    )


def _extract_ipv6(timestamp: float, payload: bytes) -> PacketRecord:
    captured = len(payload)
    if captured < 40:
        raise MalformedPacket(
            f"IPv6 packet too short for header: {captured} bytes"
        )

    try:
        ip6 = dpkt.ip6.IP6(payload)
    except Exception as exc:
        raise MalformedPacket(f"Malformed IPv6 packet: {exc}") from exc

    plen = ip6.plen
    byte_count = 40 + plen if plen > 0 else captured

    src = socket.inet_ntop(socket.AF_INET6, ip6.src)
    dst = socket.inet_ntop(socket.AF_INET6, ip6.dst)
    protocol = _PROTO_NAMES.get(ip6.p, "OTHER")

    src_port: int | None = None
    dst_port: int | None = None
    ext_len: int | None = None
    if ip6.p in (6, 17):
        ext_len = _ipv6_extension_header_length(payload, ip6.nxt)
        if ext_len is not None:
            ports = _read_transport_ports(payload, 40 + ext_len)
            if ports is not None:
                src_port, dst_port = ports

    name_hints: list[NameHint] = []
    is_dns_response = False
    is_client_hello = False
    if src_port is not None and dst_port is not None and ext_len is not None:
        name_hints, is_dns_response, is_client_hello = _names_from_transport(
            payload, 40 + ext_len, ip6.p, src_port, dst_port, dst
        )

    return PacketRecord(
        timestamp, src, dst, protocol, byte_count, src_port, dst_port,
        name_hints=name_hints,
        is_dns_response=is_dns_response,
        is_client_hello=is_client_hello,
    )


def _names_from_transport(
    payload: bytes,
    header_offset: int,
    protocol: int,
    src_port: int,
    dst_port: int,
    dst_ip: str,
) -> tuple[list[NameHint], bool, bool]:
    """Return (name_hints, is_dns_response, is_client_hello) for one packet."""
    hints: list[NameHint] = []
    is_dns_response = False
    is_client_hello = False

    if protocol == 17:  # UDP
        if 53 in (src_port, dst_port) or 5353 in (src_port, dst_port):
            source = "mdns" if 5353 in (src_port, dst_port) else "dns"
            dns_payload = payload[header_offset + 8:]  # UDP header is 8 bytes
            if dns_payload:
                hs, is_resp = parse_dns_payload(dns_payload, source)
                hints.extend(hs)
                is_dns_response = is_resp
    elif protocol == 6:  # TCP
        if dst_port == 443 and header_offset + 13 <= len(payload):
            tcp_data_off = (payload[header_offset + 12] >> 4) * 4
            if tcp_data_off < 20:
                tcp_data_off = 20
            tls_payload = payload[header_offset + tcp_data_off:]
            if tls_payload:
                sni = parse_sni_payload(tls_payload)
                if sni:
                    hints.append(NameHint("sni", sni, dst_ip))
                    is_client_hello = True

    return hints, is_dns_response, is_client_hello


def _is_non_first_fragment(ip: "dpkt.ip.IP") -> bool:
    """True if this IPv4 packet is a fragment and not the first fragment."""
    return ip.offset > 0


def _read_transport_ports(payload: bytes, offset: int) -> tuple[int, int] | None:
    """Read src and dst ports from a transport header at `offset` in `payload`.

    Returns None if fewer than 4 bytes are available (snaplen truncation).
    """
    if len(payload) < offset + 4:
        return None
    src_port = int.from_bytes(payload[offset : offset + 2], "big")
    dst_port = int.from_bytes(payload[offset + 2 : offset + 4], "big")
    return src_port, dst_port


def _ipv6_extension_header_length(payload: bytes, first_next_header: int) -> int | None:
    """Walk IPv6 extension headers starting at byte 40 and return total ext length.

    `first_next_header` is the value from the IPv6 fixed header (ip6.nxt).
    Returns 0 if no extension headers are present, or None if the walk runs
    out of captured bytes.
    """
    offset = 40
    nxt = first_next_header
    while True:
        if nxt in (6, 17, 58):
            return offset - 40
        if nxt == 44:  # Fragment header: 8 bytes fixed
            if len(payload) < offset + 8:
                return None
            frag_field = int.from_bytes(payload[offset + 2 : offset + 4], "big")
            if (frag_field >> 3) > 0:
                return None
            nxt = payload[offset]
            offset += 8
            continue
        if nxt == 51:  # Authentication Header
            if len(payload) < offset + 2:
                return None
            ah_len = (payload[offset + 1] + 2) * 4
            if len(payload) < offset + ah_len:
                return None
            nxt = payload[offset]
            offset += ah_len
            continue
        if nxt in (0, 43, 60):  # HBH, Routing, DestOpts
            if len(payload) < offset + 2:
                return None
            ext_len = (payload[offset + 1] + 1) * 8
            if len(payload) < offset + ext_len:
                return None
            nxt = payload[offset]
            offset += ext_len
            continue
        return None