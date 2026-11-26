"""Extract hostnames from in-capture DNS, mDNS, and TLS SNI payloads.

Every function here returns empty/None on malformed input rather than raising —
a corrupt DNS or TLS packet must not abort the extractor.
"""

from __future__ import annotations

import socket

import dpkt

from .models import NameHint


def parse_dns_payload(payload: bytes, source: str) -> tuple[list[NameHint], bool]:
    """Parse a DNS wire-format payload.

    Returns (hints, is_response). Hints are only produced for responses; queries
    carry no answer records so we can't name an IP from them.
    """
    try:
        dns = dpkt.dns.DNS(payload)
    except Exception:
        return [], False

    is_response = (dns.qr == dpkt.dns.DNS_R)
    if not is_response:
        return [], False
    if not dns.qd:
        return [], True

    qd = dns.qd[0]
    qname = qd.name
    if isinstance(qname, (bytes, bytearray)):
        try:
            qname = qname.decode("ascii", errors="replace")
        except Exception:
            qname = ""
    if not qname:
        return [], True

    hints: list[NameHint] = []

    # A/AAAA answers: the query name applies to each answer IP.
    if qd.type in (dpkt.dns.DNS_A, dpkt.dns.DNS_AAAA):
        for rr in dns.an:
            ip = _rr_ip(rr)
            if ip:
                hints.append(NameHint(source=source, name=qname, ip=ip))

    # PTR answers: the queried IP (decoded from the reverse-arpa question) gets
    # the returned hostnames.
    elif qd.type == dpkt.dns.DNS_PTR:
        queried_ip = reverse_arpa(qname)
        if queried_ip:
            for rr in dns.an:
                if rr.type != dpkt.dns.DNS_PTR:
                    continue
                ptrname = getattr(rr, "ptrname", None)
                if isinstance(ptrname, (bytes, bytearray)):
                    try:
                        ptrname = ptrname.decode("ascii", errors="replace")
                    except Exception:
                        continue
                if ptrname:
                    hints.append(NameHint(source=source, name=ptrname, ip=queried_ip))

    return hints, True


def _rr_ip(rr) -> str | None:
    if rr.type == dpkt.dns.DNS_A:
        try:
            raw = rr.ip
        except AttributeError:
            return None
        if isinstance(raw, (bytes, bytearray)) and len(raw) == 4:
            return socket.inet_ntop(socket.AF_INET, bytes(raw))
        return None
    if rr.type == dpkt.dns.DNS_AAAA:
        try:
            raw = rr.ip
        except AttributeError:
            return None
        if isinstance(raw, (bytes, bytearray)) and len(raw) == 16:
            return socket.inet_ntop(socket.AF_INET6, bytes(raw))
        return None
    return None


def reverse_arpa(name: str) -> str | None:
    """'8.8.8.8.in-addr.arpa' -> '8.8.8.8'. None if not a well-formed reverse-arpa."""
    name = name.lower().rstrip(".")
    suffix = ".in-addr.arpa"
    if not name.endswith(suffix):
        return None
    prefix = name[: -len(suffix)]
    if not prefix:
        return None
    parts = prefix.split(".")
    if len(parts) != 4:
        return None
    try:
        octets = [int(p) for p in reversed(parts)]
    except ValueError:
        return None
    if any(o < 0 or o > 255 for o in octets):
        return None
    return ".".join(str(o) for o in octets)


def parse_sni_payload(payload: bytes) -> str | None:
    """Return the SNI hostname from a TLS ClientHello record, else None."""
    if len(payload) < 9:
        return None
    if payload[0] != 0x16:  # TLS handshake
        return None
    if payload[5] != 0x01:  # ClientHello
        return None
    try:
        offset = 5 + 4 + 2 + 32  # record hdr + hs hdr + version + random
        sid_len = payload[offset]
        offset += 1 + sid_len
        cs_len = (payload[offset] << 8) | payload[offset + 1]
        offset += 2 + cs_len
        comp_len = payload[offset]
        offset += 1 + comp_len
        if offset + 2 > len(payload):
            return None
        ext_total = (payload[offset] << 8) | payload[offset + 1]
        offset += 2
        ext_end = offset + ext_total
        if ext_end > len(payload):
            return None
        while offset + 4 <= ext_end:
            ext_type = (payload[offset] << 8) | payload[offset + 1]
            ext_len = (payload[offset + 2] << 8) | payload[offset + 3]
            offset += 4
            ext_data_end = offset + ext_len
            if ext_data_end > ext_end:
                return None
            if ext_type == 0x0000:  # server_name
                if ext_len < 5:
                    return None
                if payload[offset] != 0:  # host_name entry type
                    return None
                name_len = (payload[offset + 3] << 8) | payload[offset + 4]
                name_start = offset + 5
                if name_start + name_len > ext_data_end:
                    return None
                return payload[name_start : name_start + name_len].decode(
                    "ascii", errors="replace"
                )
            offset = ext_data_end
    except (IndexError, ValueError):
        return None
    return None