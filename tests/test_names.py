"""End-to-end tests for batch 2: in-capture names from DNS/mDNS/SNI."""

from __future__ import annotations

import json
import struct

import pytest

from helpers import _eth, _ipv4, _pcap


# --- packet builders -------------------------------------------------------

def _dns_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _dns_query(name: str, qtype: int) -> bytes:
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return hdr + _dns_name(name) + struct.pack("!HH", qtype, 1)


def _dns_response(name: str, qtype: int, answers: list[tuple[int, bytes]]) -> bytes:
    hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, len(answers), 0, 0)
    q = _dns_name(name) + struct.pack("!HH", qtype, 1)
    an = b""
    for atype, rdata in answers:
        an += b"\xc0\x0c"  # compression pointer back to qname
        an += struct.pack("!HHIH", atype, 1, 300, len(rdata)) + rdata
    return hdr + q + an


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _tls_client_hello(sni: str) -> bytes:
    nb = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(nb)) + nb
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x00" * 32               # version + random
    body += b"\x00"                                  # session_id_len
    body += struct.pack("!H", 2) + b"\x00\x2f"       # cipher_suites
    body += b"\x01\x00"                              # compression_methods
    body += struct.pack("!H", len(ext_sni)) + ext_sni
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16" + b"\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _tcp(sport: int, dport: int, payload: bytes) -> bytes:
    # 20-byte TCP header, data offset = 5
    return struct.pack("!HHIIHHHH", sport, dport, 1, 0, 0x5000, 8192, 0, 0) + payload


def _capture(path, packets):
    path.write_bytes(_pcap([(1_700_000_000, 0, p) for p in packets]))
    return path


# --- extract / aggregate ---------------------------------------------------

def _run(path):
    from pcapscope.aggregate import Aggregator
    from pcapscope.extract import extract_record, MalformedPacket
    from pcapscope.reader import open_capture

    agg = Aggregator()
    for pkt in open_capture(path):
        try:
            rec = extract_record(pkt.timestamp, pkt.raw_bytes, pkt.linktype)
        except MalformedPacket:
            continue
        if rec is not None:
            agg.add(rec)
    return {s.ip: s for s in agg.results()}


def test_dns_ptr_names_queried_ip(tmp_path):
    # 8.8.8.8.in-addr.arpa PTR dns.google; the packet's own src/dst don't
    # need to be 8.8.8.8 — the name is attributed to the queried IP.
    dns = _dns_response(
        "8.8.8.8.in-addr.arpa", 12,
        [(12, _dns_name("dns.google"))],
    )
    frame = _eth(0x0800, _ipv4(
        bytes([10, 0, 0, 1]), bytes([8, 8, 8, 8]), 17, _udp(53000, 53, dns),
    ))
    stats = _run(_capture(tmp_path / "ptr.pcap", [frame]))
    # 8.8.8.8 appears as dst, so it has stats; the PTR answer names it.
    assert stats["8.8.8.8"].names["dns"] == {"dns.google"}


def test_dns_a_response_names_answer_ips(tmp_path):
    dns = _dns_response(
        "google.com", 1,
        [(1, bytes([8, 8, 8, 8])), (1, bytes([8, 8, 4, 4]))],
    )
    frame = _eth(0x0800, _ipv4(
        bytes([8, 8, 8, 8]), bytes([10, 0, 0, 1]), 17, _udp(53, 53000, dns),
    ))
    stats = _run(_capture(tmp_path / "a.pcap", [frame]))
    # 8.8.8.8 is src; both answer IPs are named, but only 8.8.8.8 has stats
    # in this capture, so 8.8.4.4 is dropped (correct — no packets for it).
    assert stats["8.8.8.8"].names["dns"] == {"google.com"}
    assert "8.8.4.4" not in stats


def test_mdns_names_use_mdns_source(tmp_path):
    dns = _dns_response(
        "printer.local", 1,
        [(1, bytes([192, 168, 1, 50]))],
    )
    frame = _eth(0x0800, _ipv4(
        bytes([192, 168, 1, 50]), bytes([192, 168, 1, 10]), 17, _udp(5353, 5353, dns),
    ))
    stats = _run(_capture(tmp_path / "mdns.pcap", [frame]))
    assert stats["192.168.1.50"].names["mdns"] == {"printer.local"}


def test_tls_sni_names_dst(tmp_path):
    ch = _tls_client_hello("dns.google")
    frame = _eth(0x0800, _ipv4(
        bytes([10, 0, 0, 1]), bytes([8, 8, 8, 8]), 6, _tcp(51000, 443, ch),
    ))
    stats = _run(_capture(tmp_path / "sni.pcap", [frame]))
    assert stats["8.8.8.8"].names["sni"] == {"dns.google"}


# --- formatters / CLI ------------------------------------------------------

def test_json_always_has_names_key(sample_pcap, capsys):
    from pcapscope.cli import main
    rc = main([str(sample_pcap), "--format", "json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    for ip in parsed["ips"]:
        assert "names" in ip
        assert "names_overflow" in ip


def test_cli_names_flag_adds_table_column(sample_pcap, capsys):
    from pcapscope.cli import main
    rc = main([str(sample_pcap), "--names"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "names" in out  # column header present


def test_public_ips_named_counts_capture_names(tmp_path, capsys):
    dns = _dns_response(
        "8.8.8.8.in-addr.arpa", 12,
        [(12, _dns_name("dns.google"))],
    )
    frame = _eth(0x0800, _ipv4(
        bytes([10, 0, 0, 1]), bytes([8, 8, 8, 8]), 17, _udp(53000, 53, dns),
    ))
    path = _capture(tmp_path / "named.pcap", [frame])
    from pcapscope.cli import main
    rc = main([str(path), "--format", "json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    # 8.8.8.8 is public and has a capture name → 1 of 1.
    assert parsed["summary"]["public_ips_total"] == 1
    assert parsed["summary"]["public_ips_named"] == 1


# --- caps and rdns interaction --------------------------------------------

def test_max_names_per_ip():
    from pcapscope.aggregate import MAX_NAMES_PER_IP, Aggregator
    from pcapscope.models import NameHint, PacketRecord

    agg = Aggregator()
    # Seed a packet so 8.8.8.8 has stats.
    agg.add(PacketRecord(1.0, "8.8.8.8", "10.0.0.1", "TCP", 10))
    # Then flood with hints for 8.8.8.8.
    for i in range(MAX_NAMES_PER_IP + 5):
        agg.add(PacketRecord(
            1.0, "8.8.8.8", "10.0.0.1", "TCP", 10,
            name_hints=[NameHint("dns", f"n{i}.example.", "8.8.8.8")],
        ))
    stats = {s.ip: s for s in agg.results()}
    s = stats["8.8.8.8"]
    assert len(s.names["dns"]) == MAX_NAMES_PER_IP
    assert s.names_overflow == 5


def test_rdns_skips_ips_with_capture_names(monkeypatch):
    import socket
    from pcapscope.enrich.rdns import ReverseDNSEnricher
    from pcapscope.models import IPStats

    calls: list[str] = []

    def fake_gethostbyaddr(ip):
        calls.append(ip)
        return (f"host-{ip}.example", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", fake_gethostbyaddr)

    named = IPStats(ip="8.8.8.8")
    named.names["sni"] = {"dns.google"}
    unnamed = IPStats(ip="1.1.1.1")

    enricher = ReverseDNSEnricher()
    enricher.prepare([named, unnamed])

    assert enricher.enrich("8.8.8.8") is None
    assert enricher.enrich("1.1.1.1") == {"rdns": "host-1.1.1.1.example"}
    assert calls == ["1.1.1.1"]


# --- known-answer ASN checks (skipped without GeoLite2) -------------------

def _has_asn_mmdb() -> bool:
    from pcapscope.datasets import mmdb_path
    return mmdb_path("asn") is not None


@pytest.mark.skipif(not _has_asn_mmdb(), reason="GeoLite2-ASN.mmdb not available")
@pytest.mark.parametrize("ip,expected_asn", [
    ("74.125.21.138", "AS15169"),   # Google
    ("172.67.75.39",  "AS13335"),   # Cloudflare
    ("20.190.147.8",  "AS8075"),    # Microsoft
])
def test_known_asn_answers(ip, expected_asn):
    from pcapscope.enrich.asn import ASNEnricher
    e = ASNEnricher()
    e.prepare([])
    result = e.enrich(ip)
    assert result is not None
    assert result["asn"] == expected_asn