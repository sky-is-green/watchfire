"""Tests for the stdlib pcap reader and flow summarizer."""

from __future__ import annotations

import struct

import pytest

from watchfire.pcap import (
    LINKTYPE_ETHERNET,
    PcapError,
    read_pcap,
    summarize_flows,
    write_pcap_header,
    write_pcap_packet,
)


def _ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack(">H", ethertype) + payload


def _ipv4(payload: bytes, *, protocol: int, src: str, dst: str) -> bytes:
    return struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64,
        protocol, 0, bytes(map(int, src.split("."))),
        bytes(map(int, dst.split(".")))) + payload


def _tcp(payload: bytes, sport: int, dport: int, flags: int = 0x18) -> bytes:
    return struct.pack(
        ">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0,
    ) + payload


def _udp(payload: bytes, sport: int, dport: int) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def _http_request() -> bytes:
    return (
        b"GET /portal HTTP/1.1\r\n"
        b"Host: app.example.test\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"<html>hello</html>"
    )


def _dns_query() -> bytes:
    return (
        struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    )


def _tls_client_hello(host: str = "app.example.test") -> bytes:
    name = host.encode()
    sni_data = (
        struct.pack(">H", 3 + len(name))
        + b"\x00" + struct.pack(">H", len(name)) + name
    )
    sni_ext = struct.pack(">HH", 0, len(sni_data)) + sni_data
    body = (
        b"\x03\x03" + b"\x11" * 32
        + b"\x00"  # session id length
        + struct.pack(">H", 2) + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(sni_ext)) + sni_ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def _pcap(frames: list[bytes], *, endian: str = "<", nano: bool = False,
          linktype: int = LINKTYPE_ETHERNET) -> bytes:
    if endian == "<":
        magic = 0xA1B23C4D if nano else 0xA1B2C3D4
        header = struct.pack("<IHHIIII", magic, 2, 4, 0, 0, 65535, linktype)
    else:
        magic = 0xA1B23C4D if nano else 0xA1B2C3D4
        header = struct.pack(">IHHIIII", magic, 2, 4, 0, 0, 65535, linktype)
    out = bytearray(header)
    for index, frame in enumerate(frames):
        fraction = 500_000_000 if nano else 500_000
        out += struct.pack(endian + "IIII", 1000 + index, fraction,
                           len(frame), len(frame))
        out += frame
    return bytes(out)


def _write(tmp_path, data: bytes):
    path = tmp_path / "capture.pcap"
    path.write_bytes(data)
    return path


def test_http_request_and_flow_summary(tmp_path):
    frame = _ethernet(_ipv4(
        _tcp(_http_request(), 41000, 80), protocol=6,
        src="10.0.0.1", dst="10.0.0.2"))
    path = _write(tmp_path, _pcap([frame]))
    packets = list(read_pcap(path))
    assert len(packets) == 1
    packet = packets[0]
    assert packet.protocol == "tcp"
    assert packet.src_port == 41000
    assert packet.dst_port == 80
    assert packet.http is not None
    assert packet.http["method"] == "GET"
    assert packet.http["path"] == "/portal"
    assert packet.http["host"] == "app.example.test"
    assert packet.payload_text is None
    assert packet.payload_sha256

    flows = summarize_flows(iter(packets))
    assert len(flows) == 1
    assert flows[0]["apps"] == ["http"]
    assert flows[0]["hosts"] == ["app.example.test"]
    assert flows[0]["http_paths"] == ["/portal"]


def test_include_payload_is_bounded(tmp_path):
    frame = _ethernet(_ipv4(
        _tcp(_http_request(), 41000, 80), protocol=6,
        src="10.0.0.1", dst="10.0.0.2"))
    path = _write(tmp_path, _pcap([frame]))
    packet = next(read_pcap(path, include_payload=True, max_text_chars=20))
    assert packet.payload_text is not None
    assert len(packet.payload_text) == 20


def test_dns_query(tmp_path):
    frame = _ethernet(_ipv4(
        _udp(_dns_query(), 53000, 53), protocol=17,
        src="10.0.0.1", dst="10.0.0.2"))
    path = _write(tmp_path, _pcap([frame]))
    packet = next(read_pcap(path))
    assert packet.protocol == "udp"
    assert packet.dns is not None
    assert packet.dns["qname"] == "example.com"
    assert packet.dns["qtype"] == 1
    flow = summarize_flows(iter([packet]))[0]
    assert "dns" in flow["apps"]
    assert flow["dns_names"] == ["example.com"]


def test_tls_sni(tmp_path):
    frame = _ethernet(_ipv4(
        _tcp(_tls_client_hello(), 41000, 443), protocol=6,
        src="10.0.0.1", dst="10.0.0.2"))
    path = _write(tmp_path, _pcap([frame]))
    packet = next(read_pcap(path))
    assert packet.tls_sni == "app.example.test"
    flow = summarize_flows(iter([packet]))[0]
    assert flow["tls_snis"] == ["app.example.test"]


def test_big_endian_and_nanosecond_pcap(tmp_path):
    frame = _ethernet(_ipv4(
        _udp(_dns_query(), 53000, 53), protocol=17,
        src="10.0.0.1", dst="10.0.0.2"))
    path = _write(tmp_path, _pcap([frame], endian=">", nano=True))
    packet = next(read_pcap(path))
    assert packet.ts == 1000.5
    assert packet.dns["qname"] == "example.com"


def test_raw_linktype(tmp_path):
    packet = _ipv4(
        _udp(_dns_query(), 53000, 53), protocol=17,
        src="10.0.0.1", dst="10.0.0.2")
    path = _write(tmp_path, _pcap([packet], linktype=101))
    assert next(read_pcap(path)).dns["qname"] == "example.com"


def test_pcapng_and_truncation_rejected(tmp_path):
    pcapng = tmp_path / "capture.pcapng"
    pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    with pytest.raises(PcapError, match="pcapng"):
        list(read_pcap(pcapng))

    truncated = tmp_path / "truncated.pcap"
    truncated.write_bytes(_pcap([b"\x00" * 14])[:-2])
    with pytest.raises(PcapError, match="truncated"):
        list(read_pcap(truncated))


def test_packet_limit(tmp_path):
    frame = _ethernet(_ipv4(
        _udp(_dns_query(), 53000, 53), protocol=17,
        src="10.0.0.1", dst="10.0.0.2"))
    path = _write(tmp_path, _pcap([frame]))
    with pytest.raises(PcapError, match="exceeds limit"):
        list(read_pcap(path, max_packet_bytes=64))


def test_pcap_writer_round_trip(tmp_path):
    frame = _ethernet(_ipv4(
        _udp(_dns_query(), 53000, 53), protocol=17,
        src="10.0.0.1", dst="10.0.0.2"))
    path = tmp_path / "written.pcap"
    with path.open("wb") as handle:
        write_pcap_header(handle)
        write_pcap_packet(handle, frame, ts=1234.25)
    packet = next(read_pcap(path))
    assert packet.ts == 1234.25
    assert packet.dns["qname"] == "example.com"
