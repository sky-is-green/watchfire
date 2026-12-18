"""Minimal pcap reader and flow extractor.

This is the unprivileged half of the packet sensor: read a classic pcap file,
parse Ethernet/IPv4/IPv6/TCP/UDP and the common application hints (HTTP, DNS,
TLS SNI), and summarize flows.  It never captures packets itself and never
executes payloads.

Live capture is deliberately separate: ``scripts/capture_pcap.py`` writes pcap
with ``AF_PACKET`` and needs ``CAP_NET_RAW``.  Any pcap source (tcpdump,
dumpcap, tshark, Sniffnet, an ARTEX proxy) can feed this reader.
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Mapping

PCAP_MAGICS = {
    0xA1B2C3D4: (">", 1_000_000),
    0xD4C3B2A1: ("<", 1_000_000),
    0xA1B23C4D: (">", 1_000_000_000),
    0x4D3CB2A1: ("<", 1_000_000_000),
}
PCAPNG_MAGIC = 0x0A0D0D0A
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
DEFAULT_MAX_PACKETS = 1_000_000
DEFAULT_MAX_PACKET_BYTES = 262_144
DEFAULT_MAX_TEXT_CHARS = 2048
_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_IPV6 = 0x86DD
_ETHERTYPE_VLAN = 0x8100
_ETHERTYPE_QINQ = 0x88A8


class PcapError(ValueError):
    """A pcap file is malformed, unsupported, or too large."""


@dataclass(frozen=True)
class Packet:
    ts: float
    linktype: int
    src: str
    dst: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    length: int
    payload_length: int
    payload_sha256: str
    tcp_flags: int | None = None
    http: Mapping[str, Any] | None = None
    dns: Mapping[str, Any] | None = None
    tls_sni: str | None = None
    payload_text: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ts": self.ts,
            "linktype": self.linktype,
            "src": self.src,
            "dst": self.dst,
            "protocol": self.protocol,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "length": self.length,
            "payload_length": self.payload_length,
            "payload_sha256": self.payload_sha256,
        }
        if self.tcp_flags is not None:
            out["tcp_flags"] = self.tcp_flags
        if self.http is not None:
            out["http"] = dict(self.http)
        if self.dns is not None:
            out["dns"] = dict(self.dns)
        if self.tls_sni is not None:
            out["tls_sni"] = self.tls_sni
        if self.payload_text is not None:
            out["payload_text"] = self.payload_text
        return out


@dataclass
class Flow:
    src: str
    dst: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    packets: int = 0
    bytes: int = 0
    payload_bytes: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    apps: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    dns_names: set[str] = field(default_factory=set)
    tls_snis: set[str] = field(default_factory=set)
    http_methods: set[str] = field(default_factory=set)
    http_paths: set[str] = field(default_factory=set)
    http_status: set[int] = field(default_factory=set)
    payload_hashes: list[str] = field(default_factory=list)

    def add(self, packet: Packet) -> None:
        self.packets += 1
        self.bytes += packet.length
        self.payload_bytes += packet.payload_length
        self.first_ts = min(self.first_ts or packet.ts, packet.ts)
        self.last_ts = max(self.last_ts, packet.ts)
        if packet.http:
            self.apps.add("http")
            if packet.http.get("host"):
                self.hosts.add(str(packet.http["host"]))
            if packet.http.get("method"):
                self.http_methods.add(str(packet.http["method"]))
            if packet.http.get("path"):
                self.http_paths.add(str(packet.http["path"]))
            if packet.http.get("status"):
                self.http_status.add(int(packet.http["status"]))
        if packet.dns:
            self.apps.add("dns")
            if packet.dns.get("qname"):
                self.dns_names.add(str(packet.dns["qname"]))
        if packet.tls_sni:
            self.apps.add("tls")
            self.tls_snis.add(packet.tls_sni)
        if packet.payload_length and len(self.payload_hashes) < 16:
            self.payload_hashes.append(packet.payload_sha256)

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src, "dst": self.dst,
            "src_port": self.src_port, "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packets": self.packets, "bytes": self.bytes,
            "payload_bytes": self.payload_bytes,
            "first_ts": self.first_ts, "last_ts": self.last_ts,
            "apps": sorted(self.apps), "hosts": sorted(self.hosts),
            "dns_names": sorted(self.dns_names),
            "tls_snis": sorted(self.tls_snis),
            "http_methods": sorted(self.http_methods),
            "http_paths": sorted(self.http_paths),
            "http_status": sorted(self.http_status),
            "payload_hashes": list(self.payload_hashes),
        }


def write_pcap_header(handle: Any, *,
                      linktype: int = LINKTYPE_ETHERNET,
                      snaplen: int = DEFAULT_MAX_PACKET_BYTES) -> None:
    """Write a classic little-endian pcap global header."""
    if linktype not in (LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL):
        raise PcapError(f"unsupported linktype {linktype}")
    if snaplen < 64 or snaplen > DEFAULT_MAX_PACKET_BYTES:
        raise PcapError("snaplen is out of bounds")
    handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0,
                             snaplen, linktype))


def write_pcap_packet(handle: Any, data: bytes, *,
                      ts: float | None = None) -> None:
    """Write one packet record to a classic pcap stream."""
    if not isinstance(data, bytes):
        raise PcapError("packet data must be bytes")
    if len(data) > DEFAULT_MAX_PACKET_BYTES:
        raise PcapError("packet exceeds the classic pcap record limit")
    when = time.time() if ts is None else float(ts)
    seconds = int(when)
    microseconds = int((when - seconds) * 1_000_000)
    if microseconds >= 1_000_000:
        seconds += 1
        microseconds -= 1_000_000
    handle.write(struct.pack("<IIII", seconds, microseconds,
                             len(data), len(data)))
    handle.write(data)


def read_pcap(path: str | Path, *, max_packets: int = DEFAULT_MAX_PACKETS,
              max_packet_bytes: int = DEFAULT_MAX_PACKET_BYTES,
              include_payload: bool = False,
              max_text_chars: int = DEFAULT_MAX_TEXT_CHARS) -> Iterator[Packet]:
    """Yield parsed packets from a classic pcap file."""
    if max_packets < 1 or max_packet_bytes < 64 or max_text_chars < 1:
        raise PcapError("limits must be positive")
    target = Path(path)
    try:
        handle = target.open("rb")
    except OSError as exc:
        raise PcapError(f"cannot open {target}: {exc}") from exc
    with handle:
        header = handle.read(24)
        if len(header) != 24:
            raise PcapError("truncated pcap global header")
        magic = int.from_bytes(header[:4], "big")
        if magic == PCAPNG_MAGIC:
            raise PcapError("pcapng is not supported; convert to pcap")
        if magic not in PCAP_MAGICS:
            raise PcapError(f"unknown pcap magic 0x{magic:08x}")
        endian, divisor = PCAP_MAGICS[magic]
        version_major, version_minor, _zone, _sigfigs, snaplen, linktype = (
            struct.unpack(endian + "HHIIII", header[4:24]))
        if version_major != 2:
            raise PcapError(f"unsupported pcap version {version_major}.{version_minor}")
        limit = min(max_packet_bytes, snaplen or max_packet_bytes)
        for index in range(max_packets):
            packet_header = handle.read(16)
            if not packet_header:
                return
            if len(packet_header) != 16:
                raise PcapError("truncated packet header")
            ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(
                endian + "IIII", packet_header)
            if incl_len > limit:
                raise PcapError(
                    f"packet {index} length {incl_len} exceeds limit {limit}")
            data = handle.read(incl_len)
            if len(data) != incl_len:
                raise PcapError(f"truncated packet {index}")
            ts = ts_sec + ts_frac / divisor
            parsed = _parse_frame(data, linktype=linktype, ts=ts,
                                  include_payload=include_payload,
                                  max_text_chars=max_text_chars)
            if parsed is not None:
                yield parsed


def _parse_frame(data: bytes, *, linktype: int, ts: float,
                 include_payload: bool, max_text_chars: int) -> Packet | None:
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        offset = 12
        ethertype = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        while ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ):
            if len(data) < offset + 4:
                return None
            ethertype = int.from_bytes(data[offset + 2:offset + 4], "big")
            offset += 4
    elif linktype == LINKTYPE_RAW:
        offset = 0
        if not data:
            return None
        version = data[0] >> 4
        ethertype = _ETHERTYPE_IPV4 if version == 4 else (
            _ETHERTYPE_IPV6 if version == 6 else 0)
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None
        ethertype = int.from_bytes(data[14:16], "big")
        offset = 16
    else:
        return None
    if ethertype == _ETHERTYPE_IPV4:
        return _parse_ipv4(data[offset:], linktype=linktype, ts=ts,
                           include_payload=include_payload,
                           max_text_chars=max_text_chars)
    if ethertype == _ETHERTYPE_IPV6:
        return _parse_ipv6(data[offset:], linktype=linktype, ts=ts,
                           include_payload=include_payload,
                           max_text_chars=max_text_chars)
    return None


def _parse_ipv4(data: bytes, *, linktype: int, ts: float,
                include_payload: bool, max_text_chars: int) -> Packet | None:
    if len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or ihl > len(data):
        return None
    total_len = int.from_bytes(data[2:4], "big")
    if total_len < ihl:
        return None
    payload_end = min(len(data), total_len)
    protocol = data[9]
    fragment = int.from_bytes(data[6:8], "big")
    frag_offset = fragment & 0x1FFF
    src = str(ipaddress.IPv4Address(data[12:16]))
    dst = str(ipaddress.IPv4Address(data[16:20]))
    l4 = data[ihl:payload_end]
    if frag_offset:
        return Packet(ts=ts, linktype=linktype, src=src, dst=dst,
                      protocol="ipv4-fragment", src_port=None, dst_port=None,
                      length=total_len, payload_length=len(l4),
                      payload_sha256=_sha(l4))
    return _parse_l4(l4, protocol=protocol, src=src, dst=dst, ts=ts,
                     linktype=linktype, length=total_len,
                     include_payload=include_payload,
                     max_text_chars=max_text_chars)


def _parse_ipv6(data: bytes, *, linktype: int, ts: float,
                include_payload: bool, max_text_chars: int) -> Packet | None:
    if len(data) < 40:
        return None
    payload_len = int.from_bytes(data[4:6], "big")
    next_header = data[6]
    src = str(ipaddress.IPv6Address(data[8:24]))
    dst = str(ipaddress.IPv6Address(data[24:40]))
    offset = 40
    end = min(len(data), 40 + payload_len)
    for _ in range(8):
        if next_header in (0, 43, 60):  # hop-by-hop, routing, destination
            if end - offset < 2:
                return None
            length = (data[offset + 1] + 1) * 8
            next_header = data[offset]
            offset += length
            continue
        if next_header == 44:  # fragment
            if end - offset < 8:
                return None
            frag = int.from_bytes(data[offset + 2:offset + 4], "big")
            if frag & 0xFFF8:
                return Packet(ts=ts, linktype=linktype, src=src, dst=dst,
                              protocol="ipv6-fragment", src_port=None,
                              dst_port=None, length=40 + payload_len,
                              payload_length=max(0, end - offset),
                              payload_sha256=_sha(data[offset:end]))
            next_header = data[offset]
            offset += 8
            continue
        break
    l4 = data[offset:end]
    return _parse_l4(l4, protocol=next_header, src=src, dst=dst, ts=ts,
                     linktype=linktype, length=40 + payload_len,
                     include_payload=include_payload,
                     max_text_chars=max_text_chars)


def _parse_l4(data: bytes, *, protocol: int, src: str, dst: str, ts: float,
              linktype: int, length: int, include_payload: bool,
              max_text_chars: int) -> Packet | None:
    if protocol == 6:  # TCP
        if len(data) < 20:
            return None
        sport = int.from_bytes(data[0:2], "big")
        dport = int.from_bytes(data[2:4], "big")
        offset = (data[12] >> 4) * 4
        if offset < 20 or offset > len(data):
            return None
        flags = data[13]
        payload = data[offset:]
        return _packet(ts=ts, linktype=linktype, src=src, dst=dst,
                       protocol="tcp", sport=sport, dport=dport,
                       length=length, payload=payload, tcp_flags=flags,
                       include_payload=include_payload,
                       max_text_chars=max_text_chars)
    if protocol == 17:  # UDP
        if len(data) < 8:
            return None
        sport = int.from_bytes(data[0:2], "big")
        dport = int.from_bytes(data[2:4], "big")
        payload = data[8:]
        return _packet(ts=ts, linktype=linktype, src=src, dst=dst,
                       protocol="udp", sport=sport, dport=dport,
                       length=length, payload=payload, tcp_flags=None,
                       include_payload=include_payload,
                       max_text_chars=max_text_chars)
    if protocol == 1:  # ICMP
        return _packet(ts=ts, linktype=linktype, src=src, dst=dst,
                       protocol="icmp", sport=None, dport=None,
                       length=length, payload=data, tcp_flags=None,
                       include_payload=include_payload,
                       max_text_chars=max_text_chars)
    return _packet(ts=ts, linktype=linktype, src=src, dst=dst,
                   protocol=f"ip-{protocol}", sport=None, dport=None,
                   length=length, payload=data, tcp_flags=None,
                   include_payload=include_payload,
                   max_text_chars=max_text_chars)


def _packet(*, ts: float, linktype: int, src: str, dst: str, protocol: str,
            sport: int | None, dport: int | None, length: int, payload: bytes,
            tcp_flags: int | None, include_payload: bool,
            max_text_chars: int) -> Packet:
    http = _parse_http(payload) if protocol == "tcp" else None
    dns = _parse_dns(payload) if (protocol == "udp" and dport == 53) else None
    tls_sni = _parse_tls_sni(payload) if protocol == "tcp" else None
    text = None
    if include_payload and payload:
        text = payload.decode("utf-8", "replace")[:max_text_chars]
    return Packet(
        ts=ts, linktype=linktype, src=src, dst=dst, protocol=protocol,
        src_port=sport, dst_port=dport, length=length,
        payload_length=len(payload), payload_sha256=_sha(payload),
        tcp_flags=tcp_flags, http=http, dns=dns, tls_sni=tls_sni, payload_text=text)


def _parse_http(payload: bytes) -> Mapping[str, Any] | None:
    head = payload.split(b"\r\n\r\n", 1)[0]
    if not head:
        return None
    try:
        lines = head.decode("latin-1").split("\r\n")
    except UnicodeDecodeError:
        return None
    first = lines[0]
    if first.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ",
                         "HEAD ", "OPTIONS ", "TRACE ", "CONNECT ")):
        parts = first.split(" ")
        if len(parts) < 2:
            return None
        out: dict[str, Any] = {"kind": "request", "method": parts[0],
                               "path": parts[1]}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                if key.lower() == "host":
                    out["host"] = value.strip()[:255]
                elif key.lower() == "content-type":
                    out["content_type"] = value.strip()[:128]
        return out
    if first.startswith("HTTP/"):
        parts = first.split(" ")
        if len(parts) < 2 or not parts[1].isdigit():
            return None
        out = {"kind": "response", "status": int(parts[1])}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                if key.lower() == "content-type":
                    out["content_type"] = value.strip()[:128]
        return out
    return None


def _parse_dns(payload: bytes) -> Mapping[str, Any] | None:
    if len(payload) < 12:
        return None
    try:
        _ident, flags, qdcount, ancount, _ns, _ar = struct.unpack(
            ">HHHHHH", payload[:12])
        offset = 12
        names: list[str] = []
        for _ in range(min(qdcount, 4)):
            labels: list[str] = []
            for _ in range(16):
                if offset >= len(payload):
                    return None
                length = payload[offset]
                offset += 1
                if length == 0:
                    break
                if length & 0xC0:
                    return None
                if offset + length > len(payload):
                    return None
                labels.append(payload[offset:offset + length].decode(
                    "ascii", "replace"))
                offset += length
            names.append(".".join(labels))
        if offset + 4 > len(payload):
            return None
        qtype = int.from_bytes(payload[offset:offset + 2], "big")
    except (struct.error, ValueError):
        return None
    return {"qname": names[0] if names else "", "qtype": qtype,
            "query": bool(flags & 0x8000) is False, "answers": ancount}


def _parse_tls_sni(payload: bytes) -> str | None:
    if len(payload) < 5 or payload[0] != 0x16:
        return None
    record_len = int.from_bytes(payload[3:5], "big")
    if record_len + 5 > len(payload) or record_len < 4:
        return None
    handshake = payload[5:5 + record_len]
    if not handshake or handshake[0] != 0x01:
        return None
    try:
        body_len = int.from_bytes(handshake[1:4], "big")
        body = handshake[4:4 + body_len]
        if len(body) < 34:
            return None
        offset = 34  # version + random
        session_len = body[offset]
        offset += 1 + session_len
        if offset + 2 > len(body):
            return None
        cipher_len = int.from_bytes(body[offset:offset + 2], "big")
        offset += 2 + cipher_len
        if offset + 1 > len(body):
            return None
        compression_len = body[offset]
        offset += 1 + compression_len
        if offset + 2 > len(body):
            return None
        extensions_len = int.from_bytes(body[offset:offset + 2], "big")
        offset += 2
        end = min(len(body), offset + extensions_len)
        while offset + 4 <= end:
            ext_type = int.from_bytes(body[offset:offset + 2], "big")
            ext_len = int.from_bytes(body[offset + 2:offset + 4], "big")
            offset += 4
            if offset + ext_len > end:
                return None
            if ext_type == 0:
                data = body[offset:offset + ext_len]
                if len(data) < 5:
                    return None
                name_len = int.from_bytes(data[3:5], "big")
                if 5 + name_len > len(data):
                    return None
                return data[5:5 + name_len].decode("ascii", "replace")[:255]
            offset += ext_len
    except (IndexError, ValueError):
        return None
    return None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def summarize_flows(packets: Iterator[Packet]) -> list[dict[str, Any]]:
    flows: dict[tuple[Any, ...], Flow] = {}
    for packet in packets:
        key = (packet.src, packet.src_port, packet.dst, packet.dst_port,
               packet.protocol)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(src=packet.src, dst=packet.dst,
                        src_port=packet.src_port, dst_port=packet.dst_port,
                        protocol=packet.protocol)
            flows[key] = flow
        flow.add(packet)
    return [flow.to_dict() for flow in sorted(
        flows.values(), key=lambda item: (item.first_ts, item.src,
                                          item.src_port or 0))]
