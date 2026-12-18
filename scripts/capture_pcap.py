#!/usr/bin/env python3
"""Capture raw packets on a lab interface to a classic pcap file.

This is the optional privileged half of the packet sensor.  It uses Linux
AF_PACKET and needs CAP_NET_RAW (root or a file capability).  It is intentionally
small: no BPF compiler, no promiscuous mode, no host-wide default, no external
interface.  Use it on loopback or a disposable lab bridge, then analyse the pcap
with the unprivileged reader.

Examples:
    sudo setcap cap_net_raw+ep "$(readlink -f .venv/bin/python)"
    .venv/bin/python scripts/capture_pcap.py --interface lo --out /tmp/lo.pcap
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from watchfire.pcap import (  # noqa: E402
    DEFAULT_MAX_PACKET_BYTES,
    PcapError,
    write_pcap_header,
    write_pcap_packet,
)

_SAFE_PREFIXES = ("lo", "veth", "docker", "br-", "virbr", "tap", "tun")


def _interface_allowed(name: str) -> bool:
    return any(name == prefix or name.startswith(prefix)
               for prefix in _SAFE_PREFIXES)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", default="lo",
                        help="lab interface (default lo; veth/docker/br/virbr/tap/tun allowed)")
    parser.add_argument("--out", type=Path, required=True,
                        help="output pcap path")
    parser.add_argument("--duration", type=float, default=10.0,
                        help="seconds to capture (0 = until Ctrl-C)")
    parser.add_argument("--max-packets", type=int, default=10000,
                        help="stop after this many packets")
    parser.add_argument("--snaplen", type=int, default=DEFAULT_MAX_PACKET_BYTES,
                        help="pcap snaplen")
    parser.add_argument("--allow-interface", action="store_true",
                        help="allow a non-lab interface name (explicit opt-in)")
    args = parser.parse_args(argv)

    if not _interface_allowed(args.interface) and not args.allow_interface:
        print(f"refusing interface {args.interface!r}; use --allow-interface "
              "for an explicit lab exception", file=sys.stderr)
        return 2
    if args.duration < 0 or args.max_packets < 1 or args.snaplen < 64:
        print("duration/max-packets/snaplen are out of bounds", file=sys.stderr)
        return 2

    if not hasattr(socket, "AF_PACKET"):
        print("AF_PACKET capture is Linux-only", file=sys.stderr)
        return 2
    count = 0
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                             socket.htons(0x0003))  # ETH_P_ALL
    except PermissionError as exc:
        print("capture needs CAP_NET_RAW; run in the lab with the capability "
              f"or as a dedicated capture user ({exc})", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"cannot open AF_PACKET: {exc}", file=sys.stderr)
        return 1
    try:
        sock.bind((args.interface, 0))
        sock.settimeout(0.5)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        with args.out.open("wb") as handle:
            write_pcap_header(handle, snaplen=args.snaplen)
            while True:
                if args.duration and time.monotonic() - started >= args.duration:
                    break
                if count >= args.max_packets:
                    break
                try:
                    data, _addr = sock.recvfrom(args.snaplen)
                except socket.timeout:
                    continue
                write_pcap_packet(handle, data)
                count += 1
                if count % 100 == 0:
                    handle.flush()
        print(f"captured {count} packet(s) on {args.interface} -> {args.out}")
        return 0
    except KeyboardInterrupt:
        print(f"stopped after {count} packet(s) -> {args.out}")
        return 130
    except (OSError, PcapError) as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
