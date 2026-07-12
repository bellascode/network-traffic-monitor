from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from scapy.layers.dns import DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet


@dataclass(frozen=True)
class PacketRecord:
    timestamp_utc: str
    interface: str
    ip_version: int
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    length_bytes: int
    ttl: int | None
    tcp_flags: str
    dns_query: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_packet(packet: Packet) -> PacketRecord | None:
    """Convert a Scapy packet into safe, metadata-only fields.

    Returns None for non-IP packets. This intentionally does not extract or store
    payload bytes.
    """

    if IP in packet:
        ip_layer = packet[IP]
        ip_version = 4
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ttl = int(ip_layer.ttl) if ip_layer.ttl is not None else None
        next_proto = int(ip_layer.proto) if ip_layer.proto is not None else None
    elif IPv6 in packet:
        ip_layer = packet[IPv6]
        ip_version = 6
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ttl = int(ip_layer.hlim) if ip_layer.hlim is not None else None
        next_proto = int(ip_layer.nh) if ip_layer.nh is not None else None
    else:
        return None

    protocol, src_port, dst_port, tcp_flags = _transport_fields(
        packet, ip_version, next_proto
    )

    return PacketRecord(
        timestamp_utc=datetime.fromtimestamp(float(packet.time), tz=timezone.utc).isoformat(),
        interface=str(getattr(packet, "sniffed_on", "") or ""),
        ip_version=ip_version,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        length_bytes=len(packet),
        ttl=ttl,
        tcp_flags=tcp_flags,
        dns_query=_extract_dns_query(packet),
    )


def _transport_fields(
    packet: Packet,
    ip_version: int,
    next_proto: int | None,
) -> tuple[str, int | None, int | None, str]:
    if TCP in packet:
        tcp = packet[TCP]
        return "TCP", int(tcp.sport), int(tcp.dport), str(tcp.flags)

    if UDP in packet:
        udp = packet[UDP]
        return "UDP", int(udp.sport), int(udp.dport), ""

    if ICMP in packet:
        icmp = packet[ICMP]
        return "ICMP", None, None, f"type={int(icmp.type)},code={int(icmp.code)}"

    if ip_version == 6 and next_proto == 58:
        return "ICMPv6", None, None, ""

    if next_proto is None:
        return "UNKNOWN", None, None, ""

    if ip_version == 4:
        return f"IP_PROTO_{next_proto}", None, None, ""

    return f"IPV6_NH_{next_proto}", None, None, ""


def _extract_dns_query(packet: Packet) -> str:
    if DNSQR not in packet:
        return ""

    qname = packet[DNSQR].qname
    if isinstance(qname, bytes):
        qname = qname.decode("utf-8", errors="replace")

    return str(qname).rstrip(".")