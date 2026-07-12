from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field

from .packet_parser import PacketRecord


@dataclass
class TrafficStats:
    start_time: float = field(default_factory=time.time)
    packets_seen: int = 0
    packets_logged: int = 0
    packets_filtered_out: int = 0
    bytes_logged: int = 0
    protocol_counts: Counter[str] = field(default_factory=Counter)
    endpoint_counts: Counter[str] = field(default_factory=Counter)
    conversation_counts: Counter[str] = field(default_factory=Counter)

    def mark_seen(self) -> None:
        self.packets_seen += 1

    def mark_filtered_out(self) -> None:
        self.packets_filtered_out += 1

    def mark_logged(self, record: PacketRecord) -> None:
        self.packets_logged += 1
        self.bytes_logged += record.length_bytes
        self.protocol_counts[record.protocol] += 1
        self.endpoint_counts[record.src_ip] += 1
        self.endpoint_counts[record.dst_ip] += 1
        self.conversation_counts[f"{record.src_ip} -> {record.dst_ip}"] += 1

    def summary(self, top: int = 5) -> str:
        elapsed = max(time.time() - self.start_time, 0.001)
        packets_per_second = self.packets_logged / elapsed

        lines = [
            "",
            "=== Capture summary ===",
            f"Runtime: {elapsed:.1f}s",
            f"Packets seen by sniffer: {self.packets_seen}",
            f"Packets logged: {self.packets_logged}",
            f"Packets filtered out: {self.packets_filtered_out}",
            f"Logged bytes: {_format_bytes(self.bytes_logged)}",
            f"Average logged rate: {packets_per_second:.2f} packets/s",
        ]

        lines.extend(_format_counter("Protocols", self.protocol_counts, top))
        lines.extend(_format_counter("Top endpoints", self.endpoint_counts, top))
        lines.extend(_format_counter("Top conversations", self.conversation_counts, top))
        return "\n".join(lines)


def _format_counter(title: str, counter: Counter[str], top: int) -> list[str]:
    lines = [f"\n{title}:"]
    if not counter:
        lines.append("  none")
        return lines

    for item, count in counter.most_common(top):
        lines.append(f"  {item}: {count}")
    return lines


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"