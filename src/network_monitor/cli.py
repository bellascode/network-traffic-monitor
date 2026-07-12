from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from scapy.all import get_if_list, sniff
from scapy.error import Scapy_Exception

from .filtering import IPFilter
from .log_writer import TrafficLogWriter
from .packet_parser import PacketRecord, parse_packet
from .stats import TrafficStats


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args.list_ifaces:
        _print_interfaces()
        return 0

    try:
        config = _load_config(args.config)
        include_ips = [*config.get("include_ips", []), *args.include_ip]
        exclude_ips = [*config.get("exclude_ips", []), *args.exclude_ip]
        ip_filter = IPFilter.from_strings(include_ips, exclude_ips)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    bpf_filter = args.bpf if args.bpf is not None else config.get("bpf_filter", "ip or ip6")
    bpf_filter = bpf_filter.strip() or None
    jsonl_path = None if args.no_jsonl else args.jsonl
    stats = TrafficStats()

    print("Starting Network Traffic Monitor", file=sys.stderr)
    print(f"  Interface: {args.iface or 'Scapy default'}", file=sys.stderr)
    print(f"  BPF filter: {bpf_filter or 'none'}", file=sys.stderr)
    print(f"  Include IPs/CIDRs: {include_ips or 'none'}", file=sys.stderr)
    print(f"  Exclude IPs/CIDRs: {exclude_ips or 'none'}", file=sys.stderr)
    print(f"  CSV log: {args.csv if args.csv else 'disabled'}", file=sys.stderr)
    print(f"  JSONL log: {jsonl_path if jsonl_path else 'disabled'}", file=sys.stderr)
    print("Press Ctrl+C to stop.\n", file=sys.stderr)

    try:
        with TrafficLogWriter(csv_path=args.csv, jsonl_path=jsonl_path) as writer:

            def handle_packet(packet) -> None:
                stats.mark_seen()
                record = parse_packet(packet)

                if record is None:
                    stats.mark_filtered_out()
                    return

                if not ip_filter.allowed(record.src_ip, record.dst_ip):
                    stats.mark_filtered_out()
                    return

                stats.mark_logged(record)
                writer.write(record)

                if not args.quiet:
                    print(_format_live_line(record), flush=True)

            sniff(
                iface=args.iface,
                filter=bpf_filter,
                prn=handle_packet,
                store=False,
                count=args.count,
                timeout=args.duration,
            )

    except KeyboardInterrupt:
        print("\nStopped by user.", file=sys.stderr)
    except PermissionError as exc:
        print(
            "Permission error: packet capture usually requires Administrator/root privileges. "
            f"Details: {exc}",
            file=sys.stderr,
        )
        return 1
    except Scapy_Exception as exc:
        print(
            "Scapy error. Check your interface name, permissions, and BPF filter syntax. "
            f"Details: {exc}",
            file=sys.stderr,
        )
        return 1
    finally:
        print(stats.summary(top=args.top), file=sys.stderr)

    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ntm",
        description="Metadata-only Scapy network traffic monitor with IP filtering and logging.",
    )
    parser.add_argument(
        "--list-ifaces",
        action="store_true",
        help="List available capture interfaces and exit.",
    )
    parser.add_argument(
        "-i",
        "--iface",
        help="Capture interface, for example eth0, en0, wlan0, or a Windows adapter name.",
    )
    parser.add_argument(
        "--include-ip",
        action="append",
        default=[],
        help=(
            "Only log packets where source or destination matches this IP/CIDR. "
            "Repeat for multiple filters. Example: --include-ip 192.168.1.0/24"
        ),
    )
    parser.add_argument(
        "--exclude-ip",
        action="append",
        default=[],
        help=(
            "Drop packets where source or destination matches this IP/CIDR. "
            "Repeat for multiple filters. Example: --exclude-ip 192.168.1.1"
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="Optional JSON config file with include_ips, exclude_ips, and bpf_filter.",
    )
    parser.add_argument(
        "--bpf",
        help=(
            "Low-level BPF capture filter passed to Scapy. "
            "Default: 'ip or ip6'. Examples: 'tcp', 'udp port 53', 'host 8.8.8.8'"
        ),
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Stop after this many packets reach Scapy. Use 0 for unlimited. Default: 0.",
    )
    parser.add_argument(
        "--duration",
        type=int,
        help="Stop after this many seconds. Example: --duration 60",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        default=Path("logs/traffic.csv"),
        help="CSV output path. Default: logs/traffic.csv",
    )
    parser.add_argument(
        "--jsonl",
        type=Path,
        default=Path("logs/traffic.jsonl"),
        help="JSON Lines output path. Default: logs/traffic.jsonl",
    )
    parser.add_argument(
        "--no-jsonl",
        action="store_true",
        help="Disable JSON Lines logging.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Do not print each packet line to the terminal; still logs to files.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Number of top protocols/endpoints/conversations to print in the summary. Default: 5.",
    )
    return parser.parse_args(argv)


def _load_config(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}

    with path.open("r", encoding="utf-8") as file_obj:
        config = json.load(file_obj)

    if not isinstance(config, dict):
        raise ValueError("Config file must contain a JSON object.")

    for key in ("include_ips", "exclude_ips"):
        if key in config and not isinstance(config[key], list):
            raise ValueError(f"Config value {key!r} must be a list of IP/CIDR strings.")

    if "bpf_filter" in config and not isinstance(config["bpf_filter"], str):
        raise ValueError("Config value 'bpf_filter' must be a string.")

    return config


def _print_interfaces() -> None:
    print("Available interfaces:")
    for iface in get_if_list():
        print(f"  {iface}")


def _format_live_line(record: PacketRecord) -> str:
    src = _format_endpoint(record.src_ip, record.src_port)
    dst = _format_endpoint(record.dst_ip, record.dst_port)
    extra_parts = []

    if record.tcp_flags:
        extra_parts.append(f"flags={record.tcp_flags}")
    if record.dns_query:
        extra_parts.append(f"dns={record.dns_query}")

    extra = f" ({', '.join(extra_parts)})" if extra_parts else ""
    return (
        f"{record.timestamp_utc} {record.protocol:<8} "
        f"{src} -> {dst} {record.length_bytes}B{extra}"
    )


def _format_endpoint(ip: str, port: int | None) -> str:
    return f"{ip}:{port}" if port is not None else ip


if __name__ == "__main__":
    raise SystemExit(main())