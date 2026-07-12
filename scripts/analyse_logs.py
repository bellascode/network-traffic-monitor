from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

LOG_PATH = Path("logs/traffic.csv")


def main() -> None:
    if not LOG_PATH.exists():
        print(f"No log file found at {LOG_PATH}")
        return

    protocol_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    destination_counts: Counter[str] = Counter()
    destination_port_counts: Counter[str] = Counter()

    with LOG_PATH.open("r", encoding="utf-8", newline="") as file_obj:
        reader = csv.DictReader(file_obj)

        for row in reader:
            protocol_counts[row["protocol"]] += 1
            source_counts[row["src_ip"]] += 1
            destination_counts[row["dst_ip"]] += 1

            dst_port = row.get("dst_port", "")
            if dst_port:
                destination_port_counts[dst_port] += 1

    print("\nTop protocols:")
    for protocol, count in protocol_counts.most_common(10):
        print(f"  {protocol}: {count}")

    print("\nTop source IPs:")
    for ip, count in source_counts.most_common(10):
        print(f"  {ip}: {count}")

    print("\nTop destination IPs:")
    for ip, count in destination_counts.most_common(10):
        print(f"  {ip}: {count}")

    print("\nTop destination ports:")
    for port, count in destination_port_counts.most_common(10):
        print(f"  {port}: {count}")


if __name__ == "__main__":
    main()