from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

DEFAULT_FIELDS = [
    "timestamp_utc",
    "interface",
    "ip_version",
    "src_ip",
    "dst_ip",
    "protocol",
    "src_port",
    "dst_port",
    "length_bytes",
    "ttl",
    "tcp_flags",
    "dns_query",
]


class TrafficLogWriter:
    """Write packet records to CSV and/or JSON Lines files."""

    def __init__(
        self,
        csv_path: Path | None = Path("logs/traffic.csv"),
        jsonl_path: Path | None = Path("logs/traffic.jsonl"),
        fields: list[str] | None = None,
    ) -> None:
        self.fields = fields or DEFAULT_FIELDS
        self._csv_file = None
        self._csv_writer = None
        self._jsonl_file = None

        if csv_path is not None:
            csv_path = Path(csv_path)
            csv_path.parent.mkdir(parents=True, exist_ok=True)
            should_write_header = not csv_path.exists() or csv_path.stat().st_size == 0
            self._csv_file = csv_path.open("a", newline="", encoding="utf-8", buffering=1)
            self._csv_writer = csv.DictWriter(self._csv_file, fieldnames=self.fields)
            if should_write_header:
                self._csv_writer.writeheader()

        if jsonl_path is not None:
            jsonl_path = Path(jsonl_path)
            jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            self._jsonl_file = jsonl_path.open("a", encoding="utf-8", buffering=1)

    def write(self, record: Any) -> None:
        data = record.to_dict() if hasattr(record, "to_dict") else dict(record)

        if self._csv_writer is not None:
            row = {field: _csv_value(data.get(field)) for field in self.fields}
            self._csv_writer.writerow(row)

        if self._jsonl_file is not None:
            json.dump(data, self._jsonl_file, ensure_ascii=False)
            self._jsonl_file.write("\n")

    def close(self) -> None:
        if self._csv_file is not None:
            self._csv_file.close()
            self._csv_file = None
            self._csv_writer = None

        if self._jsonl_file is not None:
            self._jsonl_file.close()
            self._jsonl_file = None

    def __enter__(self) -> "TrafficLogWriter":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _csv_value(value: Any) -> Any:
    return "" if value is None else value