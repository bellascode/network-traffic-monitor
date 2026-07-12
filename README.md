# Network Traffic Monitor

A Python-based network traffic monitor built with Scapy. This project captures live network packets from a selected network interface, extracts safe packet metadata, applies optional IP/BPF filters, logs traffic to CSV and JSONL files, and provides basic traffic summary analysis.

> Safety note: Only use this tool on devices and networks you own or have explicit permission to monitor. This project is metadata-only and does not save packet payload contents.

---

## Features

- Live packet capture from a selected network interface
- Metadata-only packet parsing
- IPv4 and IPv6 support
- TCP, UDP, ICMP, and ICMPv6 detection
- Source and destination IP logging
- Source and destination port logging
- Packet size logging
- TCP flag logging
- DNS query name extraction when available
- BPF capture filtering
- Include/exclude IP and CIDR filtering
- CSV logging
- JSON Lines logging
- Summary statistics after each capture
- Basic log analysis script

---

## Project Structure

```text
network-traffic-monitor/
├── config/
│   └── filters.example.json
├── logs/
│   └── .gitkeep
├── scripts/
│   └── analyse_logs.py
├── src/
│   └── network_monitor/
│       ├── __init__.py
│       ├── cli.py
│       ├── filtering.py
│       ├── log_writer.py
│       ├── packet_parser.py
│       └── stats.py
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── run_ntm.py
└── README.md
```

---

## How It Works

The program uses Scapy to sniff packets from a network interface. Each packet is passed through a parser that extracts metadata such as:

- timestamp
- network interface
- IP version
- source IP
- destination IP
- protocol
- source port
- destination port
- packet length
- TTL or hop limit
- TCP flags
- DNS query names when present

The program then applies optional IP filtering and writes matching packet metadata to log files.

The overall flow is:

```text
Scapy sniff()
    ↓
parse_packet()
    ↓
IPFilter.allowed()
    ↓
TrafficLogWriter.write()
    ↓
TrafficStats.mark_logged()
```

---

## Requirements

- Python 3.10 or newer
- Scapy
- Administrator/root privileges for packet capture

On macOS, packet capture usually requires `sudo`.

---

## Setup

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Upgrade packaging tools:

```bash
python -m pip install --upgrade pip setuptools wheel
```

Install the project:

```bash
python -m pip install -e .
```

If the installed `ntm` shortcut has import issues, this project also includes `run_ntm.py`, which directly runs the monitor from the source folder.

---

## Running on macOS

List available interfaces:

```bash
sudo .venv/bin/python run_ntm.py --list-ifaces
```

On most Macs, the Wi-Fi interface is:

```text
en0
```

Run a 60-second capture on `en0`:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --duration 60
```

While the monitor is running, generate traffic in another terminal:

```bash
ping -c 4 8.8.8.8
curl https://example.com
```

After the capture finishes, the program prints a summary and writes logs to the `logs/` folder.

---

## Example Live Output

```text
Starting Network Traffic Monitor
  Interface: en0
  BPF filter: ip or ip6
  Include IPs/CIDRs: none
  Exclude IPs/CIDRs: none
  CSV log: logs/traffic.csv
  JSONL log: logs/traffic.jsonl
Press Ctrl+C to stop.

2026-07-11T14:55:48.324582+00:00 TCP      192.168.1.10:56483 -> 13.67.9.5:443 54B (flags=A)
2026-07-11T14:55:48.951680+00:00 UDP      192.168.1.20:21024 -> 192.168.1.255:43562 486B
2026-07-11T14:55:49.293071+00:00 UDP      2001:db8::1234:53461 -> 2001:db8::5678:443 104B
```

---

## Log Files

The monitor writes two log files:

```text
logs/traffic.csv
logs/traffic.jsonl
```

The CSV file can be opened in Excel, Numbers, Google Sheets, or viewed directly in the terminal:

```bash
head logs/traffic.csv
```

Example CSV columns:

```text
timestamp_utc,interface,ip_version,src_ip,dst_ip,protocol,src_port,dst_port,length_bytes,ttl,tcp_flags,dns_query
```

---

## Useful Commands

Capture all IPv4 and IPv6 traffic for 60 seconds:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --duration 60
```

Run quietly and only print the final summary:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --duration 60 --quiet
```

Capture only TCP traffic:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --bpf "tcp" --duration 60
```

Capture only DNS traffic:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --bpf "udp port 53" --duration 60
```

Capture traffic involving a local subnet:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --include-ip 192.168.1.0/24 --duration 60
```

Exclude a router or specific IP:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --include-ip 192.168.1.0/24 --exclude-ip 192.168.1.1 --duration 60
```

Use the example config file:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --config config/filters.example.json --duration 60
```

---

## Configuration File

Example config file:

```json
{
  "include_ips": ["192.168.1.0/24"],
  "exclude_ips": ["192.168.1.1"],
  "bpf_filter": "ip or ip6"
}
```

The config supports:

- `include_ips`: only log packets where the source or destination matches one of these IPs/CIDR ranges
- `exclude_ips`: drop packets where the source or destination matches one of these IPs/CIDR ranges
- `bpf_filter`: low-level capture filter passed to Scapy

---

## Analyzing Logs

The project includes a basic log analysis script:

```bash
python scripts/analyse_logs.py
```

Example output:

```text
Top protocols:
  TCP: 1084
  UDP: 627
  ICMP: 8
  ICMPv6: 7

Top source IPs:
  192.168.1.10: 817
  192.168.1.20: 186

Top destination IPs:
  192.168.1.10: 731
  8.8.8.8: 50

Top destination ports:
  443: 857
  53: 25
```

This helps identify the most common protocols, endpoints, and destination ports in a capture.

---

## Cleaning Logs

To remove old logs before a fresh demo:

```bash
rm logs/traffic.csv logs/traffic.jsonl
```

If the files were created with `sudo`, fix ownership first:

```bash
sudo chown -R "$USER":staff logs
```

Or remove them with:

```bash
sudo rm logs/traffic.csv logs/traffic.jsonl
```

---

## Important GitHub Note

Real packet logs should not be committed to GitHub because they may contain private network metadata such as IP addresses and port activity.

This repository ignores generated logs:

```text
logs/*.csv
logs/*.jsonl
```

The `logs/.gitkeep` file is included only so the empty `logs/` directory appears in the repository.

---

## Troubleshooting

### `ModuleNotFoundError: No module named 'network_monitor'`

Use the included runner:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --duration 60
```

This bypasses the installed shortcut and loads the source package directly.

### `Permission error`

Packet capture usually requires elevated privileges.

Use:

```bash
sudo .venv/bin/python run_ntm.py --iface en0 --duration 60
```

### `Interface not found`

List available interfaces:

```bash
sudo .venv/bin/python run_ntm.py --list-ifaces
```

On macOS, use `en0` for Wi-Fi instead of `eth0`.

### No packets appear

Create traffic while the monitor is running:

```bash
ping -c 4 8.8.8.8
curl https://example.com
```

Then check the logs:

```bash
ls -lh logs
head logs/traffic.csv
```

---

## Skills Demonstrated

This project demonstrates:

- Python programming
- Network traffic analysis
- Packet parsing with Scapy
- Command-line interface design
- File logging with CSV and JSONL
- IP and CIDR filtering
- BPF filtering
- Basic cybersecurity monitoring concepts
- Data analysis with Python counters
- Git/GitHub project organization

---

## Disclaimer

This tool is intended for educational, defensive, and authorized monitoring purposes only. Do not use it to monitor networks, devices, or users without permission.
