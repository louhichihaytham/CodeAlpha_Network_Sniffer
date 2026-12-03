# Packet monitor

A network packet sniffer built on [scapy](https://scapy.net) with a live web dashboard and basic attack detection.
It captures traffic on one interface and shows throughput, protocol mix, top talkers, domains seen and a searchable
packet table in your browser.

> **Use responsibly.** Only capture traffic on networks you own or are explicitly authorised to monitor.
> Captures can contain passwords and personal data.

## Features

- Live dashboard: traffic chart, protocol breakdown, top senders/receivers, busiest ports and conversations
- Decodes Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS, HTTP requests and TLS SNI
- Clickable packet table with filtering and a hex dump of each packet
- Alerts for port scans, SYN floods, ARP spoofing and unusually long DNS names
- Pause, clear, CSV export, optional `.pcap` output for Wireshark
- Works offline (no CDN assets); binds to localhost by default

## Install

```bash
git clone https://github.com/louhichihaytham/CodeAlpha_Network_Sniffer.git
cd packet-monitor
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

On Windows, also install [Npcap](https://npcap.com).

## Run

Capturing needs elevated privileges. With a virtualenv, call its Python explicitly:

```bash
sudo .venv/bin/python -m packet_monitor -i eth0
# then open http://127.0.0.1:8080
```

| Option         | Meaning                                                      |
| -------------- | ------------------------------------------------------------ |
| `-i, --iface`  | Interface to capture on                                      |
| `-f, --filter` | BPF capture filter, e.g. `"tcp port 443"` or `"not port 22"` |
| `-p, --port`   | Dashboard port (default 8080)                                |
| `--host`       | Dashboard bind address (default `127.0.0.1`)                 |
| `-w, --pcap`   | Also write every packet to a pcap file                       |

## Project layout

```
packet_monitor/
  cli.py        argument parsing, starts the sniffer and the web server
  parser.py     scapy packet -> flat dict (protocols, DNS, HTTP, TLS SNI, hexdump)
  monitor.py    thread-safe store, statistics and alert detection
  server.py     Flask app and JSON API
  config.py     thresholds and lookup tables
  templates/    dashboard HTML
  static/       dashboard CSS and JavaScript
tests/          pytest suite (no root needed)
```

## API

| Endpoint                             | Returns                               |
| ------------------------------------ | ------------------------------------- |
| `GET /api/stats`                     | Counters, timeline, top lists, alerts |
| `GET /api/packets?since=ID`          | Packets newer than `ID`               |
| `GET /api/packet/ID`                 | One packet with hex dump              |
| `POST /api/pause`, `POST /api/clear` | Toggle capture, reset data            |
| `GET /api/export.csv`                | Buffered packets as CSV               |

## Detection thresholds

Edit `packet_monitor/config.py`:

| Alert          | Default trigger                                           |
| -------------- | --------------------------------------------------------- |
| Port scan      | 20 distinct destination ports from one source within 10 s |
| SYN flood      | 300 SYN-only packets in one second                        |
| ARP spoofing   | An IP address announced by a different MAC than before    |
| DNS tunnelling | DNS name longer than 60 characters                        |

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Limitations

- Python-based capture drops packets at very high rates; use a BPF filter on busy links.
- Detection is heuristic and meant for learning and lab use, not as an IDS replacement.
- The dashboard has no authentication. Do not expose it to untrusted networks.
