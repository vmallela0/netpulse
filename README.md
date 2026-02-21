# 🔍 NetPulse

**Network Event Correlator & Incident Analyzer**

NetPulse is a zero-dependency Python CLI tool for network engineers and NOC teams.
It parses raw router/switch log files (Cisco IOS/IOS-XE, Juniper JunOS, syslog), 
correlates events into coherent incident windows, detects cascading failures, 
and generates human-readable incident reports with root-cause hints.

---

## Features

| Feature | Details |
|---|---|
| **Multi-format log parsing** | Cisco IOS/IOS-XE, Juniper JunOS, RFC3164 syslog |
| **Event detection** | BGP state changes, interface flaps, OSPF neighbor loss, route withdrawals/ads, CPU/memory alerts, config changes |
| **Incident correlation** | Sliding time-window grouping with configurable window |
| **Root-cause hints** | 7 heuristic patterns: link→BGP cascade, flap storm, CPU overload, config-triggered, multi-site, OSPF→BGP, and more |
| **Report formats** | Rich ANSI text, JSON, and dark-themed HTML |
| **Zero dependencies** | Pure Python stdlib — works anywhere Python 3.9+ is installed |

---

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/netpulse.git
cd netpulse
pip install -e .
```

Or from PyPI (when published):

```bash
pip install netpulse
```

---

## Quick Start

```bash
# Analyse a single log file
netpulse router.log

# Multiple files at once
netpulse core1.log core2.log edge.log

# JSON output
netpulse router.log --format json

# HTML report saved to file
netpulse router.log --format html --output incident-report.html

# Narrow correlation window (30s instead of default 120s)
netpulse router.log --window 30

# Only show HIGH and CRITICAL incidents
netpulse router.log --severity HIGH
```

---

## Example Output

```
════════════════════════════════════════════════════════════════════════
  NetPulse Incident Report
  Generated: 2024-02-21 19:55:00 UTC
════════════════════════════════════════════════════════════════════════

[HIGH]  INC-3A7F2C1E  Link + BGP cascade on core-router
  Time  : 10:00:00 → 10:00:20  (20s)
  Hosts : core-router
  IFaces: GigabitEthernet0/0
  Pfxs  : 192.0.2.0/24, 10.1.0.0/16
  Events: 5

  💡 Interface flap detected before BGP session drop — likely physical
     link issue or optic degradation triggered the routing protocol loss.

  Event Timeline:
    10:00:00  [HIGH    ]  LINK_DOWN          core-router
    10:00:05  [HIGH    ]  BGP_STATE_CHANGE   core-router
    10:00:10  [HIGH    ]  BGP_STATE_CHANGE   core-router
    10:00:15  [MEDIUM  ]  ROUTE_WITHDRAWAL   core-router
    10:00:20  [MEDIUM  ]  ROUTE_WITHDRAWAL   core-router
```

---

## Supported Log Formats

### Cisco IOS / IOS-XE
```
*Feb 21 19:45:00.123: %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down Hold Timer Expired
Feb 21 10:00:00 %LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to down
```

### Juniper JunOS
```
2024-02-21 19:45:03 core1 rpd[1234]: BGP peer 10.0.0.1 (Internal AS 65001) changed state from Established to Active
2024-02-21T09:00:00 router OSPF neighbor 10.10.10.1 state changed to Down
```

### Syslog (RFC 3164)
```
Feb 21 10:00:00 router BGP: withdraw 192.0.2.0/24 from peer 10.0.0.1
```

---

## CLI Reference

```
usage: netpulse [-h] [-f {text,json,html}] [-o FILE] [-w WINDOW]
                [-m MIN_EVENTS] [-H HOST] [-s SEVERITY] [-v]
                LOGFILE [LOGFILE ...]

Options:
  -f, --format      Output format: text|json|html  (default: text)
  -o, --output      Write output to FILE instead of stdout
  -w, --window      Correlation window in seconds  (default: 120)
  -m, --min-events  Minimum events per incident    (default: 2)
  -H, --host        Default hostname for unlabelled logs
  -s, --severity    Minimum severity: INFO|LOW|MEDIUM|HIGH|CRITICAL
  -v, --verbose     Enable DEBUG logging
  --version         Show version and exit
```

---

## Architecture

```
netpulse/
├── __init__.py       # Version
├── models.py         # NetworkEvent, IncidentWindow, Enums
├── parsers.py        # Cisco/Juniper/syslog log parsers
├── correlator.py     # Time-window correlation + root-cause heuristics
├── reporter.py       # Text / JSON / HTML renderers
└── cli.py            # argparse entry-point
```

---

## Development & Tests

```bash
pip install -e ".[dev]"
pytest
pytest --cov=netpulse --cov-report=term-missing
```

Tests cover:
- Timestamp parsing (Cisco, Juniper, syslog)
- BGP / interface / OSPF / route event detection
- Incident correlation windowing
- Root-cause hint heuristics
- All three report renderers
- CLI integration (text, JSON, HTML, file output, severity filter)

---

## Roadmap

- [ ] Real-time log tail / `--follow` mode
- [ ] SNMP trap input
- [ ] Slack / PagerDuty webhook notifications
- [ ] GeoIP overlay for BGP peer maps
- [ ] Prometheus metrics export

---

## License

MIT © NetPulse Contributors
