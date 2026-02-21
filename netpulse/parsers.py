"""
Log parsers for Cisco IOS/IOS-XE, Juniper JunOS, and syslog formats.
Each parser returns a list of NetworkEvent objects.
"""

import re
import logging
from datetime import datetime
from typing import List, Optional, Tuple

from .models import NetworkEvent, EventType, EventSeverity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

# Cisco: *Feb 21 19:45:03.123:  or  Feb 21 19:45:03
_CISCO_TS_RE = re.compile(
    r"\*?(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?"
)

# Juniper: 2024-02-21 19:45:03 or 2024-02-21T19:45:03
_JUNIPER_TS_RE = re.compile(
    r"(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})[T ](?P<time>\d{2}:\d{2}:\d{2})"
)

# Syslog RFC3164: Feb 21 19:45:03
_SYSLOG_TS_RE = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)

_MONTH_MAP = {m: i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1
)}

def _parse_cisco_ts(s: str) -> Optional[datetime]:
    m = _CISCO_TS_RE.search(s)
    if not m:
        return None
    try:
        month = _MONTH_MAP.get(m.group("month"), 1)
        day   = int(m.group("day"))
        h, mi, sec = [int(x) for x in m.group("time").split(":")]
        # Use current year (logs rarely span year boundaries)
        year  = datetime.utcnow().year
        return datetime(year, month, day, h, mi, sec)
    except Exception:
        return None

def _parse_juniper_ts(s: str) -> Optional[datetime]:
    m = _JUNIPER_TS_RE.search(s)
    if not m:
        return None
    try:
        h, mi, sec = [int(x) for x in m.group("time").split(":")]
        return datetime(int(m.group("year")), int(m.group("month")),
                        int(m.group("day")), h, mi, sec)
    except Exception:
        return None

def _parse_syslog_ts(s: str) -> Optional[datetime]:
    m = _SYSLOG_TS_RE.search(s)
    if not m:
        return None
    try:
        month = _MONTH_MAP.get(m.group("month"), 1)
        day   = int(m.group("day"))
        h, mi, sec = [int(x) for x in m.group("time").split(":")]
        year  = datetime.utcnow().year
        return datetime(year, month, day, h, mi, sec)
    except Exception:
        return None

def _best_ts(line: str) -> Optional[datetime]:
    """Try all timestamp parsers and return the first match."""
    for fn in (_parse_juniper_ts, _parse_cisco_ts, _parse_syslog_ts):
        ts = fn(line)
        if ts:
            return ts
    return None

# ---------------------------------------------------------------------------
# Event pattern matchers
# ---------------------------------------------------------------------------

_PATTERNS: List[Tuple[re.Pattern, EventType, EventSeverity, str]] = [
    # BGP – match peer IP + state in any order (Cisco ADJCHANGE style)
    (re.compile(r"BGP[^:]*neighbor\s+(?P<peer>\d+\.\d+\.\d+\.\d+)\s+(?P<state>Established|Active|Idle|OpenSent|Connect|Down|Up)", re.I),
     EventType.BGP_STATE_CHANGE, EventSeverity.HIGH, "peer"),
    # BGP peer changed state (Juniper rpd style)
    (re.compile(r"BGP\s+peer\s+(?P<peer>\d+\.\d+\.\d+\.\d+).*changed\s+state\s+\w+\s+to\s+(?P<state>\w+)", re.I),
     EventType.BGP_STATE_CHANGE, EventSeverity.HIGH, "peer"),
    # Generic BGP neighbor with state keyword anywhere on line
    (re.compile(r"(?:BGP|bgp).*?(?P<peer>\d+\.\d+\.\d+\.\d+).*?\b(?P<state>Established|Active|Idle|OpenSent|Connect|Down)\b", re.I),
     EventType.BGP_STATE_CHANGE, EventSeverity.HIGH, "peer"),
    # Route withdrawal
    (re.compile(r"withdraw(?:al|n)?\s+(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+)", re.I),
     EventType.ROUTE_WITHDRAWAL, EventSeverity.MEDIUM, "prefix"),
    (re.compile(r"(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+).*\bwithdraw", re.I),
     EventType.ROUTE_WITHDRAWAL, EventSeverity.MEDIUM, "prefix"),
    # Route advertisement
    (re.compile(r"advertis.*(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+)", re.I),
     EventType.ROUTE_ADVERTISEMENT, EventSeverity.INFO, "prefix"),
    # Interface flap / link changes
    (re.compile(r"(?P<iface>(?:GigabitEthernet|FastEthernet|Ethernet|eth|ge-|xe-|et-)[\d/.:]+).*(?P<state>down|up)", re.I),
     EventType.INTERFACE_FLAP, EventSeverity.HIGH, "iface"),
    (re.compile(r"link.*(?P<iface>(?:GigabitEthernet|FastEthernet|Ethernet|eth|ge-|xe-|et-)[\d/.:]+).*(?P<state>down|up)", re.I),
     EventType.LINK_DOWN, EventSeverity.HIGH, "iface"),
    (re.compile(r"line protocol.*(?P<state>down|up)", re.I),
     EventType.LINK_DOWN, EventSeverity.HIGH, "state"),
    # OSPF
    (re.compile(r"OSPF.*neighbor.*(?P<peer>\d+\.\d+\.\d+\.\d+).*(?P<state>down|dead|full|2-way)", re.I),
     EventType.OSPF_NEIGHBOR_DOWN, EventSeverity.HIGH, "peer"),
    # Resource
    (re.compile(r"CPU.*(?P<pct>\d+)%", re.I),
     EventType.CPU_HIGH, EventSeverity.MEDIUM, "pct"),
    (re.compile(r"memory.*(?P<pct>\d+)%", re.I),
     EventType.MEMORY_HIGH, EventSeverity.MEDIUM, "pct"),
    # Config
    (re.compile(r"configured.*by|configuration.*changed|commit", re.I),
     EventType.CONFIG_CHANGE, EventSeverity.LOW, None),
]


def _classify_line(line: str) -> Tuple[EventType, EventSeverity, dict]:
    """Return (EventType, EventSeverity, details_dict) for a log line."""
    for pattern, etype, esev, key in _PATTERNS:
        m = pattern.search(line)
        if m:
            details = m.groupdict()
            # Refine severity for link-down vs link-up
            if etype in (EventType.INTERFACE_FLAP, EventType.LINK_DOWN):
                state = details.get("state", "").lower()
                if state == "up":
                    etype = EventType.LINK_UP
                    esev  = EventSeverity.INFO
                elif state == "down":
                    etype = EventType.LINK_DOWN
                    esev  = EventSeverity.HIGH
            if etype == EventType.OSPF_NEIGHBOR_DOWN:
                state = details.get("state", "").lower()
                if state in ("full", "2-way"):
                    etype = EventType.OSPF_NEIGHBOR_UP
                    esev  = EventSeverity.INFO
            if etype == EventType.BGP_STATE_CHANGE:
                state = details.get("state", "").lower()
                if state == "established":
                    esev = EventSeverity.INFO
                elif state in ("active", "idle", "connect"):
                    esev = EventSeverity.HIGH
            return etype, esev, details
    return EventType.UNKNOWN, EventSeverity.INFO, {}


def _extract_hostname(line: str) -> str:
    """Heuristically extract a hostname from a syslog line."""
    # RFC3164: <pri>timestamp hostname process[pid]: msg
    parts = line.split()
    # After a timestamp (3 tokens), next token is often the hostname
    for i, p in enumerate(parts):
        if re.match(r"\d{2}:\d{2}:\d{2}", p) and i + 1 < len(parts):
            host = parts[i + 1].rstrip(":")
            if re.match(r"[a-zA-Z0-9._-]+", host):
                return host
    # Fallback: first token that looks like a hostname
    for p in parts:
        if re.match(r"[a-zA-Z][a-zA-Z0-9._-]{2,}", p) and "/" not in p:
            return p
    return "unknown"


# ---------------------------------------------------------------------------
# Public parser API
# ---------------------------------------------------------------------------

def parse_log_lines(lines: List[str], default_host: str = "unknown") -> List[NetworkEvent]:
    """
    Parse an iterable of log lines and return NetworkEvent objects.
    Lines without a detectable timestamp are skipped unless they contain
    a relevant event keyword.
    """
    events: List[NetworkEvent] = []
    last_ts: Optional[datetime] = None

    for lineno, raw in enumerate(lines, 1):
        line = raw.rstrip("\n")
        if not line.strip():
            continue

        ts = _best_ts(line)
        if ts:
            last_ts = ts
        elif last_ts:
            ts = last_ts   # carry forward last known timestamp
        else:
            ts = datetime.utcnow()

        etype, esev, details = _classify_line(line)
        if etype == EventType.UNKNOWN:
            continue  # skip purely uninteresting lines

        host = _extract_hostname(line)
        if host == "unknown":
            host = default_host

        events.append(NetworkEvent(
            timestamp=ts,
            event_type=etype,
            severity=esev,
            source_host=host,
            raw_message=line,
            details=details,
            line_number=lineno,
        ))

    logger.info("Parsed %d events from %d lines", len(events), lineno if lines else 0)
    return events


def parse_log_file(path: str, default_host: str = "unknown") -> List[NetworkEvent]:
    """Parse a log file by path."""
    with open(path, "r", errors="replace") as fh:
        lines = fh.readlines()
    return parse_log_lines(lines, default_host=default_host)
