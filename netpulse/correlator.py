"""
Event correlator: groups related NetworkEvents into IncidentWindows,
detects cascading failures, and provides root-cause hints.
"""

import hashlib
import logging
from datetime import timedelta
from typing import List, Dict, Optional

from .models import NetworkEvent, IncidentWindow, EventType, EventSeverity

logger = logging.getLogger(__name__)

# Severity ordering (higher index = more severe)
_SEV_ORDER = [
    EventSeverity.INFO,
    EventSeverity.LOW,
    EventSeverity.MEDIUM,
    EventSeverity.HIGH,
    EventSeverity.CRITICAL,
]


def _max_severity(events: List[NetworkEvent]) -> EventSeverity:
    best = EventSeverity.INFO
    for e in events:
        if _SEV_ORDER.index(e.severity) > _SEV_ORDER.index(best):
            best = e.severity
    return best


def _incident_id(window: "IncidentWindow") -> str:
    key = f"{window.start_time.isoformat()}:{','.join(sorted(window.affected_hosts))}"
    return "INC-" + hashlib.sha1(key.encode()).hexdigest()[:8].upper()


# ---------------------------------------------------------------------------
# Cascade / root-cause heuristics
# ---------------------------------------------------------------------------

_ROOT_CAUSE_HINTS: Dict[str, str] = {
    "link_before_bgp": (
        "Interface flap detected before BGP session drop — likely physical link issue "
        "or optic degradation triggered the routing protocol loss."
    ),
    "bgp_before_routes": (
        "BGP session dropped before route withdrawals — peer reset or hold-timer expiry "
        "caused mass prefix withdrawal."
    ),
    "config_before_flap": (
        "Config change event precedes link/protocol events — possible misconfiguration "
        "or planned maintenance that caused disruption."
    ),
    "ospf_before_bgp": (
        "OSPF neighbor loss before BGP drop — IGP next-hop reachability failure may "
        "have cascaded into BGP session loss."
    ),
    "cpu_before_flap": (
        "High CPU event before protocol events — possible control-plane overload "
        "(route churn, DDoS, or software bug) impacting protocol keepalives."
    ),
    "multi_host_simultaneous": (
        "Events across multiple hosts within a short window — possible upstream "
        "provider outage, shared power/cooling failure, or network-wide issue."
    ),
    "flap_storm": (
        "Repeated interface or BGP state changes on same device — flap dampening "
        "recommended; check physical layer and optics."
    ),
    "unknown": "Insufficient data to determine root cause.",
}


def _detect_root_cause(events: List[NetworkEvent]) -> str:
    types = [e.event_type for e in events]
    hosts = set(e.source_host for e in events)

    # Count flaps per interface
    iface_events: Dict[str, int] = {}
    for e in events:
        iface = e.details.get("iface", "")
        if iface:
            iface_events[iface] = iface_events.get(iface, 0) + 1
    if any(v >= 3 for v in iface_events.values()):
        return _ROOT_CAUSE_HINTS["flap_storm"]

    if len(hosts) >= 3:
        return _ROOT_CAUSE_HINTS["multi_host_simultaneous"]

    if EventType.CPU_HIGH in types and (
        EventType.BGP_STATE_CHANGE in types or EventType.OSPF_NEIGHBOR_DOWN in types
    ):
        return _ROOT_CAUSE_HINTS["cpu_before_flap"]

    sorted_events = sorted(events, key=lambda e: e.timestamp)
    first_types = [e.event_type for e in sorted_events[:3]]

    if EventType.CONFIG_CHANGE in first_types:
        return _ROOT_CAUSE_HINTS["config_before_flap"]

    if (EventType.LINK_DOWN in first_types or EventType.INTERFACE_FLAP in first_types) and \
       EventType.BGP_STATE_CHANGE in types:
        return _ROOT_CAUSE_HINTS["link_before_bgp"]

    if EventType.OSPF_NEIGHBOR_DOWN in first_types and EventType.BGP_STATE_CHANGE in types:
        return _ROOT_CAUSE_HINTS["ospf_before_bgp"]

    if EventType.BGP_STATE_CHANGE in first_types and EventType.ROUTE_WITHDRAWAL in types:
        return _ROOT_CAUSE_HINTS["bgp_before_routes"]

    return _ROOT_CAUSE_HINTS["unknown"]


def _build_title(events: List[NetworkEvent]) -> str:
    types = set(e.event_type for e in events)
    hosts = sorted(set(e.source_host for e in events))
    host_str = hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts"

    if EventType.BGP_STATE_CHANGE in types and EventType.LINK_DOWN in types:
        return f"Link + BGP cascade on {host_str}"
    if EventType.BGP_STATE_CHANGE in types:
        return f"BGP session disruption on {host_str}"
    if EventType.LINK_DOWN in types or EventType.INTERFACE_FLAP in types:
        return f"Interface instability on {host_str}"
    if EventType.OSPF_NEIGHBOR_DOWN in types:
        return f"OSPF neighbor loss on {host_str}"
    if EventType.ROUTE_WITHDRAWAL in types:
        return f"Route withdrawal event on {host_str}"
    if EventType.CPU_HIGH in types:
        return f"High CPU alert on {host_str}"
    if EventType.CONFIG_CHANGE in types:
        return f"Config change on {host_str}"
    return f"Network event cluster on {host_str}"


def _build_description(incident: "IncidentWindow") -> str:
    lines = [
        f"Incident spanning {incident.duration_seconds:.0f}s detected between "
        f"{incident.start_time.isoformat()} and {incident.end_time.isoformat()}.",
        f"Affected hosts: {', '.join(incident.affected_hosts) or 'unknown'}.",
    ]
    if incident.affected_interfaces:
        lines.append(f"Affected interfaces: {', '.join(incident.affected_interfaces)}.")
    if incident.affected_prefixes:
        lines.append(f"Affected prefixes: {', '.join(incident.affected_prefixes[:10])}.")
    lines.append(f"Total events: {len(incident.events)}.")
    return " ".join(lines)


# ---------------------------------------------------------------------------
# Main correlator
# ---------------------------------------------------------------------------

class EventCorrelator:
    """
    Groups events into incident windows using a sliding time-window approach.

    Parameters
    ----------
    window_seconds : int
        Events within this many seconds of each other are grouped together.
    min_events : int
        Minimum number of events to form an incident (singleton events are
        reported but marked INFO).
    """

    def __init__(self, window_seconds: int = 120, min_events: int = 2):
        self.window_seconds = window_seconds
        self.min_events = min_events

    def correlate(self, events: List[NetworkEvent]) -> List[IncidentWindow]:
        if not events:
            return []

        sorted_events = sorted(events, key=lambda e: e.timestamp)
        windows: List[List[NetworkEvent]] = []
        current: List[NetworkEvent] = [sorted_events[0]]

        for ev in sorted_events[1:]:
            delta = (ev.timestamp - current[-1].timestamp).total_seconds()
            if delta <= self.window_seconds:
                current.append(ev)
            else:
                windows.append(current)
                current = [ev]
        windows.append(current)

        incidents: List[IncidentWindow] = []
        for group in windows:
            if len(group) < self.min_events:
                # Still surface single high-severity events
                if group[0].severity not in (EventSeverity.INFO, EventSeverity.LOW):
                    group_min_events = 1  # allow singleton
                else:
                    continue

            inc = IncidentWindow(
                incident_id="",  # filled below
                start_time=group[0].timestamp,
                end_time=group[-1].timestamp,
                events=group,
            )
            inc.affected_hosts  = sorted(set(e.source_host for e in group))
            inc.affected_interfaces = sorted(set(
                e.details["iface"] for e in group if "iface" in e.details
            ))
            inc.affected_prefixes = sorted(set(
                e.details.get("prefix", "") for e in group if "prefix" in e.details
            ))
            inc.severity       = _max_severity(group)
            inc.title          = _build_title(group)
            inc.root_cause_hint = _detect_root_cause(group)
            inc.description    = _build_description(inc)
            inc.incident_id    = _incident_id(inc)
            incidents.append(inc)

        logger.info("Correlated %d events into %d incidents", len(events), len(incidents))
        return incidents
