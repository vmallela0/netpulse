"""
Data models for NetPulse events and incidents.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional, Dict, Any


class EventSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class EventType(str, Enum):
    BGP_STATE_CHANGE    = "BGP_STATE_CHANGE"
    INTERFACE_FLAP      = "INTERFACE_FLAP"
    ROUTE_WITHDRAWAL    = "ROUTE_WITHDRAWAL"
    ROUTE_ADVERTISEMENT = "ROUTE_ADVERTISEMENT"
    OSPF_NEIGHBOR_DOWN  = "OSPF_NEIGHBOR_DOWN"
    OSPF_NEIGHBOR_UP    = "OSPF_NEIGHBOR_UP"
    LINK_DOWN           = "LINK_DOWN"
    LINK_UP             = "LINK_UP"
    CPU_HIGH            = "CPU_HIGH"
    MEMORY_HIGH         = "MEMORY_HIGH"
    CONFIG_CHANGE       = "CONFIG_CHANGE"
    UNKNOWN             = "UNKNOWN"


@dataclass
class NetworkEvent:
    """A single parsed network event from a log line."""
    timestamp: datetime
    event_type: EventType
    severity: EventSeverity
    source_host: str
    raw_message: str
    details: Dict[str, Any] = field(default_factory=dict)
    line_number: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type.value,
            "severity": self.severity.value,
            "source_host": self.source_host,
            "raw_message": self.raw_message,
            "details": self.details,
            "line_number": self.line_number,
        }


@dataclass
class IncidentWindow:
    """A correlated group of events forming a potential incident."""
    incident_id: str
    start_time: datetime
    end_time: datetime
    events: List[NetworkEvent] = field(default_factory=list)
    title: str = ""
    description: str = ""
    severity: EventSeverity = EventSeverity.INFO
    affected_hosts: List[str] = field(default_factory=list)
    affected_interfaces: List[str] = field(default_factory=list)
    affected_prefixes: List[str] = field(default_factory=list)
    root_cause_hint: str = ""

    @property
    def duration_seconds(self) -> float:
        return (self.end_time - self.start_time).total_seconds()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration_seconds": self.duration_seconds,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "affected_hosts": self.affected_hosts,
            "affected_interfaces": self.affected_interfaces,
            "affected_prefixes": self.affected_prefixes,
            "root_cause_hint": self.root_cause_hint,
            "event_count": len(self.events),
            "events": [e.to_dict() for e in self.events],
        }
