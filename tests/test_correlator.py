"""Tests for netpulse.correlator"""

import pytest
from datetime import datetime, timedelta

from netpulse.models import NetworkEvent, EventType, EventSeverity
from netpulse.correlator import EventCorrelator


def make_event(offset_seconds: int, etype: EventType, sev: EventSeverity,
               host: str = "router1", details: dict = None) -> NetworkEvent:
    base = datetime(2024, 2, 21, 10, 0, 0)
    return NetworkEvent(
        timestamp=base + timedelta(seconds=offset_seconds),
        event_type=etype,
        severity=sev,
        source_host=host,
        raw_message=f"test event {etype.value} @+{offset_seconds}s",
        details=details or {},
    )


class TestWindowGrouping:
    def test_two_close_events_form_one_incident(self):
        events = [
            make_event(0,   EventType.LINK_DOWN,          EventSeverity.HIGH),
            make_event(30,  EventType.BGP_STATE_CHANGE,   EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        incidents = c.correlate(events)
        assert len(incidents) == 1
        assert len(incidents[0].events) == 2

    def test_far_apart_events_form_separate_incidents(self):
        events = [
            make_event(0,    EventType.LINK_DOWN,        EventSeverity.HIGH),
            make_event(300,  EventType.BGP_STATE_CHANGE, EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        incidents = c.correlate(events)
        assert len(incidents) == 2

    def test_empty_events_returns_empty(self):
        c = EventCorrelator()
        assert c.correlate([]) == []

    def test_single_low_severity_skipped_by_default(self):
        events = [make_event(0, EventType.CONFIG_CHANGE, EventSeverity.LOW)]
        c = EventCorrelator(window_seconds=120, min_events=2)
        incidents = c.correlate(events)
        assert len(incidents) == 0

    def test_single_high_severity_not_skipped(self):
        events = [make_event(0, EventType.BGP_STATE_CHANGE, EventSeverity.HIGH)]
        c = EventCorrelator(window_seconds=120, min_events=2)
        incidents = c.correlate(events)
        assert len(incidents) == 1


class TestIncidentMetadata:
    def test_affected_hosts_collected(self):
        events = [
            make_event(0,  EventType.LINK_DOWN, EventSeverity.HIGH, host="router1"),
            make_event(10, EventType.LINK_DOWN, EventSeverity.HIGH, host="router2"),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "router1" in inc.affected_hosts
        assert "router2" in inc.affected_hosts

    def test_affected_interfaces_collected(self):
        events = [
            make_event(0,  EventType.LINK_DOWN, EventSeverity.HIGH,
                       details={"iface": "GigabitEthernet0/0"}),
            make_event(5,  EventType.LINK_DOWN, EventSeverity.HIGH,
                       details={"iface": "GigabitEthernet0/1"}),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "GigabitEthernet0/0" in inc.affected_interfaces
        assert "GigabitEthernet0/1" in inc.affected_interfaces

    def test_incident_id_is_deterministic(self):
        events = [
            make_event(0,  EventType.LINK_DOWN, EventSeverity.HIGH),
            make_event(10, EventType.BGP_STATE_CHANGE, EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        inc1 = c.correlate(events)[0]
        inc2 = c.correlate(events)[0]
        assert inc1.incident_id == inc2.incident_id

    def test_severity_is_max(self):
        events = [
            make_event(0,  EventType.CONFIG_CHANGE, EventSeverity.LOW),
            make_event(5,  EventType.LINK_DOWN,     EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert inc.severity == EventSeverity.HIGH

    def test_duration_correct(self):
        events = [
            make_event(0,   EventType.LINK_DOWN, EventSeverity.HIGH),
            make_event(60,  EventType.LINK_UP,   EventSeverity.INFO),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert inc.duration_seconds == 60.0


class TestRootCauseHints:
    def test_link_before_bgp_hint(self):
        events = [
            make_event(0,  EventType.LINK_DOWN,        EventSeverity.HIGH),
            make_event(10, EventType.BGP_STATE_CHANGE, EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "link" in inc.root_cause_hint.lower() or "physical" in inc.root_cause_hint.lower()

    def test_config_before_flap_hint(self):
        events = [
            make_event(0,  EventType.CONFIG_CHANGE, EventSeverity.LOW),
            make_event(5,  EventType.LINK_DOWN,     EventSeverity.HIGH),
            make_event(10, EventType.BGP_STATE_CHANGE, EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "config" in inc.root_cause_hint.lower()

    def test_flap_storm_hint(self):
        events = [
            make_event(0,  EventType.INTERFACE_FLAP, EventSeverity.HIGH,
                       details={"iface": "ge-0/0/0", "state": "down"}),
            make_event(5,  EventType.INTERFACE_FLAP, EventSeverity.HIGH,
                       details={"iface": "ge-0/0/0", "state": "up"}),
            make_event(10, EventType.INTERFACE_FLAP, EventSeverity.HIGH,
                       details={"iface": "ge-0/0/0", "state": "down"}),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "flap" in inc.root_cause_hint.lower()

    def test_multi_host_hint(self):
        events = [
            make_event(0,  EventType.LINK_DOWN, EventSeverity.HIGH, host="r1"),
            make_event(5,  EventType.LINK_DOWN, EventSeverity.HIGH, host="r2"),
            make_event(10, EventType.LINK_DOWN, EventSeverity.HIGH, host="r3"),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "host" in inc.root_cause_hint.lower() or "provider" in inc.root_cause_hint.lower()

    def test_cpu_before_protocol_hint(self):
        events = [
            make_event(0,  EventType.CPU_HIGH,         EventSeverity.MEDIUM),
            make_event(5,  EventType.BGP_STATE_CHANGE, EventSeverity.HIGH),
        ]
        c = EventCorrelator(window_seconds=120)
        inc = c.correlate(events)[0]
        assert "cpu" in inc.root_cause_hint.lower() or "control" in inc.root_cause_hint.lower()
