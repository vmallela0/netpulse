"""Tests for netpulse.reporter"""

import json
from datetime import datetime

from netpulse.models import NetworkEvent, IncidentWindow, EventType, EventSeverity
from netpulse.reporter import render_text, render_json, render_html


def _sample_incident() -> IncidentWindow:
    t0 = datetime(2024, 2, 21, 10, 0, 0)
    t1 = datetime(2024, 2, 21, 10, 1, 0)
    events = [
        NetworkEvent(
            timestamp=t0, event_type=EventType.LINK_DOWN,
            severity=EventSeverity.HIGH, source_host="core-router",
            raw_message="Interface GigabitEthernet0/0, changed state to down",
            details={"iface": "GigabitEthernet0/0", "state": "down"},
        ),
        NetworkEvent(
            timestamp=t1, event_type=EventType.BGP_STATE_CHANGE,
            severity=EventSeverity.HIGH, source_host="core-router",
            raw_message="BGP neighbor 10.0.0.1 Active",
            details={"peer": "10.0.0.1", "state": "Active"},
        ),
    ]
    inc = IncidentWindow(
        incident_id="INC-ABCD1234",
        start_time=t0,
        end_time=t1,
        events=events,
        title="Link + BGP cascade on core-router",
        description="Test incident",
        severity=EventSeverity.HIGH,
        affected_hosts=["core-router"],
        affected_interfaces=["GigabitEthernet0/0"],
        affected_prefixes=[],
        root_cause_hint="Physical link caused BGP drop.",
    )
    return inc


class TestTextRenderer:
    def test_renders_without_error(self):
        inc = _sample_incident()
        output = render_text([inc], use_colour=False)
        assert "INC-ABCD1234" in output

    def test_includes_incident_title(self):
        inc = _sample_incident()
        output = render_text([inc], use_colour=False)
        assert "Link + BGP cascade" in output

    def test_includes_event_timeline(self):
        inc = _sample_incident()
        output = render_text([inc], use_colour=False)
        assert "LINK_DOWN" in output
        assert "BGP_STATE_CHANGE" in output

    def test_no_incidents_message(self):
        output = render_text([], use_colour=False)
        assert "No incidents" in output

    def test_root_cause_present(self):
        inc = _sample_incident()
        output = render_text([inc], use_colour=False)
        assert "Physical" in output


class TestJSONRenderer:
    def test_valid_json(self):
        inc = _sample_incident()
        output = render_json([inc])
        data = json.loads(output)
        assert "incidents" in data
        assert data["total_incidents"] == 1

    def test_incident_fields(self):
        inc = _sample_incident()
        data = json.loads(render_json([inc]))
        i = data["incidents"][0]
        assert i["incident_id"] == "INC-ABCD1234"
        assert i["severity"] == "HIGH"
        assert len(i["events"]) == 2

    def test_empty_incidents(self):
        data = json.loads(render_json([]))
        assert data["total_incidents"] == 0
        assert data["incidents"] == []


class TestHTMLRenderer:
    def test_valid_html(self):
        inc = _sample_incident()
        output = render_html([inc])
        assert "<!DOCTYPE html>" in output
        assert "NetPulse" in output

    def test_incident_in_html(self):
        inc = _sample_incident()
        output = render_html([inc])
        assert "INC-ABCD1234" in output
        assert "core-router" in output

    def test_no_incidents_html(self):
        output = render_html([])
        assert "No incidents" in output
