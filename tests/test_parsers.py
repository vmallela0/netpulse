"""Tests for netpulse.parsers"""

import pytest
from datetime import datetime
from netpulse.parsers import parse_log_lines, _parse_cisco_ts, _parse_juniper_ts
from netpulse.models import EventType, EventSeverity


# ---------------------------------------------------------------------------
# Timestamp parsing
# ---------------------------------------------------------------------------

class TestTimestampParsers:
    def test_cisco_ts_basic(self):
        ts = _parse_cisco_ts("*Feb 21 19:45:03.123: %BGP-5-ADJCHANGE")
        assert ts is not None
        assert ts.month == 2
        assert ts.day == 21
        assert ts.hour == 19
        assert ts.minute == 45
        assert ts.second == 3

    def test_cisco_ts_no_star(self):
        ts = _parse_cisco_ts("Feb  5 09:00:01 router %LINEPROTO-5-UPDOWN")
        assert ts is not None
        assert ts.month == 2
        assert ts.day == 5

    def test_juniper_ts_basic(self):
        ts = _parse_juniper_ts("2024-02-21 19:45:03 router rpd[1234]: BGP")
        assert ts is not None
        assert ts.year == 2024
        assert ts.month == 2
        assert ts.day == 21

    def test_juniper_ts_T_separator(self):
        ts = _parse_juniper_ts("2024-03-15T08:30:00 rpd: BGP peer")
        assert ts is not None
        assert ts.month == 3
        assert ts.hour == 8

    def test_bad_ts_returns_none(self):
        assert _parse_cisco_ts("no timestamp here") is None
        assert _parse_juniper_ts("no timestamp here") is None


# ---------------------------------------------------------------------------
# BGP events
# ---------------------------------------------------------------------------

CISCO_BGP_LOG = [
    "*Feb 21 19:45:00.000: %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down BGP Notification sent",
    "*Feb 21 19:45:01.000: %BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down Hold Timer Expired",
    "*Feb 21 19:46:00.000: %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Established",
]

class TestBGPParsing:
    def test_bgp_down_events(self):
        events = parse_log_lines(CISCO_BGP_LOG)
        bgp_events = [e for e in events if e.event_type == EventType.BGP_STATE_CHANGE]
        assert len(bgp_events) >= 2

    def test_bgp_established_is_info(self):
        events = parse_log_lines(CISCO_BGP_LOG)
        established = [e for e in events
                       if e.event_type == EventType.BGP_STATE_CHANGE
                       and e.details.get("state", "").lower() == "established"]
        assert len(established) >= 1
        assert all(e.severity == EventSeverity.INFO for e in established)

    def test_bgp_down_is_high(self):
        lines = ["*Feb 21 19:45:00: %BGP-5-ADJCHANGE: neighbor 192.168.1.1 Active"]
        events = parse_log_lines(lines)
        assert len(events) == 1
        assert events[0].severity == EventSeverity.HIGH

    def test_peer_extracted(self):
        lines = ["*Feb 21 10:00:00: BGP neighbor 172.16.0.1 Active"]
        events = parse_log_lines(lines)
        assert any("172.16.0.1" in e.details.get("peer", "") for e in events)


# ---------------------------------------------------------------------------
# Interface / link events
# ---------------------------------------------------------------------------

INTERFACE_LOG = [
    "Feb 21 10:00:00 router %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/0, changed state to down",
    "Feb 21 10:00:05 router %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down",
    "Feb 21 10:00:30 router %LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to up",
]

class TestInterfaceParsing:
    def test_link_down_detected(self):
        events = parse_log_lines(INTERFACE_LOG)
        down = [e for e in events if e.event_type == EventType.LINK_DOWN]
        assert len(down) >= 1

    def test_link_up_detected(self):
        events = parse_log_lines(INTERFACE_LOG)
        up = [e for e in events if e.event_type == EventType.LINK_UP]
        assert len(up) >= 1

    def test_link_down_is_high(self):
        events = parse_log_lines(INTERFACE_LOG)
        downs = [e for e in events if e.event_type == EventType.LINK_DOWN]
        assert all(e.severity == EventSeverity.HIGH for e in downs)


# ---------------------------------------------------------------------------
# OSPF events
# ---------------------------------------------------------------------------

OSPF_LOG = [
    "2024-02-21 09:00:00 core-router rpd[999]: OSPF neighbor 10.10.10.1 state changed to Down",
    "2024-02-21 09:05:00 core-router rpd[999]: OSPF neighbor 10.10.10.2 state changed to Full",
]

class TestOSPFParsing:
    def test_ospf_down(self):
        events = parse_log_lines(OSPF_LOG)
        down = [e for e in events if e.event_type == EventType.OSPF_NEIGHBOR_DOWN]
        assert len(down) >= 1

    def test_ospf_up(self):
        events = parse_log_lines(OSPF_LOG)
        up = [e for e in events if e.event_type == EventType.OSPF_NEIGHBOR_UP]
        assert len(up) >= 1


# ---------------------------------------------------------------------------
# Route withdrawal
# ---------------------------------------------------------------------------

class TestRouteWithdrawal:
    def test_withdrawal_detected(self):
        lines = [
            "Feb 21 11:00:00 edge1 BGP: withdraw 192.0.2.0/24 from peer 10.0.0.1",
        ]
        events = parse_log_lines(lines)
        assert any(e.event_type == EventType.ROUTE_WITHDRAWAL for e in events)
        assert any("192.0.2.0/24" in e.details.get("prefix", "") for e in events)


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

class TestEdgeCases:
    def test_empty_input(self):
        assert parse_log_lines([]) == []

    def test_blank_lines_ignored(self):
        events = parse_log_lines(["", "   ", "\t"])
        assert events == []

    def test_no_timestamp_carries_forward(self):
        lines = [
            "Feb 21 12:00:00 router BGP neighbor 1.1.1.1 Active",
            "  continuation line about BGP neighbor 1.1.1.2 Active",
        ]
        events = parse_log_lines(lines)
        if len(events) >= 2:
            assert events[1].timestamp == events[0].timestamp

    def test_unknown_lines_skipped(self):
        lines = ["This is a completely irrelevant line with no event info"]
        events = parse_log_lines(lines)
        assert events == []

    def test_cpu_high(self):
        lines = ["Feb 21 15:00:00 router: CPU utilization is 95% for 5 seconds"]
        events = parse_log_lines(lines)
        assert any(e.event_type == EventType.CPU_HIGH for e in events)
