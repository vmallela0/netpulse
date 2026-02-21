"""Integration tests for netpulse CLI"""

import os
import json
import tempfile
import pytest

from netpulse.cli import main


SAMPLE_LOG = """\
Feb 21 10:00:00 core-router %LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to down
Feb 21 10:00:05 core-router %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Active
Feb 21 10:00:10 core-router BGP neighbor 10.0.0.2 Active Hold Timer Expired
Feb 21 10:00:15 core-router withdraw 192.0.2.0/24 from peer 10.0.0.1
Feb 21 10:00:20 core-router withdraw 10.1.0.0/16 from peer 10.0.0.2
"""


@pytest.fixture
def sample_log_file(tmp_path):
    log = tmp_path / "router.log"
    log.write_text(SAMPLE_LOG)
    return str(log)


class TestCLITextOutput:
    def test_exits_zero(self, sample_log_file, capsys):
        rc = main([sample_log_file])
        assert rc == 0

    def test_text_output_has_incidents(self, sample_log_file, capsys):
        main([sample_log_file])
        out = capsys.readouterr().out
        assert "INC-" in out

    def test_json_output_parseable(self, sample_log_file, capsys):
        main([sample_log_file, "--format", "json"])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert "incidents" in data

    def test_html_output(self, sample_log_file, capsys):
        main([sample_log_file, "--format", "html"])
        out = capsys.readouterr().out
        assert "<!DOCTYPE html>" in out

    def test_write_to_file(self, sample_log_file, tmp_path):
        out_path = str(tmp_path / "report.json")
        main([sample_log_file, "--format", "json", "--output", out_path])
        assert os.path.isfile(out_path)
        with open(out_path) as f:
            data = json.load(f)
        assert "incidents" in data

    def test_missing_file_returns_1(self):
        rc = main(["/nonexistent/path/router.log"])
        assert rc == 1

    def test_severity_filter(self, sample_log_file, capsys):
        # With CRITICAL filter, high-severity events should be excluded
        main([sample_log_file, "--format", "json", "--severity", "CRITICAL"])
        out = capsys.readouterr().out
        data = json.loads(out)
        for inc in data["incidents"]:
            assert inc["severity"] == "CRITICAL"

    def test_window_flag(self, sample_log_file, capsys):
        # Very small window should produce more incidents
        main([sample_log_file, "--format", "json", "--window", "1"])
        out = capsys.readouterr().out
        data = json.loads(out)
        count_small = data["total_incidents"]

        main([sample_log_file, "--format", "json", "--window", "3600"])
        out = capsys.readouterr().out
        data = json.loads(out)
        count_large = data["total_incidents"]

        assert count_small >= count_large
