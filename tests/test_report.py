"""Tests for ssh_sentinel.report module."""

import json
from datetime import datetime

from ssh_sentinel.report import (
    build_json_report,
    build_text_report,
    print_colored_report,
)


class TestBuildTextReport:
    """Tests for the text report builder."""

    def test_report_contains_header(self):
        """Text report should contain the header."""
        report = build_text_report({}, 10, 5, 5, set(), [], {})
        assert "SSH LOG ANALYSIS REPORT" in report
        assert "Total Logs         : 10" in report
        assert "Successful Logins  : 5" in report
        assert "Failed Logins      : 5" in report

    def test_report_contains_sections(self):
        """Text report should contain all four sections."""
        report = build_text_report({}, 0, 0, 0, set(), [], {})
        assert "USER/IP SUMMARY" in report
        assert "SUSPICIOUS ACCOUNTS" in report
        assert "BURST DETECTION" in report
        assert "COMPROMISE INDICATORS" in report

    def test_report_with_data(self):
        """Text report should include user/IP data."""
        counter = {("root", "1.1.1.1"): 10, ("admin", "2.2.2.2"): 3}
        suspicious = {("root", "1.1.1.1", 10), ("admin", "2.2.2.2", 3)}
        compromised = [
            {"user": "admin", "ip": "2.2.2.2",
             "time": datetime(2025, 1, 1, 12, 0, 0)}
        ]
        report = build_text_report(counter, 13, 3, 10, suspicious, compromised, {})
        assert "root" in report
        assert "1.1.1.1" in report
        assert "[CRITICAL] Successful Login After Failed Attempts" in report

    def test_report_has_timestamp(self):
        """Text report should include a generation timestamp."""
        report = build_text_report({}, 0, 0, 0, set(), [], {})
        assert "Report Generated:" in report

    def test_empty_report(self):
        """Report with no data should still render without errors."""
        report = build_text_report({}, 0, 0, 0, set(), [], {})
        assert "No suspicious accounts detected" in report
        assert "No burst activity detected" in report
        assert "No successful logins after failed attempts" in report


class TestBuildJsonReport:
    """Tests for the JSON report builder."""

    def test_valid_json(self):
        """JSON report should be valid JSON."""
        report = build_json_report({}, 10, 5, 5, set(), [], {})
        data = json.loads(report)
        assert isinstance(data, dict)

    def test_json_structure(self):
        """JSON report should have all expected keys."""
        report = build_json_report({}, 10, 5, 5, set(), [], {})
        data = json.loads(report)
        expected_keys = {
            "total_logs", "successful_logins", "failed_logins",
            "user_ip_summary", "suspicious_accounts", "burst_detection",
            "compromise_indicators", "report_time",
        }
        assert set(data.keys()) == expected_keys

    def test_json_values(self):
        """JSON report should contain correct values."""
        counter = {("root", "1.1.1.1"): 10}
        report = build_json_report(counter, 10, 5, 5, set(), [], {})
        data = json.loads(report)
        assert data["total_logs"] == 10
        assert data["successful_logins"] == 5
        assert data["failed_logins"] == 5
        assert len(data["user_ip_summary"]) == 1
        assert data["user_ip_summary"][0]["user"] == "root"
        assert data["user_ip_summary"][0]["attempts"] == 10

    def test_json_compromised_time_is_isoformat(self):
        """Compromise indicator times should be ISO format strings."""
        compromised = [
            {"user": "admin", "ip": "2.2.2.2",
             "time": datetime(2025, 6, 14, 4, 10, 12)}
        ]
        report = build_json_report({}, 0, 0, 0, set(), compromised, {})
        data = json.loads(report)
        assert data["compromise_indicators"][0]["success_time"] == "2025-06-14T04:10:12"


class TestPrintColoredReport:
    """Tests for the colored terminal report (basic smoke tests)."""

    def test_prints_without_error(self, capsys):
        """print_colored_report should execute without errors."""
        print_colored_report({}, 5, 2, 3, set(), [], {})
        captured = capsys.readouterr()
        assert "SSH LOG ANALYSIS REPORT" in captured.out
        assert "Total Logs         : 5" in captured.out

    def test_prints_with_data(self, capsys):
        """print_colored_report should include all sections with data."""
        counter = {("root", "1.1.1.1"): 10}
        suspicious = {("root", "1.1.1.1", 10)}
        compromised = [
            {"user": "root", "ip": "1.1.1.1",
             "time": datetime(2025, 1, 1, 12, 0, 0)}
        ]
        burst_results = {"1.1.1.1": 8}
        print_colored_report(counter, 10, 5, 5, suspicious, compromised, burst_results)
        captured = capsys.readouterr()
        assert "COMPROMISE INDICATORS" in captured.out
        assert "BURST DETECTION" in captured.out
