"""Tests for ssh_sentinel.parser module."""

import pytest

from ssh_sentinel.parser import parse_logs


class TestParseLogs:
    """Tests for the parse_logs function."""

    def test_basic_parsing(self, sample_log_file):
        """Parser should correctly extract all events from the sample log."""
        counter, total_logs, success, failed, ip_table, login_history = (
            parse_logs(sample_log_file)
        )
        # The sample log has 64 non-blank log lines with Accepted/Failed
        assert total_logs == 63
        assert success == 12
        assert failed == 51

    def test_counter_aggregation(self, sample_log_file):
        """Counter should aggregate per-(user, ip) pairs."""
        counter, _, _, _, _, _ = parse_logs(sample_log_file)
        # root from 45.77.10.20 should have 10 attempts
        assert counter[("root", "45.77.10.20")] == 10
        # guest from 203.0.113.15 should have 8 attempts
        assert counter[("guest", "203.0.113.15")] == 8
        # admin from 192.168.1.20 should have 4 attempts (3 failed + 1 accepted)
        assert counter[("admin", "192.168.1.20")] == 4

    def test_success_count(self, sample_log_file):
        """Success count should only include Accepted lines."""
        _, _, success, _, _, _ = parse_logs(sample_log_file)
        assert success == 12

    def test_failed_count(self, sample_log_file):
        """Failed count should only include Failed lines."""
        _, _, _, failed, _, _ = parse_logs(sample_log_file)
        assert failed == 51

    def test_empty_file(self, empty_log_file):
        """Empty file should return zero counts."""
        counter, total_logs, success, failed, ip_table, login_history = (
            parse_logs(empty_log_file)
        )
        assert total_logs == 0
        assert success == 0
        assert failed == 0
        assert counter == {}
        assert ip_table == {}
        assert login_history == {}

    def test_file_not_found(self):
        """Missing file should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            parse_logs("/nonexistent/path/auth.log")

    def test_malformed_lines_skipped(self, tmp_path):
        """Lines that don't match the pattern should be silently skipped."""
        log_file = tmp_path / "mixed.log"
        log_file.write_text(
            "Jun 17 09:15:22 kali sshd[1234]: Accepted password for admin from 192.168.1.10 port 54321 ssh2\n"
            "This is a random line that should be ignored\n"
            "Jun 17 09:16:01 kali sshd[1236]: Connection closed by 10.0.0.1\n"
            "Jun 17 09:16:05 kali sshd[1237]: Failed password for root from 10.0.0.1 port 54322 ssh2\n"
            "\n"
            "Jun 17 09:16:10 kali sshd[1238]: Accepted password for root from 10.0.0.1 port 54323 ssh2\n"
        )
        counter, total_logs, success, failed, _, _ = parse_logs(str(log_file))
        assert total_logs == 3
        assert success == 2
        assert failed == 1

    def test_custom_year(self, tmp_path):
        """Custom year should be applied to parsed timestamps."""
        log_file = tmp_path / "test.log"
        log_file.write_text(
            "Jan 1 00:00:01 host sshd[1]: Failed password for test from 1.2.3.4 port 1 ssh2\n"
        )
        counter, _, _, _, _, login_history = parse_logs(str(log_file), year=2025)
        event = login_history["1.2.3.4"][0]
        assert event["time"].year == 2025

    def test_username_with_dots(self, tmp_path):
        """Usernames containing dots should be parsed correctly."""
        log_file = tmp_path / "test.log"
        log_file.write_text(
            "Jun 17 09:15:22 kali sshd[1234]: Failed password for user.name from 10.0.0.1 port 54321 ssh2\n"
        )
        counter, total_logs, _, _, _, _ = parse_logs(str(log_file))
        assert total_logs == 1
        assert ("user.name", "10.0.0.1") in counter

    def test_username_with_hyphens(self, tmp_path):
        """Usernames containing hyphens should be parsed correctly."""
        log_file = tmp_path / "test.log"
        log_file.write_text(
            "Jun 17 09:15:22 kali sshd[1234]: Accepted password for my-user from 10.0.0.1 port 54321 ssh2\n"
        )
        counter, total_logs, success, _, _, _ = parse_logs(str(log_file))
        assert total_logs == 1
        assert success == 1
        assert ("my-user", "10.0.0.1") in counter

    def test_invalid_user_prefix(self, tmp_path):
        """Lines with 'invalid user' prefix should still be parsed."""
        log_file = tmp_path / "test.log"
        log_file.write_text(
            "Jun 17 09:15:22 kali sshd[1234]: Failed password for invalid user hacker from 10.0.0.1 port 54321 ssh2\n"
        )
        counter, total_logs, _, failed, _, _ = parse_logs(str(log_file))
        assert total_logs == 1
        assert failed == 1
        assert ("hacker", "10.0.0.1") in counter
