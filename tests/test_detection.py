"""Tests for ssh_sentinel.detection module."""

from datetime import datetime

from colorama import Fore

from ssh_sentinel.detection import (
    burst_risk,
    detect_burst,
    detect_compromised,
    detect_suspicious,
    get_risk,
)


class TestDetectSuspicious:
    """Tests for the detect_suspicious function."""

    def test_default_threshold(self):
        """Default threshold of 3 should flag 3+ attempts."""
        counter = {
            ("admin", "1.1.1.1"): 5,
            ("root", "2.2.2.2"): 3,
            ("user", "3.3.3.3"): 2,
            ("other", "4.4.4.4"): 1,
        }
        result = detect_suspicious(counter)
        users = {(user, ip) for user, ip, _ in result}
        assert ("admin", "1.1.1.1") in users
        assert ("root", "2.2.2.2") in users
        assert ("user", "3.3.3.3") not in users
        assert ("other", "4.4.4.4") not in users

    def test_custom_threshold(self):
        """Custom threshold should override the default."""
        counter = {
            ("admin", "1.1.1.1"): 5,
            ("root", "2.2.2.2"): 3,
            ("user", "3.3.3.3"): 2,
        }
        result = detect_suspicious(counter, threshold=5)
        users = {(user, ip) for user, ip, _ in result}
        assert ("admin", "1.1.1.1") in users
        assert ("root", "2.2.2.2") not in users

    def test_empty_counter(self):
        """Empty counter should return empty set."""
        assert detect_suspicious({}) == set()

    def test_returns_count(self):
        """Result should include the attempt count."""
        counter = {("admin", "1.1.1.1"): 7}
        result = detect_suspicious(counter)
        for user, ip, count in result:
            assert count == 7


class TestGetRisk:
    """Tests for the get_risk function."""

    def test_critical(self):
        label, color = get_risk(10)
        assert label == "Critical"
        assert color == Fore.RED

    def test_high(self):
        label, color = get_risk(8)
        assert label == "High"
        assert color == Fore.LIGHTRED_EX

    def test_medium(self):
        label, color = get_risk(5)
        assert label == "Medium"
        assert color == Fore.YELLOW

    def test_low(self):
        label, color = get_risk(1)
        assert label == "Low"
        assert color == Fore.GREEN

    def test_zero(self):
        label, color = get_risk(0)
        assert label == "Low"

    def test_exactly_at_boundary(self):
        """Values exactly at the boundary should match that tier."""
        label, _ = get_risk(7)
        assert label == "High"
        label, _ = get_risk(4)
        assert label == "Medium"
        label, _ = get_risk(10)
        assert label == "Critical"


class TestDetectBurst:
    """Tests for the detect_burst function."""

    def test_rapid_burst(self):
        """10 attempts within 20 seconds should produce a burst of 10."""
        base = datetime(2025, 1, 1, 12, 0, 0)
        times = [base.replace(second=i * 2) for i in range(10)]
        ip_table = {"1.1.1.1": times}
        result = detect_burst(ip_table, window_seconds=60)
        assert result["1.1.1.1"] == 10

    def test_slow_attempts_no_burst(self):
        """Attempts spread over 2 minutes should not produce a large burst."""
        from datetime import timedelta
        base = datetime(2025, 1, 1, 12, 0, 0)
        times = [base + timedelta(seconds=i * 20) for i in range(5)]
        ip_table = {"2.2.2.2": times}
        result = detect_burst(ip_table, window_seconds=60)
        assert result["2.2.2.2"] == 4  # At most 4 fit in 60s window

    def test_single_attempt(self):
        """Single attempt should produce burst of 1."""
        ip_table = {"3.3.3.3": [datetime(2025, 1, 1, 12, 0, 0)]}
        result = detect_burst(ip_table)
        assert result["3.3.3.3"] == 1

    def test_empty_table(self):
        """Empty ip_table should return empty dict."""
        assert detect_burst({}) == {}

    def test_custom_window(self):
        """Custom window should affect the result."""
        from datetime import timedelta
        base = datetime(2025, 1, 1, 12, 0, 0)
        # 5 attempts, each 30 seconds apart (total span: 120s)
        times = [base + timedelta(seconds=i * 30) for i in range(5)]
        ip_table = {"4.4.4.4": times}
        # With 60s window: at most 3 fit
        result_60 = detect_burst(ip_table, window_seconds=60)
        assert result_60["4.4.4.4"] == 3
        # With 120s window: all 5 fit
        result_120 = detect_burst(ip_table, window_seconds=120)
        assert result_120["4.4.4.4"] == 5

    def test_multiple_ips(self):
        """Multiple IPs should be tracked independently."""
        base = datetime(2025, 1, 1, 12, 0, 0)
        ip_table = {
            "1.1.1.1": [base.replace(second=i) for i in range(5)],
            "2.2.2.2": [base.replace(second=i * 10) for i in range(3)],
        }
        result = detect_burst(ip_table, window_seconds=60)
        assert result["1.1.1.1"] == 5
        assert result["2.2.2.2"] == 3


class TestBurstRisk:
    """Tests for the burst_risk function."""

    def test_critical(self):
        risk = burst_risk(10)
        assert "CRITICAL" in risk

    def test_high(self):
        risk = burst_risk(6)
        assert "HIGH" in risk

    def test_medium(self):
        risk = burst_risk(4)
        assert "MEDIUM" in risk

    def test_low(self):
        risk = burst_risk(1)
        assert "LOW" in risk


class TestDetectCompromised:
    """Tests for the detect_compromised function."""

    def test_failure_then_success(self):
        """Failed login followed by success should be flagged."""
        login_history = {
            "1.1.1.1": [
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 0)},
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 5)},
                {"user": "admin", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 0, 10)},
            ]
        }
        result = detect_compromised(login_history)
        assert len(result) == 1
        assert result[0]["user"] == "admin"
        assert result[0]["ip"] == "1.1.1.1"

    def test_success_only(self):
        """Only successful logins should not be flagged."""
        login_history = {
            "1.1.1.1": [
                {"user": "admin", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 0, 0)},
                {"user": "admin", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 1, 0)},
            ]
        }
        assert detect_compromised(login_history) == []

    def test_failures_only(self):
        """Only failed logins should not be flagged."""
        login_history = {
            "1.1.1.1": [
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 0)},
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 5)},
            ]
        }
        assert detect_compromised(login_history) == []

    def test_different_users(self):
        """Different users from the same IP should be tracked independently."""
        login_history = {
            "1.1.1.1": [
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 0)},
                {"user": "root", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 0, 5)},
            ]
        }
        # "root" did not fail, so it should not be flagged
        assert detect_compromised(login_history) == []

    def test_multiple_compromises(self):
        """Multiple compromised accounts should all be detected."""
        login_history = {
            "1.1.1.1": [
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 0)},
                {"user": "admin", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 0, 10)},
                {"user": "root", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 1, 0)},
                {"user": "root", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 1, 5)},
            ]
        }
        result = detect_compromised(login_history)
        assert len(result) == 2

    def test_unsorted_events(self):
        """Unsorted events should still be handled correctly."""
        login_history = {
            "1.1.1.1": [
                {"user": "admin", "status": "Accepted",
                 "time": datetime(2025, 1, 1, 12, 0, 10)},
                {"user": "admin", "status": "Failed",
                 "time": datetime(2025, 1, 1, 12, 0, 0)},
            ]
        }
        result = detect_compromised(login_history)
        # After sorting, Failed comes first, then Accepted — so it IS compromised
        assert len(result) == 1

    def test_empty_history(self):
        """Empty login history should return empty list."""
        assert detect_compromised({}) == []
