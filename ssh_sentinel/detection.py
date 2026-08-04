"""
Detection module — identifies suspicious activity, burst attacks, and compromises.

All thresholds are configurable via CLI flags or environment variables.
"""

from __future__ import annotations

from colorama import Fore

# ── Risk level definitions ──────────────────────────────────────────────────

RISK_TIERS_ATTEMPTS = [
    (10, "Critical", Fore.RED),
    (7, "High", Fore.LIGHTRED_EX),
    (4, "Medium", Fore.YELLOW),
    (0, "Low", Fore.GREEN),
]

RISK_TIERS_BURST = [
    (8, Fore.MAGENTA + "CRITICAL"),
    (5, Fore.LIGHTRED_EX + "HIGH"),
    (3, Fore.YELLOW + "MEDIUM"),
    (0, Fore.GREEN + "LOW"),
]


def detect_suspicious(counter, threshold: int = 3):
    """
    Return (user, ip, count) tuples where the attempt count meets the threshold.

    Args:
        counter: Per-(user, ip) attempt counts from the parser.
        threshold: Minimum attempts to flag as suspicious.
    """
    return {(user, ip, count) for (user, ip), count in counter.items() if count >= threshold}


def get_risk(count: int):
    """Return (risk_label, color) for a given attempt count."""
    for minimum, label, color in RISK_TIERS_ATTEMPTS:
        if count >= minimum:
            return label, color
    return "Low", Fore.GREEN


def detect_burst(ip_table, window_seconds: int = 60):
    """
    Detect burst activity using a sliding time window.

    For each IP, finds the maximum number of failed attempts that fall
    within any ``window_seconds``-second interval.

    Args:
        ip_table: Mapping of IP to list of failed-attempt timestamps.
        window_seconds: Size of the sliding window in seconds.

    Returns:
        Mapping of IP to its maximum burst count.
    """
    burst_results = {}

    for ip, times in ip_table.items():
        times.sort()
        left = 0
        max_burst = 0

        for right in range(len(times)):
            while (times[right] - times[left]).total_seconds() > window_seconds:
                left += 1

            count = right - left + 1
            if count > max_burst:
                max_burst = count

        burst_results[ip] = max_burst

    return burst_results


def burst_risk(burst: int):
    """Return a colored risk string for a burst count."""
    for minimum, label in RISK_TIERS_BURST:
        if burst >= minimum:
            return label
    return Fore.GREEN + "LOW"


def detect_compromised(login_history):
    """
    Detect compromise indicators — successful logins after prior failures.

    Args:
        login_history: Mapping of IP to chronological event list.

    Returns:
        List of dicts with keys: user, ip, time.
    """
    compromised = []
    for ip, events in login_history.items():
        events_sorted = sorted(events, key=lambda e: e["time"])
        failed_users = set()

        for event in events_sorted:
            user = event["user"]
            status = event["status"]

            if status == "Failed":
                failed_users.add(user)
            elif status == "Accepted" and user in failed_users:
                compromised.append({"user": user, "ip": ip, "time": event["time"]})

    return compromised
