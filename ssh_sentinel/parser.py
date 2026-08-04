"""
Parser module — extracts login events from SSH authentication log files.

Supports the standard OpenSSH auth log format:
    <Month> <Day> <HH:MM:SS> <hostname> sshd[<pid>]: (Accepted|Failed) password for (?:invalid user )?<user> from <ip> port <port> ssh2

Gracefully skips malformed or non-matching lines without raising errors.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import NamedTuple, Optional, Tuple


class LogEvent(NamedTuple):
    """A single parsed SSH authentication event."""
    user: str
    ip: str
    status: str  # "Accepted" or "Failed"
    timestamp: datetime


# Matches usernames containing word characters, dots, and hyphens
LOGIN_PATTERN = re.compile(
    r"(Accepted|Failed) password for (?:invalid user )?([\w.\-]+) from (\d+\.\d+\.\d+\.\d+)"
)

TIME_PATTERN = re.compile(r"^(\w+\s+\d+\s+\d+:\d+:\d+)")


def parse_logs(file_path: str, year: Optional[int] = None) -> Tuple[dict, int, int, int, dict, dict]:
    """
    Parse an SSH auth log file and return aggregated statistics.

    Args:
        file_path: Path to the SSH log file.
        year: Optional year to prepend to log timestamps. Defaults to current year.

    Returns:
        A tuple of (counter, total_logs, success, failed, ip_table, login_history).

    Raises:
        FileNotFoundError: If the log file does not exist.
        PermissionError: If the log file cannot be read.
    """
    if year is None:
        year = datetime.now().year

    counter: dict[tuple[str, str], int] = {}
    success = 0
    failed = 0
    total_logs = 0
    login_history: dict[str, list[dict]] = {}
    ip_table: dict[str, list[datetime]] = {}

    with open(file_path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            login_match = LOGIN_PATTERN.search(line)
            time_match = TIME_PATTERN.search(line)

            if not login_match or not time_match:
                continue

            status, user, ip = login_match.groups()

            timestamp_str = time_match.group(1)
            try:
                dt = datetime.strptime(
                    f"{year} {timestamp_str}",
                    "%Y %b %d %H:%M:%S",
                )
            except ValueError:
                # Skip lines with unparseable timestamps
                continue

            if ip not in login_history:
                login_history[ip] = []
            login_history[ip].append({"user": user, "status": status, "time": dt})

            key = (user, ip)
            counter[key] = counter.get(key, 0) + 1

            total_logs += 1

            if status == "Accepted":
                success += 1
            else:
                failed += 1
                if ip not in ip_table:
                    ip_table[ip] = []
                ip_table[ip].append(dt)

    return counter, total_logs, success, failed, ip_table, login_history
