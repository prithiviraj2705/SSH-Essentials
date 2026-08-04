"""
Report module — builds text, colored terminal, and JSON reports from analysis data.

All report formats consume the same structured data dictionary, eliminating
code duplication across output formats.
"""

from __future__ import annotations

import json
from datetime import datetime

from colorama import Fore

from .detection import burst_risk, get_risk


def _build_report_data(counter, total_logs, success, failed, suspicious,
                       compromised, burst_results) -> dict:
    """
    Build a canonical report data dictionary shared by all output formats.

    This single source of truth ensures text, terminal, and JSON reports
    always contain the same information.
    """
    user_ip_summary = sorted(
        [{"user": user, "ip": ip, "attempts": count}
         for (user, ip), count in counter.items()],
        key=lambda x: x["attempts"],
        reverse=True,
    )

    suspicious_list = sorted(
        [{"user": user, "ip": ip, "attempts": count,
          "risk": get_risk(count)[0]}
         for user, ip, count in suspicious],
        key=lambda x: x["attempts"],
        reverse=True,
    )

    burst_list = sorted(
        [{"ip": ip, "burst_attempts": burst, "risk": burst_risk(burst)}
         for ip, burst in burst_results.items() if burst >= 3],
        key=lambda x: x["burst_attempts"],
        reverse=True,
    )

    compromised_list = sorted(
        [{"user": c["user"], "ip": c["ip"],
          "success_time": c["time"].isoformat()}
         for c in compromised],
        key=lambda x: x["success_time"],
        reverse=True,
    )

    return {
        "report_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_logs": total_logs,
        "successful_logins": success,
        "failed_logins": failed,
        "user_ip_summary": user_ip_summary,
        "suspicious_accounts": suspicious_list,
        "burst_detection": burst_list,
        "compromise_indicators": compromised_list,
    }


def build_text_report(counter, total_logs, success, failed, suspicious,
                      compromised, burst_results) -> str:
    """Build a plain-text report suitable for file export."""
    data = _build_report_data(
        counter, total_logs, success, failed, suspicious,
        compromised, burst_results,
    )
    lines = [
        f"Report Generated: {data['report_time']}",
        "",
        "SSH LOG ANALYSIS REPORT",
        "=" * 50,
        f"Total Logs         : {data['total_logs']}",
        f"Successful Logins  : {data['successful_logins']}",
        f"Failed Logins      : {data['failed_logins']}",
        "",
        "USER/IP SUMMARY",
        "=" * 50,
    ]

    for entry in data["user_ip_summary"]:
        lines.append(
            f"{entry['user']:<20} {entry['ip']:<20} Attempts: {entry['attempts']}"
        )

    lines += [
        "",
        "SUSPICIOUS ACCOUNTS",
        "=" * 50,
    ]

    if data["suspicious_accounts"]:
        for entry in data["suspicious_accounts"]:
            lines += [
                "",
                f"[{entry['risk']}] Possible Brute Force",
                f"Target User : {entry['user']}",
                f"IP Address  : {entry['ip']}",
                f"Attempts    : {entry['attempts']}",
            ]
    else:
        lines.append("No suspicious accounts detected.")

    lines += [
        "",
        "BURST DETECTION",
        "=" * 50,
    ]

    if data["burst_detection"]:
        for entry in data["burst_detection"]:
            lines.append(
                f"IP: {entry['ip']:<20} "
                f"Burst Attempts: {entry['burst_attempts']:<4} "
                f"Risk: {entry['risk']}"
            )
    else:
        lines.append("No burst activity detected.")

    lines += [
        "",
        "COMPROMISE INDICATORS",
        "=" * 50,
    ]

    if data["compromise_indicators"]:
        for entry in data["compromise_indicators"]:
            lines += [
                "",
                "[CRITICAL] Successful Login After Failed Attempts",
                f"Target User : {entry['user']}",
                f"IP Address  : {entry['ip']}",
                f"Success Time: {entry['success_time']}",
            ]
    else:
        lines.append("No successful logins after failed attempts detected.")

    return "\n".join(lines)


def print_colored_report(counter, total_logs, success, failed, suspicious,
                         compromised, burst_results) -> None:
    """Print a colored report to the terminal."""
    data = _build_report_data(
        counter, total_logs, success, failed, suspicious,
        compromised, burst_results,
    )

    print(Fore.CYAN + "\nSSH LOG ANALYSIS REPORT")
    print(Fore.CYAN + "=" * 50)
    print(f"Total Logs         : {data['total_logs']}")
    print(Fore.GREEN + f"Successful Logins  : {data['successful_logins']}")
    print(Fore.RED + f"Failed Logins      : {data['failed_logins']}")

    print(Fore.CYAN + "\nUSER/IP SUMMARY")
    print(Fore.CYAN + "=" * 50)
    for entry in data["user_ip_summary"]:
        print(f"{entry['user']:<20} {entry['ip']:<20} Attempts: {entry['attempts']}")

    print(Fore.CYAN + "\nSUSPICIOUS ACCOUNTS")
    print(Fore.CYAN + "=" * 50)
    if data["suspicious_accounts"]:
        for entry in data["suspicious_accounts"]:
            risk, color = get_risk(entry["attempts"])
            print(color + f"\n[{risk}] Possible Brute Force")
            print(f"Target User : {entry['user']}")
            print(f"IP Address  : {entry['ip']}")
            print(f"Attempts    : {entry['attempts']}")
    else:
        print("No suspicious accounts detected.")

    print(Fore.CYAN + "\nBURST DETECTION")
    print(Fore.CYAN + "=" * 50)
    if data["burst_detection"]:
        for entry in data["burst_detection"]:
            print(f"IP: {entry['ip']:<20} "
                  f"Burst Attempts: {entry['burst_attempts']:<4} "
                  f"Risk: {entry['risk']}")
    else:
        print("No burst activity detected.")

    print(Fore.CYAN + "\nCOMPROMISE INDICATORS")
    print(Fore.CYAN + "=" * 50)
    if data["compromise_indicators"]:
        for entry in data["compromise_indicators"]:
            print(Fore.MAGENTA + "\n[CRITICAL] Successful Login After Failed Attempts")
            print(f"Target User : {entry['user']}")
            print(f"IP Address  : {entry['ip']}")
            print(f"Success Time: {entry['success_time']}")
    else:
        print("No successful logins after failed attempts detected.")


def build_json_report(counter, total_logs, success, failed, suspicious,
                      compromised, burst_results) -> str:
    """Return a JSON-formatted report string."""
    data = _build_report_data(
        counter, total_logs, success, failed, suspicious,
        compromised, burst_results,
    )
    return json.dumps(data, indent=2)
