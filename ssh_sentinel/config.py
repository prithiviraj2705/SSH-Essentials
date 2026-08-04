"""
Configuration module — loads settings from .env file and environment variables.

Configuration keys:
    SUSPICIOUS_THRESHOLD   — Minimum attempts to flag as suspicious (default: 3)
    BURST_WINDOW_SECONDS   — Sliding window size in seconds (default: 60)
    BURST_THRESHOLD        — Minimum burst count to report (default: 3)
    RISK_CRITICAL_ATTEMPTS — Attempt count for Critical risk (default: 10)
    RISK_HIGH_ATTEMPTS     — Attempt count for High risk (default: 7)
    RISK_MEDIUM_ATTEMPTS   — Attempt count for Medium risk (default: 4)
    RISK_CRITICAL_BURST    — Burst count for Critical risk (default: 8)
    RISK_HIGH_BURST        — Burst count for High risk (default: 5)
    RISK_MEDIUM_BURST      — Burst count for Medium risk (default: 3)

Settings can be provided via:
    1. .env file in the project root
    2. Environment variables
    3. CLI flags (highest priority)
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional


def _find_env_file() -> Optional[Path]:
    """Search for a .env file starting from the project root."""
    # Check current working directory first
    cwd_env = Path.cwd() / ".env"
    if cwd_env.exists():
        return cwd_env

    # Check relative to this package file
    package_dir = Path(__file__).resolve().parent.parent
    package_env = package_dir / ".env"
    if package_env.exists():
        return package_env

    return None


def _parse_env_file(env_path: Path) -> dict[str, str]:
    """
    Parse a simple .env file (KEY=VALUE format).

    Handles:
        - Lines with KEY=VALUE
        - Lines with quotes around values: KEY="value" or KEY='value'
        - Inline comments: KEY=value # comment
        - Blank lines and comment-only lines
    """
    env_vars: dict[str, str] = {}
    with open(env_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()

            # Remove surrounding quotes
            if (len(value) >= 2 and
                    (value[0] == value[-1] and value[0] in ('"', "'"))):
                value = value[1:-1]

            # Remove inline comments (only if not inside quotes)
            if "#" in value:
                value = value.split("#", 1)[0].strip()

            if key:
                env_vars[key] = value

    return env_vars


def load_config(cli_args: dict[str, Any]) -> dict[str, int]:
    """
    Load configuration, merging .env, environment variables, and CLI args.

    CLI arguments take highest priority, followed by environment variables,
    then .env file values, then built-in defaults.

    Args:
        cli_args: Dictionary of CLI argument values (may contain None).

    Returns:
        Resolved configuration dictionary with integer values.
    """
    # Defaults
    config = {
        "suspicious_threshold": 3,
        "burst_window_seconds": 60,
        "burst_threshold": 3,
        "risk_critical_attempts": 10,
        "risk_high_attempts": 7,
        "risk_medium_attempts": 4,
        "risk_critical_burst": 8,
        "risk_high_burst": 5,
        "risk_medium_burst": 3,
    }

    # Load from .env file
    env_path = _find_env_file()
    if env_path:
        env_vars = _parse_env_file(env_path)
        for key, value in env_vars.items():
            env_key = key.upper()
            config_key = env_key.lower()
            if config_key in config:
                try:
                    config[config_key] = int(value)
                except ValueError:
                    pass  # Keep default if value is not a valid integer

    # Override with environment variables
    env_mapping = {
        "SUSPICIOUS_THRESHOLD": "suspicious_threshold",
        "BURST_WINDOW_SECONDS": "burst_window_seconds",
        "BURST_THRESHOLD": "burst_threshold",
        "RISK_CRITICAL_ATTEMPTS": "risk_critical_attempts",
        "RISK_HIGH_ATTEMPTS": "risk_high_attempts",
        "RISK_MEDIUM_ATTEMPTS": "risk_medium_attempts",
        "RISK_CRITICAL_BURST": "risk_critical_burst",
        "RISK_HIGH_BURST": "risk_high_burst",
        "RISK_MEDIUM_BURST": "risk_medium_burst",
    }

    for env_key, config_key in env_mapping.items():
        env_value = os.environ.get(env_key)
        if env_value is not None:
            try:
                config[config_key] = int(env_value)
            except ValueError:
                pass

    # Override with CLI arguments (highest priority)
    cli_mapping = {
        "suspicious_threshold": "suspicious_threshold",
        "window": "burst_window_seconds",
        "burst_threshold": "burst_threshold",
    }

    for cli_key, config_key in cli_mapping.items():
        cli_value = cli_args.get(cli_key)
        if cli_value is not None:
            try:
                config[config_key] = int(cli_value)
            except (ValueError, TypeError):
                pass

    return config


def apply_config_to_detection(config: dict) -> None:
    """
    Update the detection module's risk tier constants with config values.

    This modifies the global RISK_TIERS_ATTEMPTS and RISK_TIERS_BURST lists
    in the detection module at runtime.
    """
    from colorama import Fore

    from .detection import RISK_TIERS_ATTEMPTS, RISK_TIERS_BURST

    RISK_TIERS_ATTEMPTS.clear()
    RISK_TIERS_ATTEMPTS.append((
        config["risk_critical_attempts"], "Critical", Fore.RED,
    ))
    RISK_TIERS_ATTEMPTS.append((
        config["risk_high_attempts"], "High", Fore.LIGHTRED_EX,
    ))
    RISK_TIERS_ATTEMPTS.append((
        config["risk_medium_attempts"], "Medium", Fore.YELLOW,
    ))
    RISK_TIERS_ATTEMPTS.append((0, "Low", Fore.GREEN))

    RISK_TIERS_BURST.clear()
    RISK_TIERS_BURST.append((
        config["risk_critical_burst"], Fore.MAGENTA + "CRITICAL",
    ))
    RISK_TIERS_BURST.append((
        config["risk_high_burst"], Fore.LIGHTRED_EX + "HIGH",
    ))
    RISK_TIERS_BURST.append((
        config["risk_medium_burst"], Fore.YELLOW + "MEDIUM",
    ))
    RISK_TIERS_BURST.append((0, Fore.GREEN + "LOW"))
