# SSH Sentinel

A command-line tool that parses SSH authentication logs and flags brute-force
activity using three layers of detection: lifetime attempt counts, a
time-windowed burst check, and a compromise indicator that flags accounts
where a login **succeeded after repeated failures**.

Most basic log counters only ask *"how many times did this fail?"* SSH
Sentinel also asks *"how fast did it fail?"* and *"did the attacker eventually
get in?"* — which are the two questions that actually separate a real
brute-force attack from incidental noise.

## Why This Exists

A simple attempt counter cannot tell the difference between:

- a user who mistyped their password twice, six months apart, and
- an automated script firing 10 password guesses in 12 seconds.

SSH Sentinel tells these apart with a **sliding time-window algorithm**: it
only flags a burst when N or more failed attempts occur within a configurable
time window (default: 60 seconds), rather than relying on a lifetime total.
It separately tracks whether any flagged account **eventually succeeded** — the
single strongest signal that an attack may have actually worked.

## Features

- **Regex-based log parsing** — extracts timestamp, status, user, and source
  IP from standard SSH auth log lines, with malformed/irrelevant lines safely
  skipped instead of crashing the script.
- **Lifetime attempt summary** — per user/IP attempt counts with severity
  tiers (Low / Medium / High / Critical).
- **Time-windowed burst detection** — a sliding-window check that flags rapid
  attempt clusters (e.g. 8 failures in 60 seconds) separately from slow,
  spread-out attempts that are unlikely to be automated.
- **Compromise indicator** — flags any user/IP pair where a login *succeeded*
  after one or more prior failures, with the exact timestamp of the
  successful login for follow-up investigation.
- **Colored terminal output** for quick visual triage.
- **Exportable reports** — plain text (`-o`) and structured JSON (`--json`)
  for feeding into other tools or dashboards.
- **Configurable thresholds** — all detection parameters are configurable via
  CLI flags, environment variables, or a `.env` file.

## Installation

### From source

```bash
git clone https://github.com/Code1nception/ssh-sentinel.git
cd ssh-sentinel
pip install .
```

### Development installation (with test tools)

```bash
pip install -e ".[dev]"
```

Requires Python 3.8+.

## Usage

```bash
ssh-sentinel -i <path-to-ssh-log>
```

Or run as a module:

```bash
python -m ssh_sentinel -i <path-to-ssh-log>
```

### Options

| Flag | Description |
|---|---|
| `-i`, `--input` | Path to the SSH log file (required) |
| `-o`, `--output` | Save the plain-text report to a file |
| `--json` | Save a structured JSON report to a file |
| `--window` | Burst detection time window in seconds (default: 60) |
| `--suspicious-threshold` | Minimum attempts to flag as suspicious (default: 3) |
| `--burst-threshold` | Minimum burst count to include in report (default: 3) |
| `--year` | Year to prepend to log timestamps (default: current year) |
| `--no-color` | Disable colored terminal output |
| `--version` | Show version and exit |

### Examples

```bash
# Basic usage
ssh-sentinel -i /var/log/auth.log

# With custom burst window and suspicious threshold
ssh-sentinel -i auth.log --window 120 --suspicious-threshold 5

# Save both text and JSON reports
ssh-sentinel -i auth.log -o report.txt --json report.json

# Specify year for logs from a different year
ssh-sentinel -i old_auth.log --year 2024

# Run as module
python -m ssh_sentinel -i auth.log --no-color
```

## Configuration

All detection thresholds can be configured through three sources (highest
priority first): **CLI flags**, **environment variables**, and a **`.env`
file**.

### .env File

Place a `.env` file in the project root to set persistent defaults:

```env
SUSPICIOUS_THRESHOLD=3
BURST_WINDOW_SECONDS=60
BURST_THRESHOLD=3
RISK_CRITICAL_ATTEMPTS=10
RISK_HIGH_ATTEMPTS=7
RISK_MEDIUM_ATTEMPTS=4
RISK_CRITICAL_BURST=8
RISK_HIGH_BURST=5
RISK_MEDIUM_BURST=3
```

See [`.env.example`](.env.example) for the complete reference.

### Environment Variables

The same keys can be set as environment variables:

```bash
export SUSPICIOUS_THRESHOLD=5
export BURST_WINDOW_SECONDS=120
ssh-sentinel -i auth.log
```

### Configuration Priority

1. **CLI flags** (highest priority)
2. **Environment variables**
3. **`.env` file** values
4. **Built-in defaults** (lowest priority)

## JSON Output Structure

```json
{
  "report_time": "2026-08-04 12:00:00",
  "total_logs": 64,
  "successful_logins": 10,
  "failed_logins": 54,
  "user_ip_summary": [
    { "user": "root", "ip": "45.77.10.20", "attempts": 10 }
  ],
  "suspicious_accounts": [
    { "user": "root", "ip": "45.77.10.20", "attempts": 10, "risk": "Critical" }
  ],
  "burst_detection": [
    { "ip": "45.77.10.20", "burst_attempts": 10, "risk": "CRITICAL" }
  ],
  "compromise_indicators": [
    { "user": "admin", "ip": "192.168.1.20", "success_time": "2025-06-17T09:26:20" }
  ]
}
```

This makes the output usable as input to other tooling — a SIEM pipeline, a
dashboard, or an alerting script — rather than terminal output only.

## How Detection Works

1. **Parsing** — each log line is matched against a regex that captures the
   timestamp, result (`Accepted`/`Failed`), username, and source IP. Lines
   that don't match this shape (connection messages, PAM session logs, etc.)
   are skipped rather than causing a crash.
2. **Lifetime counting** — every (user, IP) pair is tallied across the whole
   file; attempts meeting the `--suspicious-threshold` trigger a baseline
   "suspicious" flag with severity tiers.
3. **Burst detection** — for each IP, failed-attempt timestamps are sorted
   and walked with a two-pointer sliding window. If any window of
   `--window` seconds (default 60) contains `--burst-threshold`-or-more
   failures, that IP is flagged with a burst risk level, independent of its
   lifetime count.
4. **Compromise detection** — events for each IP are replayed in chronological
   order. If a username fails at least once and is later seen with an
   `Accepted` result, that pair is flagged as a compromise indicator — this
   is treated as the highest-severity signal of the three, since it suggests
   the attack may have succeeded.

## Example Output

Run against [`samples/sample_auth.log`](samples/sample_auth.log):

```
SSH LOG ANALYSIS REPORT
==================================================
Total Logs         : 64
Successful Logins  : 10
Failed Logins      : 54

USER/IP SUMMARY
==================================================
root                 45.77.10.20          Attempts: 10
admin                192.168.1.20         Attempts: 4
guest                203.0.113.15         Attempts: 8
...

SUSPICIOUS ACCOUNTS
==================================================

[Critical] Possible Brute Force
Target User : root
IP Address  : 45.77.10.20
Attempts    : 10

BURST DETECTION (60s Window)
==================================================
IP: 45.77.10.20      Burst Attempts: 10   Risk: CRITICAL

COMPROMISE INDICATORS
==================================================

[CRITICAL] Successful Login After Failed Attempts
Target User : admin
IP Address  : 192.168.1.20
Success Time: 2025-06-17T09:26:20
```

## Running Tests

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=ssh_sentinel --cov-report=term-missing
```

## Project Structure

```
ssh-sentinel/
├── ssh_sentinel/          # Source package
│   ├── __init__.py        # Package metadata
│   ├── __main__.py        # python -m ssh_sentinel entry point
│   ├── cli.py             # CLI argument parsing and main()
│   ├── parser.py          # Log parsing
│   ├── detection.py       # Brute-force, burst, and compromise detection
│   ├── report.py          # Text, JSON, and colored report builders
│   └── config.py          # .env and environment variable configuration
├── tests/                 # Test suite
│   ├── conftest.py        # Shared fixtures and sample log generator
│   ├── test_parser.py     # Parser tests
│   ├── test_detection.py  # Detection algorithm tests
│   ├── test_report.py     # Report builder tests
│   ├── test_config.py     # Configuration tests
│   └── test_cli.py        # CLI integration tests
├── samples/               # Sample log files
│   └── sample_auth.log
├── .env                   # Configuration (edit to customize)
├── .env.example           # Reference configuration template
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml         # GitHub Actions CI
├── LICENSE
├── pyproject.toml         # Build configuration and dependencies
└── README.md
```

## License

MIT — see [LICENSE](LICENSE) for details.
