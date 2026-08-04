"""Shared test fixtures and helpers for SSH Sentinel tests."""


import pytest


@pytest.fixture
def sample_log_file(tmp_path):
    """Create a temporary SSH auth log file with known content."""
    log_content = """Jun 17 09:15:22 kali sshd[1234]: Accepted password for admin from 192.168.1.10 port 54321 ssh2
Jun 17 09:15:45 kali sshd[1235]: Accepted password for john from 192.168.1.30 port 54322 ssh2

Jun 17 09:16:01 kali sshd[1236]: Failed password for admin from 192.168.1.20 port 54323 ssh2
Jun 17 09:16:05 kali sshd[1237]: Failed password for admin from 192.168.1.20 port 54324 ssh2
Jun 17 09:16:09 kali sshd[1238]: Failed password for admin from 192.168.1.20 port 54325 ssh2
Jun 17 09:16:15 kali sshd[1239]: Failed password for root from 192.168.1.20 port 54326 ssh2

Jun 17 09:17:01 kali sshd[1240]: Failed password for root from 192.168.1.40 port 54327 ssh2
Jun 17 09:17:15 kali sshd[1241]: Failed password for root from 192.168.1.40 port 54328 ssh2

Jun 17 09:18:01 kali sshd[1242]: Accepted password for developer from 192.168.1.50 port 54329 ssh2

Jun 17 09:19:10 kali sshd[1243]: Failed password for test from 192.168.1.60 port 54330 ssh2
Jun 17 09:19:12 kali sshd[1244]: Failed password for test from 192.168.1.60 port 54331 ssh2
Jun 17 09:19:14 kali sshd[1245]: Failed password for test from 192.168.1.60 port 54332 ssh2
Jun 17 09:19:16 kali sshd[1246]: Failed password for test from 192.168.1.60 port 54333 ssh2
Jun 17 09:19:18 kali sshd[1247]: Failed password for test from 192.168.1.60 port 54334 ssh2

Jun 17 09:20:02 kali sshd[1248]: Accepted password for alice from 192.168.1.70 port 54335 ssh2

Jun 17 09:21:01 kali sshd[1249]: Failed password for root from 10.0.0.15 port 60001 ssh2
Jun 17 09:21:04 kali sshd[1250]: Failed password for root from 10.0.0.15 port 60002 ssh2
Jun 17 09:21:07 kali sshd[1251]: Failed password for root from 10.0.0.15 port 60003 ssh2
Jun 17 09:21:10 kali sshd[1252]: Failed password for root from 10.0.0.15 port 60004 ssh2
Jun 17 09:21:13 kali sshd[1253]: Failed password for root from 10.0.0.15 port 60005 ssh2
Jun 17 09:21:16 kali sshd[1254]: Failed password for root from 10.0.0.15 port 60006 ssh2
Jun 17 09:21:19 kali sshd[1255]: Failed password for root from 10.0.0.15 port 60007 ssh2

Jun 17 09:22:30 kali sshd[1256]: Accepted password for backup from 192.168.1.80 port 54336 ssh2

Jun 17 09:23:01 kali sshd[1257]: Failed password for ubuntu from 172.16.0.10 port 61001 ssh2
Jun 17 09:23:05 kali sshd[1258]: Failed password for ubuntu from 172.16.0.10 port 61002 ssh2
Jun 17 09:23:08 kali sshd[1259]: Failed password for ubuntu from 172.16.0.10 port 61003 ssh2

Jun 17 09:24:10 kali sshd[1260]: Accepted password for david from 192.168.1.90 port 54337 ssh2

Jun 17 09:25:01 kali sshd[1261]: Failed password for guest from 203.0.113.15 port 62001 ssh2
Jun 17 09:25:03 kali sshd[1262]: Failed password for guest from 203.0.113.15 port 62002 ssh2
Jun 17 09:25:05 kali sshd[1263]: Failed password for guest from 203.0.113.15 port 62003 ssh2
Jun 17 09:25:07 kali sshd[1264]: Failed password for guest from 203.0.113.15 port 62004 ssh2
Jun 17 09:25:09 kali sshd[1265]: Failed password for guest from 203.0.113.15 port 62005 ssh2
Jun 17 09:25:11 kali sshd[1266]: Failed password for guest from 203.0.113.15 port 62006 ssh2
Jun 17 09:25:13 kali sshd[1267]: Failed password for guest from 203.0.113.15 port 62007 ssh2
Jun 17 09:25:15 kali sshd[1268]: Failed password for guest from 203.0.113.15 port 62008 ssh2

Jun 17 09:26:20 kali sshd[1269]: Accepted password for admin from 192.168.1.20 port 54338 ssh2

Jun 17 09:27:01 kali sshd[1270]: Failed password for oracle from 198.51.100.25 port 63001 ssh2
Jun 17 09:27:03 kali sshd[1271]: Failed password for oracle from 198.51.100.25 port 63002 ssh2
Jun 17 09:27:05 kali sshd[1272]: Failed password for oracle from 198.51.100.25 port 63003 ssh2
Jun 17 09:27:07 kali sshd[1273]: Failed password for oracle from 198.51.100.25 port 63004 ssh2

Jun 17 09:28:15 kali sshd[1274]: Accepted password for user1 from 192.168.1.100 port 54339 ssh2

Jun 17 09:29:01 kali sshd[1275]: Failed password for pi from 100.64.0.10 port 64001 ssh2
Jun 17 09:29:04 kali sshd[1276]: Failed password for pi from 100.64.0.10 port 64002 ssh2
Jun 17 09:29:07 kali sshd[1277]: Failed password for pi from 100.64.0.10 port 64003 ssh2
Jun 17 09:29:10 kali sshd[1278]: Failed password for pi from 100.64.0.10 port 64004 ssh2
Jun 17 09:29:13 kali sshd[1279]: Failed password for pi from 100.64.0.10 port 64005 ssh2

Jun 17 09:30:20 kali sshd[1280]: Accepted password for analyst from 192.168.1.110 port 54340 ssh2

Jun 17 09:31:01 kali sshd[1281]: Failed password for root from 45.77.10.20 port 65001 ssh2
Jun 17 09:31:03 kali sshd[1282]: Failed password for root from 45.77.10.20 port 65002 ssh2
Jun 17 09:31:05 kali sshd[1283]: Failed password for root from 45.77.10.20 port 65003 ssh2
Jun 17 09:31:07 kali sshd[1284]: Failed password for root from 45.77.10.20 port 65004 ssh2
Jun 17 09:31:09 kali sshd[1285]: Failed password for root from 45.77.10.20 port 65005 ssh2
Jun 17 09:31:11 kali sshd[1286]: Failed password for root from 45.77.10.20 port 65006 ssh2
Jun 17 09:31:13 kali sshd[1287]: Failed password for root from 45.77.10.20 port 65007 ssh2
Jun 17 09:31:15 kali sshd[1288]: Failed password for root from 45.77.10.20 port 65008 ssh2
Jun 17 09:31:17 kali sshd[1289]: Failed password for root from 45.77.10.20 port 65009 ssh2
Jun 17 09:31:19 kali sshd[1290]: Failed password for root from 45.77.10.20 port 65010 ssh2

Jun 17 09:32:40 kali sshd[1291]: Accepted password for security from 192.168.1.120 port 54341 ssh2

Jun 17 09:33:01 kali sshd[1292]: Failed password for admin from 192.168.1.150 port 65101 ssh2
Jun 17 09:33:20 kali sshd[1293]: Accepted password for admin from 192.168.1.150 port 65102 ssh2

Jun 17 09:34:01 kali sshd[1294]: Failed password for support from 192.168.1.160 port 65201 ssh2
Jun 17 09:34:05 kali sshd[1295]: Failed password for support from 192.168.1.160 port 65202 ssh2
Jun 17 09:34:09 kali sshd[1296]: Accepted password for support from 192.168.1.160 port 65203 ssh2
"""
    log_file = tmp_path / "auth.log"
    log_file.write_text(log_content)
    return str(log_file)


@pytest.fixture
def empty_log_file(tmp_path):
    """Create an empty log file."""
    log_file = tmp_path / "empty.log"
    log_file.write_text("")
    return str(log_file)


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    """Create a .env file in a temporary directory and set cwd to it."""
    env_path = tmp_path / ".env"
    env_path.write_text(
        "SUSPICIOUS_THRESHOLD=5\n"
        "BURST_WINDOW_SECONDS=120\n"
        "BURST_THRESHOLD=4\n"
    )
    monkeypatch.chdir(tmp_path)
    return env_path
