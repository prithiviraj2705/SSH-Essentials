"""Tests for ssh_sentinel.cli module."""

import json

from ssh_sentinel.cli import main


class TestCLIMain:
    """Integration tests for the CLI main function."""

    def test_basic_run(self, sample_log_file, capsys):
        """CLI should run successfully against the sample log."""
        result = main(["-i", sample_log_file])
        assert result == 0
        captured = capsys.readouterr()
        assert "SSH LOG ANALYSIS REPORT" in captured.out
        assert "Total Logs" in captured.out

    def test_text_output(self, sample_log_file, tmp_path):
        """CLI should save a text report when -o is specified."""
        output_file = str(tmp_path / "report.txt")
        result = main(["-i", sample_log_file, "-o", output_file])
        assert result == 0
        with open(output_file) as f:
            report = f.read()
        assert "SSH LOG ANALYSIS REPORT" in report

    def test_json_output(self, sample_log_file, tmp_path):
        """CLI should save a JSON report when --json is specified."""
        json_file = str(tmp_path / "report.json")
        result = main(["-i", sample_log_file, "--json", json_file])
        assert result == 0
        with open(json_file) as f:
            data = json.load(f)
        assert "total_logs" in data
        assert "compromise_indicators" in data
        assert "burst_detection" in data

    def test_missing_file(self, capsys):
        """CLI should return error for missing file."""
        result = main(["-i", "/nonexistent/path/auth.log"])
        assert result == 1
        captured = capsys.readouterr()
        assert "Error" in captured.out

    def test_window_flag(self, sample_log_file, capsys):
        """--window flag should affect burst detection output."""
        result = main(["-i", sample_log_file, "--window", "5"])
        assert result == 0

    def test_suspicious_threshold_flag(self, sample_log_file, capsys):
        """--suspicious-threshold flag should change detection."""
        result = main(["-i", sample_log_file, "--suspicious-threshold", "10"])
        assert result == 0

    def test_no_color_flag(self, sample_log_file, capsys):
        """--no-color flag should run without errors."""
        result = main(["-i", sample_log_file, "--no-color"])
        assert result == 0

    def test_year_flag(self, sample_log_file, capsys):
        """--year flag should be accepted without errors."""
        result = main(["-i", sample_log_file, "--year", "2024"])
        assert result == 0

    def test_both_outputs(self, sample_log_file, tmp_path):
        """CLI should support both -o and --json simultaneously."""
        text_file = str(tmp_path / "report.txt")
        json_file = str(tmp_path / "report.json")
        result = main([
            "-i", sample_log_file,
            "-o", text_file,
            "--json", json_file,
        ])
        assert result == 0

    def test_compromise_indicator_in_json(self, sample_log_file, tmp_path):
        """Compromise indicators should appear in the JSON output."""
        json_file = str(tmp_path / "report.json")
        main(["-i", sample_log_file, "--json", json_file])
        with open(json_file) as f:
            data = json.load(f)
        # The sample log has admin from 192.168.1.20 with failures then success
        compromised = data["compromise_indicators"]
        admin_compromised = [c for c in compromised if c["user"] == "admin"]
        assert len(admin_compromised) >= 1
