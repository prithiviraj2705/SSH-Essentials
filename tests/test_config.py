"""Tests for ssh_sentinel.config module."""


from ssh_sentinel.config import _parse_env_file, load_config


class TestParseEnvFile:
    """Tests for the .env file parser."""

    def test_basic_parsing(self, tmp_path):
        """Basic KEY=VALUE lines should be parsed correctly."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            "KEY1=value1\n"
            "KEY2=42\n"
        )
        result = _parse_env_file(env_file)
        assert result["KEY1"] == "value1"
        assert result["KEY2"] == "42"

    def test_quoted_values(self, tmp_path):
        """Quoted values should have quotes stripped."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            'KEY1="double quoted"\n'
            "KEY2='single quoted'\n"
        )
        result = _parse_env_file(env_file)
        assert result["KEY1"] == "double quoted"
        assert result["KEY2"] == "single quoted"

    def test_comments_skipped(self, tmp_path):
        """Lines starting with # should be skipped."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            "# This is a comment\n"
            "KEY1=value1\n"
            "# Another comment\n"
            "KEY2=value2\n"
        )
        result = _parse_env_file(env_file)
        assert result == {"KEY1": "value1", "KEY2": "value2"}

    def test_blank_lines_skipped(self, tmp_path):
        """Blank lines should be skipped."""
        env_file = tmp_path / ".env"
        env_file.write_text("\n\nKEY1=value1\n\n\n")
        result = _parse_env_file(env_file)
        assert result == {"KEY1": "value1"}

    def test_inline_comments(self, tmp_path):
        """Inline comments after values should be stripped."""
        env_file = tmp_path / ".env"
        env_file.write_text("KEY1=value1 # this is a comment\n")
        result = _parse_env_file(env_file)
        assert result["KEY1"] == "value1"


class TestLoadConfig:
    """Tests for the load_config function."""

    def test_default_values(self):
        """Default values should be returned with no .env or env vars."""
        config = load_config({})
        assert config["suspicious_threshold"] == 3
        assert config["burst_window_seconds"] == 60
        assert config["burst_threshold"] == 3

    def test_cli_override(self):
        """CLI arguments should override defaults."""
        cli_args = {
            "suspicious_threshold": 10,
            "window": 120,
            "burst_threshold": 5,
        }
        config = load_config(cli_args)
        assert config["suspicious_threshold"] == 10
        assert config["burst_window_seconds"] == 120
        assert config["burst_threshold"] == 5

    def test_env_var_override(self, monkeypatch):
        """Environment variables should override defaults."""
        monkeypatch.setenv("SUSPICIOUS_THRESHOLD", "7")
        monkeypatch.setenv("BURST_WINDOW_SECONDS", "90")
        config = load_config({})
        assert config["suspicious_threshold"] == 7
        assert config["burst_window_seconds"] == 90

    def test_cli_beats_env(self, monkeypatch):
        """CLI arguments should take priority over environment variables."""
        monkeypatch.setenv("SUSPICIOUS_THRESHOLD", "7")
        cli_args = {"suspicious_threshold": 10, "window": None, "burst_threshold": None}
        config = load_config(cli_args)
        assert config["suspicious_threshold"] == 10

    def test_env_file_override(self, env_file):
        """.env file values should override defaults."""
        config = load_config({})
        assert config["suspicious_threshold"] == 5
        assert config["burst_window_seconds"] == 120
        assert config["burst_threshold"] == 4

    def test_invalid_int_keeps_default(self, monkeypatch):
        """Invalid integer values should keep the default."""
        monkeypatch.setenv("SUSPICIOUS_THRESHOLD", "not_a_number")
        config = load_config({})
        assert config["suspicious_threshold"] == 3  # default kept

    def test_cli_none_keeps_env(self, monkeypatch):
        """None CLI values should not override env vars."""
        monkeypatch.setenv("BURST_WINDOW_SECONDS", "45")
        cli_args = {"suspicious_threshold": None, "window": None, "burst_threshold": None}
        config = load_config(cli_args)
        assert config["burst_window_seconds"] == 45
