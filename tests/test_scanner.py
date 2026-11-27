
import pytest

from pathlib import Path

from engine.scanner import (
    scan_configuration,
    load_configuration,
    ConfigurationError
)

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_DIR = BASE_DIR / "sample_configs"


def test_vulnerable_configuration_detects_four_findings():
    result = scan_configuration(
        SAMPLE_DIR / "vulnerable_config.json"
    )

    assert result["total_findings"] == 4


def test_secure_configuration_has_no_findings():
    result = scan_configuration(
        SAMPLE_DIR / "secure_config.json"
    )

    assert result["total_findings"] == 0
    assert result["findings"] == []


def test_public_storage_detection():
    result = scan_configuration(
        SAMPLE_DIR / "vulnerable_config.json"
    )

    rule_ids = [
        finding["rule_id"]
        for finding in result["findings"]
    ]

    assert "CSC-001" in rule_ids


def test_excessive_permissions_detection():
    result = scan_configuration(
        SAMPLE_DIR / "vulnerable_config.json"
    )

    rule_ids = [
        finding["rule_id"]
        for finding in result["findings"]
    ]

    assert "CSC-002" in rule_ids


def test_invalid_json_raises_configuration_error(tmp_path):
    invalid_file = tmp_path / "invalid.json"
    invalid_file.write_text(
        "{ invalid json }",
        encoding="utf-8"
    )

    with pytest.raises(ConfigurationError):
        load_configuration(invalid_file)
