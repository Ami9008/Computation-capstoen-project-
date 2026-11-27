
"""
Configuration scanner and input validation.
"""

import json

from pathlib import Path
from engine.rules import run_all_rules


class ConfigurationError(Exception):
    """Raised when configuration data is invalid."""


def load_configuration(file_path):

    path = Path(file_path)

    if not path.is_file():
        raise ConfigurationError("Configuration file not found.")

    if path.stat().st_size > 1024 * 1024:
        raise ConfigurationError("Configuration file exceeds 1 MB.")

    try:
        with path.open("r", encoding="utf-8") as file:
            config = json.load(file)

    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ConfigurationError("Invalid JSON configuration.")

    if not isinstance(config, dict):
        raise ConfigurationError("Configuration must be a JSON object.")

    if not isinstance(config.get("storage"), list):
        raise ConfigurationError("Storage must be a list.")

    if not isinstance(config.get("users"), list):
        raise ConfigurationError("Users must be a list.")

    for bucket in config["storage"]:
        if not isinstance(bucket, dict):
            raise ConfigurationError("Invalid storage resource.")

        if not isinstance(bucket.get("public_access"), bool):
            raise ConfigurationError("Invalid public_access value.")

        if not isinstance(bucket.get("backup_enabled"), bool):
            raise ConfigurationError("Invalid backup_enabled value.")

        if not isinstance(bucket.get("encryption_enabled"), bool):
            raise ConfigurationError("Invalid encryption_enabled value.")

    for user in config["users"]:
        if not isinstance(user, dict):
            raise ConfigurationError("Invalid user record.")

        if not isinstance(user.get("permissions"), list):
            raise ConfigurationError("User permissions must be a list.")

        if not isinstance(user.get("shared_account"), bool):
            raise ConfigurationError("Invalid shared_account value.")

    return config


def scan_configuration(file_path):

    config = load_configuration(file_path)

    findings = run_all_rules(config)

    return {
        "cloud_provider": config.get("cloud_provider", "Unknown"),
        "environment": config.get("environment", "Unknown"),
        "total_findings": len(findings),
        "findings": findings
    }

