
"""
Security detection rules for simulated cloud configurations.
"""

SEVERITY_LEVELS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1
}


def create_finding(rule_id, title, severity, resource,
                   description, recommendation):

    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "resource": resource,
        "description": description,
        "recommendation": recommendation
    }


def check_public_storage(config):
    findings = []

    for bucket in config.get("storage", []):
        if bucket.get("public_access") is True:
            findings.append(create_finding(
                "CSC-001",
                "Public Storage Access",
                "CRITICAL",
                bucket.get("name", "Unknown"),
                "Cloud storage is configured for public access.",
                "Disable public access and restrict access "
                "to authorized identities."
            ))

    return findings


def check_excessive_permissions(config):
    findings = []

    for user in config.get("users", []):
        permissions = user.get("permissions", [])

        if "*" in permissions:
            findings.append(create_finding(
                "CSC-002",
                "Excessive Permissions",
                "HIGH",
                user.get("username", "Unknown"),
                "User has wildcard permissions.",
                "Apply least-privilege access and assign "
                "only necessary permissions."
            ))

    return findings


def check_shared_admin_accounts(config):
    findings = []

    for user in config.get("users", []):
        if (
            user.get("role") == "admin"
            and user.get("shared_account") is True
        ):
            findings.append(create_finding(
                "CSC-003",
                "Shared Administrator Account",
                "HIGH",
                user.get("username", "Unknown"),
                "Administrator account is marked as shared.",
                "Use individually assigned administrator "
                "accounts with separate credentials."
            ))

    return findings


def check_missing_backups(config):
    findings = []

    for bucket in config.get("storage", []):
        if bucket.get("backup_enabled") is False:
            findings.append(create_finding(
                "CSC-004",
                "Missing Backup Configuration",
                "HIGH",
                bucket.get("name", "Unknown"),
                "Storage resource does not have backups enabled.",
                "Enable scheduled backups and test data restoration."
            ))

    return findings


def run_all_rules(config):
    findings = []

    checks = [
        check_public_storage,
        check_excessive_permissions,
        check_shared_admin_accounts,
        check_missing_backups
    ]

    for check in checks:
        findings.extend(check(config))

    return findings

