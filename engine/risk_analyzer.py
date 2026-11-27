
"""
Risk scoring and classification engine.
"""

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3
}


def analyze_risk(findings):

    risk_score = sum(
        SEVERITY_WEIGHTS.get(finding["severity"], 0)
        for finding in findings
    )

    # Keep the score within 0-100.
    risk_score = min(risk_score, 100)

    if risk_score >= 80:
        risk_level = "CRITICAL"
    elif risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    severity_summary = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in findings:
        severity = finding["severity"]

        if severity in severity_summary:
            severity_summary[severity] += 1

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "severity_summary": severity_summary
    }

