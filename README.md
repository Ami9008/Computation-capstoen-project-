# Cloud Security Configuration Checker

A Python Flask-based security assessment tool that identifies common cloud configuration misconfigurations, evaluates security risk, and maintains a history of security scans.

## Overview

The Cloud Security Configuration Checker is an academic cybersecurity project designed to demonstrate how common cloud security configuration weaknesses can be identified through automated checks.

The application analyzes simulated cloud configuration files, detects security issues, calculates a risk score, and presents the results through a web-based dashboard.

**Note:** This is a local simulation and does not connect to or scan live AWS infrastructure.

## Features

- **Automated Security Scanning:** Analyzes JSON-based cloud configuration files.
- **Misconfiguration Detection:** Identifies four common security issues.
- **Risk Assessment:** Calculates a risk score based on finding severity.
- **Interactive Dashboard:** Displays scan results and security metrics.
- **Scan History:** Stores previous scan results using SQLite.
- **Input Validation:** Rejects malformed or invalid configuration files.
- **Automated Testing:** Includes pytest-based tests for core scanner functionality.

## Security Checks

| Rule ID | Security Check | Severity |
|---|---|---|
| CSC-001 | Public Storage Access | Critical |
| CSC-002 | Excessive Permissions | High |
| CSC-003 | Shared Administrator Account | High |
| CSC-004 | Missing Backup Configuration | High |

## Risk Scoring

The application uses a project-defined weighted risk-scoring mechanism.

| Severity | Weight |
|---|---:|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |

The total score is capped at 100.

Risk classification:

- 0–29: Low
- 30–59: Medium
- 60–79: High
- 80–100: Critical

These weights and thresholds are heuristic values defined for this academic prototype. They are not an industry-standard risk scoring framework.

## Technology Stack

- **Programming Language:** Python
- **Backend Framework:** Flask
- **Frontend:** HTML, CSS, JavaScript
- **Database:** SQLite
- **Testing:** Pytest
- **System Monitoring:** psutil
- **Version Control:** Git and GitHub

## Project Structure

```text
cloud-security-checker/
├── app.py
├── config.py
├── requirements.txt
├── engine/
│   ├── __init__.py
│   ├── scanner.py
│   ├── rules.py
│   └── risk_analyzer.py
├── database/
│   ├── __init__.py
│   └── db.py
├── sample_configs/
│   ├── vulnerable_config.json
│   └── secure_config.json
├── templates/
│   ├── dashboard.html
│   ├── index.html
│   └── results.html
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── dashboard.js
├── tests/
│   ├── __init__.py
│   └── test_scanner.py
└── reports/
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Ami9008/Computation-capstoen-project-.git
cd Computation-capstoen-project-
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

Linux / Fedora:

```bash
source .venv/bin/activate
```

Windows:

```bash
.venv\Scripts\activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Start the application

```bash
python app.py
```

### 6. Open the dashboard

Visit:

http://127.0.0.1:5000

## Running Automated Tests

Execute:

```bash
pytest -v
```

The current test suite contains five tests covering:

1. Detection of four findings in the vulnerable configuration.
2. Recognition of the secure configuration.
3. Public storage access detection.
4. Excessive permissions detection.
5. Rejection of invalid JSON configuration files.

**Verified result:** 5 tests passed.

## Sample Configurations

Two sample configurations are included:

- `vulnerable_config.json`: Contains deliberately introduced security weaknesses for testing.
- `secure_config.json`: Represents a configuration with the checks addressed.

The vulnerable sample produces four findings and a risk score of 70 (High). The secure sample produces zero findings and a risk score of 0 (Low).

## Performance and Resource Evaluation

The application was evaluated locally using a simulated vulnerable configuration.

| Metric | Observed Result |
|---|---:|
| Individual scan execution time | 0.067 ms |
| Number of repeated scans | 1,000 |
| Average time per repeated scan | 0.0137 ms |
| CPU time consumed | 0.01 seconds |
| Memory before testing | 14.79 MB |
| Memory after testing | 14.94 MB |

These are measurements from a local microbenchmark, not production cloud performance figures. The individual scan measurement and repeated-scan measurement were obtained in separate runs.

## Limitations

- The application uses simulated cloud configuration data.
- It does not connect to live AWS, Azure, or Google Cloud environments.
- Security detection is limited to the four implemented rules.
- Risk scores use a project-defined heuristic.
- Performance measurements represent local execution only.
- The application is an academic prototype, not a production cloud security platform.

## Future Enhancements

- Integration with actual cloud provider APIs.
- Additional security rules based on CIS benchmarks.
- Support for multiple cloud platforms.
- Exportable security assessment reports.
- User authentication and role-based access control.
- Advanced risk prioritization and trend analysis.

## Author

**Amitabh Srivastava**

B.Tech Computer Science and Engineering — Cybersecurity

K.R. Mangalam University

## Project Repository

[GitHub Repository](https://github.com/Ami9008/Computation-capstoen-project-)

