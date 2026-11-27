
"""
Cloud Security Configuration Checker
Main Flask application.
"""

import logging
import json
import sqlite3

from pathlib import Path

from flask import Flask, jsonify, render_template, request

from engine.scanner import scan_configuration, ConfigurationError
from engine.risk_analyzer import analyze_risk

from database.db import (
    initialize_database,
    save_scan,
    get_scan_history
)


# --------------------------------------------------
# Application configuration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

CONFIGURATIONS = {
    "vulnerable": BASE_DIR / "sample_configs" / "vulnerable_config.json",
    "secure": BASE_DIR / "sample_configs" / "secure_config.json"
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)

logger = logging.getLogger(__name__)


# --------------------------------------------------
# Application factory
# --------------------------------------------------

def create_app():

    app = Flask(__name__)

    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

    # Initialize the database when the application starts.
    initialize_database()

    # --------------------------------------------------
    # Dashboard
    # --------------------------------------------------

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html")

    # --------------------------------------------------
    # Health check
    # --------------------------------------------------

    @app.get("/health")
    def health_check():
        return jsonify({
            "status": "healthy",
            "service": "cloud-security-checker"
        }), 200

    # --------------------------------------------------
    # Execute security scan
    # --------------------------------------------------

    @app.post("/api/scan")
    def run_scan():

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "success": False,
                "error": "A valid JSON request body is required."
            }), 400

        config_name = data.get("config_name")

        if not isinstance(config_name, str):
            return jsonify({
                "success": False,
                "error": "Configuration name must be a string."
            }), 400

        if config_name not in CONFIGURATIONS:
            return jsonify({
                "success": False,
                "error": "Invalid configuration selection."
            }), 400

        config_path = CONFIGURATIONS[config_name]

        try:
            # Verify the selected sample configuration exists.
            if not config_path.is_file():
                return jsonify({
                    "success": False,
                    "error": "Selected configuration file was not found."
                }), 404

            # Run security detection.
            scan_result = scan_configuration(config_path)

            # Calculate overall risk.
            risk_result = analyze_risk(
                scan_result["findings"]
            )

            # Save results in SQLite.
            scan_id = save_scan(
                scan_result,
                risk_result
            )

            logger.info(
                "Scan %s completed: %s risk, score %s",
                scan_id,
                risk_result["risk_level"],
                risk_result["risk_score"]
            )

            return jsonify({
                "success": True,
                "message": "Security scan completed successfully.",
                "scan_id": scan_id,
                "scan": scan_result,
                "risk": risk_result
            }), 201

        except ConfigurationError as error:
            logger.warning("Configuration validation failed: %s", error)

            return jsonify({
                "success": False,
                "error": str(error)
            }), 400

        except sqlite3.Error:
            logger.exception("Database operation failed")

            return jsonify({
                "success": False,
                "error": "Unable to save scan results."
            }), 500

        except Exception:
            logger.exception("Unexpected error during security scan")

            return jsonify({
                "success": False,
                "error": "An unexpected server error occurred."
            }), 500

    # --------------------------------------------------
    # Retrieve scan history
    # --------------------------------------------------

    @app.get("/api/history")
    def scan_history():

        try:
            history = get_scan_history()

            for record in history:
                record["severity_summary"] = json.loads(
                    record["severity_summary"]
                )

                record["findings"] = json.loads(
                    record["findings"]
                )

            return jsonify({
                "success": True,
                "total_scans": len(history),
                "history": history
            }), 200

        except (sqlite3.Error, json.JSONDecodeError):
            logger.exception("Unable to retrieve scan history")

            return jsonify({
                "success": False,
                "error": "Unable to retrieve scan history."
            }), 500

    # --------------------------------------------------
    # Error handlers
    # --------------------------------------------------

    @app.errorhandler(413)
    def request_too_large(error):
        return jsonify({
            "success": False,
            "error": "Request exceeds the 1 MB size limit."
        }), 413

    return app


# --------------------------------------------------
# Application entry point
# --------------------------------------------------

app = create_app()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
