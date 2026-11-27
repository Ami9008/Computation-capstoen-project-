
from flask import Flask, jsonify

app = Flask(__name__)

# Application configuration
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024


@app.get("/")
def home():
    return jsonify({
        "application": "Cloud Security Configuration Checker",
        "version": "1.0.0",
        "status": "running"
    })


@app.get("/health")
def health_check():
    return jsonify({
        "status": "healthy",
        "service": "backend"
    }), 200


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )

