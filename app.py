from flask import Flask, request, jsonify
from mysql.connector import Error

from services.risk_engine import analyze_email
from services.investigation_service import save_investigation


app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 128 * 1024


@app.route("/")
def home():
    return "PHISHIELD is running successfully!"


@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "Valid JSON input is required"
        }), 400

    raw_email = data.get("email", "")

    if not isinstance(raw_email, str):
        return jsonify({
            "error": "Email must be text"
        }), 400

    if not raw_email.strip():
        return jsonify({
            "error": "Email content is required"
        }), 400

    if len(raw_email) > 16000:
        return jsonify({
            "error": "Email exceeds the size limit"
        }), 400

    result = analyze_email(raw_email)

    try:
        investigation_id = save_investigation(result)

    except Error:
        app.logger.error("Database operation failed")

        return jsonify({
            "error": "Unable to save investigation"
        }), 500

    result["investigation_id"] = investigation_id

    return jsonify(result), 201


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({
        "error": "Request exceeds the size limit"
    }), 413


if __name__ == "__main__":
    app.run(debug=True)