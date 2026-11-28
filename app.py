"""
app.py
-------
CyberForge Cybersecurity Toolkit — application entry point.

Run locally with:
    python app.py

This file wires together the Flask application factory, registers all
feature blueprints, configures logging/error handling, and (optionally)
kicks off first-run model training if no trained phishing model exists.
"""

import os
from flask import Flask, jsonify, render_template

from config import get_config
from utils.logger import get_logger

logger = get_logger(__name__)


def create_app():
    app = Flask(__name__)
    app.config.from_object(get_config())

    # Ensure required runtime directories exist
    for path in (
        app.config["MODEL_DIR"], app.config["DATASET_DIR"],
        app.config["UPLOAD_DIR"], app.config["REPORTS_DIR"],
        app.config["LOG_DIR"],
    ):
        os.makedirs(path, exist_ok=True)

    _register_blueprints(app)
    _register_error_handlers(app)

    return app


def _register_blueprints(app):
    from routes.dashboard_routes import dashboard_bp
    from routes.phishing_routes import phishing_bp
    from routes.password_routes import password_bp
    from routes.whois_routes import whois_bp
    from routes.file_routes import file_bp
    from routes.network_routes import network_bp
    from routes.scanner_routes import scanner_bp
    from routes.threat_routes import threat_bp
    from routes.report_routes import report_bp

    app.register_blueprint(dashboard_bp)
    app.register_blueprint(phishing_bp)
    app.register_blueprint(password_bp)
    app.register_blueprint(whois_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(network_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(threat_bp)
    app.register_blueprint(report_bp)


def _register_error_handlers(app):
    @app.errorhandler(404)
    def not_found(_error):
        if _wants_json():
            return jsonify({"success": False, "error": "Resource not found."}), 404
        return render_template("index.html"), 404

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify({"success": False, "error": "Uploaded file exceeds the maximum allowed size."}), 413

    @app.errorhandler(500)
    def server_error(error):
        logger.exception("Unhandled server error: %s", error)
        return jsonify({"success": False, "error": "An internal server error occurred."}), 500


def _wants_json():
    from flask import request
    return request.path.startswith("/api/")


def _maybe_train_model_on_first_run(app):
    """
    If no trained phishing model exists yet, attempt to train one
    automatically from the bundled dataset so the app works out of the
    box after `pip install -r requirements.txt`. This can take a couple
    of minutes on first launch.
    """
    model_path = app.config["PHISHING_MODEL_PATH"]
    if os.path.exists(model_path):
        return

    logger.warning(
        "No trained phishing model found at %s. "
        "Attempting first-run training from the bundled dataset "
        "(this can take a few minutes)...",
        model_path,
    )
    try:
        from ai.train_model import train_and_save
        train_and_save(app.config["DATASET_DIR"], app.config["MODEL_DIR"])
        logger.info("First-run model training complete.")
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "Automatic model training failed (%s). The Phishing Detection "
            "module will be unavailable until you run "
            "`python ai/train_model.py` manually.", exc,
        )


app = create_app()

if __name__ == "__main__":
    _maybe_train_model_on_first_run(app)
    port = int(os.getenv("PORT", 5000))
    # Bind to localhost by default; the Werkzeug debugger allows remote code
    # execution, so never combine DEBUG with a public bind address.
    host = os.getenv("HOST", "127.0.0.1")
    app.run(host=host, port=port, debug=app.config["DEBUG"])
