"""routes/password_routes.py - Advanced Password Security Analyzer API."""

from flask import Blueprint, request, jsonify

from services.password_service import analyze_password
from utils.logger import get_logger

logger = get_logger(__name__)

password_bp = Blueprint("password", __name__, url_prefix="/api/password")


@password_bp.route("/analyze", methods=["POST"])
def analyze():
    payload = request.get_json(silent=True) or {}
    password = payload.get("password", "")

    if not password:
        return jsonify({"success": False, "error": "Password field is required."}), 400
    if len(password) > 256:
        return jsonify({"success": False, "error": "Password is too long (max 256 characters)."}), 400

    try:
        result = analyze_password(password)
        # NOTE: the raw password itself is intentionally never included in
        # the response or logged, only derived metrics.
        return jsonify({"success": True, "data": result})
    except Exception as exc:  # noqa: BLE001
        logger.exception("Password analysis failed")
        return jsonify({"success": False, "error": f"Analysis failed: {exc}"}), 500
