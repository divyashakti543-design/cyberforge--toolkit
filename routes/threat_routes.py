"""routes/threat_routes.py - Threat Intelligence lookup API."""

from flask import Blueprint, request, jsonify

from services.threat_service import lookup_indicator
from utils.logger import get_logger

logger = get_logger(__name__)

threat_bp = Blueprint("threat", __name__, url_prefix="/api/threat")


@threat_bp.route("/lookup", methods=["POST"])
def lookup():
    payload = request.get_json(silent=True) or {}
    indicator = payload.get("indicator", "")
    if not isinstance(indicator, str) or not indicator.strip():
        return jsonify({"success": False, "error": "Indicator is required."}), 400
    if len(indicator) > 2000:
        return jsonify({"success": False, "error": "Indicator is too long (max 2000 characters)."}), 400
    try:
        return jsonify({"success": True, "data": lookup_indicator(indicator)})
    except Exception as exc:  # noqa: BLE001
        logger.exception("Threat lookup failed")
        return jsonify({"success": False, "error": f"Lookup failed: {exc}"}), 500
