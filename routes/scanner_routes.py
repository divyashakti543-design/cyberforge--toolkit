"""routes/scanner_routes.py - Website Security Scanner API."""

from urllib.parse import urlparse

from flask import Blueprint, request, jsonify, current_app

from services.scanner_service import scan_website
from utils.validators import normalize_url, resolves_to_private_address, ValidationError
from utils.logger import get_logger

logger = get_logger(__name__)

scanner_bp = Blueprint("scanner", __name__, url_prefix="/api/scanner")


@scanner_bp.route("/scan", methods=["POST"])
def scan():
    payload = request.get_json(silent=True) or {}
    try:
        url = normalize_url(payload.get("url", ""))
    except ValidationError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    if not current_app.config.get("ALLOW_PRIVATE_TARGETS", True) \
            and resolves_to_private_address(urlparse(url).hostname):
        return jsonify({"success": False,
                        "error": "Scanning private/loopback addresses is disabled on this server."}), 400

    try:
        result = scan_website(
            url,
            timeout=current_app.config.get("REQUEST_TIMEOUT", 8),
            user_agent=current_app.config.get("USER_AGENT", "CyberForge-Toolkit/1.0"),
        )
        return jsonify({"success": True, "data": result})
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception as exc:  # noqa: BLE001
        logger.exception("Website scan failed")
        return jsonify({"success": False, "error": f"Scan failed: {exc}"}), 500
