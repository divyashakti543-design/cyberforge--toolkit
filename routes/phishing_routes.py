"""routes/phishing_routes.py - AI Phishing URL Detection API."""

from flask import Blueprint, request, jsonify, current_app

from services.phishing_service import check_url
from services.report_service import save_json_report
from urllib.parse import urlparse
from utils.validators import normalize_url, resolves_to_private_address, ValidationError
from utils.helpers import new_scan_id, now_iso
from utils.logger import get_logger

logger = get_logger(__name__)

phishing_bp = Blueprint("phishing", __name__, url_prefix="/api/phishing")

# In-memory store of recent scans for this session (kept lightweight; a real
# production deployment would back this with a database).
_recent_scans = []


@phishing_bp.route("/analyze", methods=["POST"])
def analyze():
    payload = request.get_json(silent=True) or {}
    raw_url = payload.get("url", "")

    try:
        url = normalize_url(raw_url)
    except ValidationError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    if not current_app.config.get("ALLOW_PRIVATE_TARGETS", True) \
            and resolves_to_private_address(urlparse(url).hostname):
        return jsonify({"success": False,
                        "error": "Scanning private/loopback addresses is disabled on this server."}), 400

    try:
        result = check_url(url, current_app.config["MODEL_DIR"])
        result["scan_id"] = new_scan_id()
        result["timestamp"] = now_iso()

        _recent_scans.insert(0, {
            "scan_id": result["scan_id"],
            "url": url,
            "prediction": result["prediction"],
            "confidence": result["confidence"],
            "timestamp": result["timestamp"],
        })
        del _recent_scans[20:]

        return jsonify({"success": True, "data": result})
    except FileNotFoundError as exc:
        logger.error("Phishing model unavailable: %s", exc)
        return jsonify({
            "success": False,
            "error": "The phishing-detection AI model is not trained yet. "
                     "Run `python ai/train_model.py` after installing "
                     "requirements, then restart the app.",
        }), 503
    except Exception as exc:  # noqa: BLE001
        logger.exception("Phishing analysis failed")
        return jsonify({"success": False, "error": f"Analysis failed: {exc}"}), 500


@phishing_bp.route("/recent", methods=["GET"])
def recent():
    return jsonify({"success": True, "data": _recent_scans})


@phishing_bp.route("/report/<scan_id>", methods=["GET"])
def report_lookup(scan_id):
    """Look up a recent scan summary by ID (for report generation)."""
    for scan in _recent_scans:
        if scan["scan_id"] == scan_id:
            return jsonify({"success": True, "data": scan})
    return jsonify({"success": False, "error": "Scan ID not found."}), 404
