"""routes/whois_routes.py - WHOIS & Domain Intelligence API."""

from flask import Blueprint, request, jsonify

from services.whois_service import analyze_domain
from utils.validators import extract_domain, is_valid_domain, ValidationError
from utils.logger import get_logger

logger = get_logger(__name__)

whois_bp = Blueprint("whois", __name__, url_prefix="/api/whois")


@whois_bp.route("/analyze", methods=["POST"])
def analyze():
    payload = request.get_json(silent=True) or {}
    raw = payload.get("domain", "")

    if not raw:
        return jsonify({"success": False, "error": "Domain field is required."}), 400

    domain = extract_domain(raw)
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": f"'{raw}' is not a valid domain."}), 400

    try:
        result = analyze_domain(domain)
        return jsonify({"success": True, "data": result})
    except Exception as exc:  # noqa: BLE001
        logger.exception("Domain analysis failed")
        return jsonify({"success": False, "error": f"Analysis failed: {exc}"}), 500
