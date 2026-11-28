"""routes/network_routes.py - Network Scanner API."""

from flask import Blueprint, request, jsonify, current_app

from services.network_service import scan_host, COMMON_PORTS
from utils.validators import is_valid_host, resolves_to_private_address, validate_port_range, ValidationError
from utils.logger import get_logger

logger = get_logger(__name__)

network_bp = Blueprint("network", __name__, url_prefix="/api/network")


@network_bp.route("/scan", methods=["POST"])
def scan():
    payload = request.get_json(silent=True) or {}
    host = (payload.get("host") or "").strip()
    scan_mode = payload.get("mode", "common")  # 'common' or 'range'
    port_start = payload.get("port_start")
    port_end = payload.get("port_end")

    if not host or not is_valid_host(host):
        return jsonify({"success": False, "error": "Please provide a valid host/IP to scan."}), 400

    if not current_app.config.get("ALLOW_PRIVATE_TARGETS", True) and resolves_to_private_address(host):
        return jsonify({"success": False,
                        "error": "Scanning private/loopback addresses is disabled on this server."}), 400

    max_ports = current_app.config.get("MAX_PORTS_TO_SCAN", 1024)

    try:
        if scan_mode == "range" and port_start and port_end:
            port_start, port_end = int(port_start), int(port_end)
            validate_port_range(port_start, port_end, max_range=max_ports)
            ports = list(range(port_start, port_end + 1))
        else:
            ports = COMMON_PORTS
    except (ValidationError, ValueError) as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    try:
        result = scan_host(
            host,
            ports=ports,
            timeout=current_app.config.get("NETWORK_SCAN_TIMEOUT", 0.6),
            max_threads=current_app.config.get("MAX_SCAN_THREADS", 100),
        )
        return jsonify({"success": True, "data": result})
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception as exc:  # noqa: BLE001
        logger.exception("Network scan failed")
        return jsonify({"success": False, "error": f"Scan failed: {exc}"}), 500
