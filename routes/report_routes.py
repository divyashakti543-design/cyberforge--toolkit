"""routes/report_routes.py - Professional Report Generator API (PDF + JSON export)."""

import os

from flask import Blueprint, request, jsonify, current_app, send_from_directory

from services.report_service import generate_pdf_report, save_json_report
from utils.helpers import new_scan_id
from utils.logger import get_logger

logger = get_logger(__name__)

report_bp = Blueprint("report", __name__, url_prefix="/api/report")


@report_bp.route("/generate", methods=["POST"])
def generate():
    payload = request.get_json(silent=True) or {}

    fmt = payload.get("format", "pdf")  # 'pdf' or 'json'
    data = payload.get("data")
    module = payload.get("module", "General")

    if not data or not isinstance(data, dict):
        return jsonify({"success": False, "error": "Report 'data' object is required."}), 400

    data.setdefault("module", module)
    data.setdefault("scan_id", new_scan_id())
    reports_dir = current_app.config["REPORTS_DIR"]
    os.makedirs(reports_dir, exist_ok=True)

    try:
        if fmt == "json":
            path = save_json_report(data, reports_dir, prefix=module.lower().replace(" ", "_"))
        else:
            path = generate_pdf_report(data, reports_dir, prefix=module.lower().replace(" ", "_"))

        filename = os.path.basename(path)
        return jsonify({
            "success": True,
            "data": {
                "filename": filename,
                "download_url": f"/api/report/download/{filename}",
            },
        })
    except Exception as exc:  # noqa: BLE001
        logger.exception("Report generation failed")
        return jsonify({"success": False, "error": f"Report generation failed: {exc}"}), 500


@report_bp.route("/download/<path:filename>", methods=["GET"])
def download(filename):
    reports_dir = current_app.config["REPORTS_DIR"]
    safe_name = os.path.basename(filename)
    if not os.path.exists(os.path.join(reports_dir, safe_name)):
        return jsonify({"success": False, "error": "Report not found."}), 404
    # ?inline=1 lets the frontend render the PDF inside a preview modal
    # (iframe) instead of forcing a browser download.
    inline = request.args.get("inline") == "1"
    return send_from_directory(reports_dir, safe_name, as_attachment=not inline)
