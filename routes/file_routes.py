"""routes/file_routes.py - File Security Analyzer API (upload + hash/malware check)."""

import os
import uuid

from flask import Blueprint, request, jsonify, current_app
from werkzeug.utils import secure_filename

from services.file_service import analyze_file
from utils.validators import allowed_file_extension
from utils.logger import get_logger

logger = get_logger(__name__)

file_bp = Blueprint("file", __name__, url_prefix="/api/file")


@file_bp.route("/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file part in the request."}), 400

    uploaded = request.files["file"]
    if uploaded.filename == "":
        return jsonify({"success": False, "error": "No file selected."}), 400

    allowed = current_app.config.get("ALLOWED_FILE_EXTENSIONS", set())
    if allowed and not allowed_file_extension(uploaded.filename, allowed):
        return jsonify({
            "success": False,
            "error": f"File type not permitted for analysis. Allowed: {sorted(allowed)}",
        }), 400

    upload_dir = current_app.config["UPLOAD_DIR"]
    os.makedirs(upload_dir, exist_ok=True)

    original_name = secure_filename(uploaded.filename)
    temp_name = f"{uuid.uuid4().hex}_{original_name}"
    temp_path = os.path.join(upload_dir, temp_name)

    try:
        uploaded.save(temp_path)
        result = analyze_file(temp_path, original_name)
        return jsonify({"success": True, "data": result})
    except Exception as exc:  # noqa: BLE001
        logger.exception("File analysis failed")
        return jsonify({"success": False, "error": f"Analysis failed: {exc}"}), 500
    finally:
        # Always clean up the uploaded file after analysis - we don't
        # persist user files on disk beyond the scan itself.
        try:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        except OSError as exc:  # noqa: BLE001
            logger.warning("Failed to clean up temp upload %s: %s", temp_path, exc)
