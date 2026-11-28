"""
services/file_service.py
---------------------------
File Security Analyzer: computes MD5/SHA1/SHA256 hashes for an uploaded
file, checks against the local malicious-hash dataset, inspects basic
file metadata, and assigns a risk assessment.
"""

import os
import csv
import hashlib

from utils.logger import get_logger
from utils.helpers import human_bytes

logger = get_logger(__name__)

_MALICIOUS_HASHES_FILE = os.path.join(
    os.path.dirname(__file__), "..", "datasets", "malicious_hashes.csv"
)

_HIGH_RISK_EXTENSIONS = {"exe", "dll", "scr", "bat", "vbs", "js", "jar", "ps1", "com", "cmd"}
_MEDIUM_RISK_EXTENSIONS = {"zip", "rar", "7z", "apk", "docm", "xlsm", "pptm"}


def _load_malicious_hashes() -> dict:
    """Load malicious hash dataset indexed by every hash type for O(1) lookup."""
    index = {}
    try:
        with open(_MALICIOUS_HASHES_FILE, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                for hash_type in ("md5", "sha1", "sha256"):
                    if row.get(hash_type):
                        index[row[hash_type].lower()] = row
    except FileNotFoundError:
        logger.warning("Malicious hashes dataset not found.")
    return index


def compute_hashes(file_path: str) -> dict:
    """Stream the file in chunks to compute MD5/SHA1/SHA256 without loading it fully into memory."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def _file_metadata(file_path: str, original_filename: str) -> dict:
    size = os.path.getsize(file_path)
    ext = original_filename.rsplit(".", 1)[-1].lower() if "." in original_filename else ""
    return {
        "filename": original_filename,
        "extension": ext,
        "size_bytes": size,
        "size_human": human_bytes(size),
    }


def _extension_risk(extension: str) -> dict:
    if extension in _HIGH_RISK_EXTENSIONS:
        return {"level": "High", "reason": f"'.{extension}' files can execute code directly on the host system."}
    if extension in _MEDIUM_RISK_EXTENSIONS:
        return {"level": "Medium", "reason": f"'.{extension}' files may contain macros or nested executable content."}
    return {"level": "Low", "reason": "File extension is not commonly associated with malware delivery."}


def analyze_file(file_path: str, original_filename: str) -> dict:
    """Full file analysis pipeline: hashing, malware DB matching, risk scoring."""
    hashes = compute_hashes(file_path)
    metadata = _file_metadata(file_path, original_filename)
    malicious_db = _load_malicious_hashes()

    match = None
    for hash_type, value in hashes.items():
        if value in malicious_db:
            match = {**malicious_db[value], "matched_hash_type": hash_type}
            break

    ext_risk = _extension_risk(metadata["extension"])

    risk_score = 0
    flags = []

    if match:
        risk_score = 95
        flags.append(f"File hash matches known malicious signature: '{match.get('name')}' ({match.get('type')}).")
    else:
        if ext_risk["level"] == "High":
            risk_score += 40
        elif ext_risk["level"] == "Medium":
            risk_score += 20
        flags.append(ext_risk["reason"])

    if metadata["size_bytes"] == 0:
        flags.append("File is empty (0 bytes) — often used as a decoy or placeholder.")
        risk_score += 10

    risk_score = min(risk_score, 100)

    if risk_score >= 80:
        verdict = "Malicious"
    elif risk_score >= 40:
        verdict = "Suspicious"
    else:
        verdict = "Likely Safe"

    return {
        "metadata": metadata,
        "hashes": hashes,
        "malware_match": match,
        "extension_risk": ext_risk,
        "risk_score": risk_score,
        "verdict": verdict,
        "flags": flags,
    }
