"""Miscellaneous shared helper functions."""

import json
import math
import uuid
import datetime


def new_scan_id() -> str:
    """Generate a short unique identifier for a scan/report."""
    return uuid.uuid4().hex[:12]


def now_iso() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


def safe_round(value, digits=2, default=0.0):
    try:
        if value is None or (isinstance(value, float) and math.isnan(value)):
            return default
        return round(float(value), digits)
    except (TypeError, ValueError):
        return default


def risk_bucket(score: float) -> str:
    """Map a 0-100 risk score to a human-readable severity label."""
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Minimal"


def to_pretty_json(data) -> str:
    return json.dumps(data, indent=2, default=str)


def human_bytes(num_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num_bytes < 1024:
            return f"{num_bytes:.1f}{unit}"
        num_bytes /= 1024
    return f"{num_bytes:.1f}TB"
