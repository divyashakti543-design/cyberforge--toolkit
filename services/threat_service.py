"""
services/threat_service.py
----------------------------
Threat Intelligence Engine: cross-references a URL / domain / file hash /
free text against the local curated datasets (malicious domains,
malicious hashes, phishing keywords) in a single lookup.
"""

import os
import re
import csv
from urllib.parse import urlparse

from utils.helpers import risk_bucket
from utils.logger import get_logger

logger = get_logger(__name__)

_DATASETS = os.path.join(os.path.dirname(__file__), "..", "datasets")
_HASH_RE = {32: "md5", 40: "sha1", 64: "sha256"}


def _read_csv(name: str) -> list:
    try:
        with open(os.path.join(_DATASETS, name), newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        logger.warning("Dataset %s not found.", name)
        return []


def _read_lines(name: str) -> list:
    try:
        with open(os.path.join(_DATASETS, name), encoding="utf-8") as f:
            return [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        logger.warning("Dataset %s not found.", name)
        return []


def classify_indicator(value: str) -> str:
    v = value.strip()
    if re.fullmatch(r"[a-fA-F0-9]+", v) and len(v) in _HASH_RE:
        return "hash"
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.fullmatch(r"([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}", v):
        return "domain"
    return "text"


def lookup_indicator(indicator: str) -> dict:
    value = indicator.strip()
    kind = classify_indicator(value)
    findings, score = [], 0

    if kind in ("url", "domain"):
        host = (urlparse(value).hostname if kind == "url" else value).lower()
        for row in _read_csv("malicious_domains.csv"):
            bad = row["domain"].strip().lower()
            if host == bad or host.endswith("." + bad):
                weight = {"high": 90, "medium": 65, "low": 40}.get(row.get("confidence", "").lower(), 50)
                score = max(score, weight)
                findings.append({"source": "malicious_domains", "match": row["domain"],
                                 "category": row.get("category"), "confidence": row.get("confidence")})

    if kind == "hash":
        h = value.lower()
        for row in _read_csv("malicious_hashes.csv"):
            if h in (row.get("md5", "").lower(), row.get("sha1", "").lower(), row.get("sha256", "").lower()):
                score = max(score, 95)
                findings.append({"source": "malicious_hashes", "match": _HASH_RE[len(h)].upper(),
                                 "category": row.get("type"), "name": row.get("name")})

    # keyword scan applies to URLs and free text
    if kind in ("url", "text"):
        lowered = value.lower()
        hits = [k for k in _read_lines("phishing_keywords.txt") if k in lowered]
        if hits:
            score = max(score, min(30 + 15 * len(hits), 75))
            findings.append({"source": "phishing_keywords", "match": hits[:10],
                             "category": "phishing-language", "confidence": "medium"})

    verdict = "Malicious" if score >= 80 else "Suspicious" if score >= 40 else "No Match"
    return {
        "indicator": value,
        "indicator_type": kind,
        "matched": bool(findings),
        "findings": findings,
        "risk_score": score,
        "risk_level": risk_bucket(score),
        "verdict": verdict,
        "recommendations": (
            ["Block this indicator at your email/web gateway.", "Do not interact with it; report to your security team."]
            if findings else
            ["No local match - this does NOT prove it is safe. Cross-check with VirusTotal/Google Safe Browsing."]
        ),
    }
