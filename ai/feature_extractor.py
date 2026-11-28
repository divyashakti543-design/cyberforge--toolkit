"""
ai/feature_extractor.py
------------------------
Extracts a rich, explainable feature vector from a *live* URL for the
phishing-detection model. Goes far beyond simple URL length/character
checks by inspecting:

  - URL structure & lexical properties
  - SSL/TLS certificate details
  - Live HTML content (forms, password fields, iframes, scripts)
  - HTTP security headers
  - Redirect chains
  - Domain/WHOIS-derived signals (age, expiry)
  - Suspicious keyword presence

The FEATURE_COLUMNS list defines the exact schema used both for training
(datasets/generate_sample_dataset.py) and live inference, so the model
never sees a mismatched feature order.
"""

import re
import ssl
import socket
import math
import ipaddress
from collections import Counter
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from utils.logger import get_logger

logger = get_logger(__name__)

FEATURE_COLUMNS = [
    "url_length", "domain_length", "num_dots", "num_hyphens",
    "num_underscores", "num_digits", "num_special_chars", "num_subdomains",
    "has_ip_address", "has_at_symbol", "has_https", "suspicious_https_token",
    "has_port", "path_length", "num_query_params", "has_double_slash_redirect",
    "url_entropy", "has_valid_ssl", "ssl_cert_age_days", "domain_age_days",
    "domain_expiry_days", "has_dns_record", "num_forms", "num_password_fields",
    "num_iframes", "has_favicon", "external_link_ratio", "num_scripts",
    "has_suspicious_keywords", "has_meta_refresh", "num_hyperlinks",
    "has_hsts_header", "has_csp_header", "has_x_frame_options",
    "title_domain_similarity",
]

SUSPICIOUS_KEYWORDS = [
    "verify", "account", "suspend", "confirm", "update", "secure", "banking",
    "login", "signin", "webscr", "ebayisapi", "paypal", "urgent", "alert",
    "locked", "unusual", "password", "click here", "limited", "restricted",
]

_SPECIAL_CHARS = set("!@#$%^&*()+={}[]|\\:;\"'<>,?~`")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _lexical_features(url: str) -> dict:
    parsed = urlparse(url)
    host = parsed.netloc.split(":")[0]
    path = parsed.path or ""
    query = parsed.query or ""

    return {
        "url_length": len(url),
        "domain_length": len(host),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special_chars": sum(1 for c in url if c in _SPECIAL_CHARS),
        "num_subdomains": max(host.count(".") - 1, 0) if not _is_ip(host) else 0,
        "has_ip_address": int(_is_ip(host)),
        "has_at_symbol": int("@" in url),
        "has_https": int(parsed.scheme == "https"),
        "suspicious_https_token": int("https" in host.lower() or "-secure" in host.lower()),
        "has_port": int(parsed.port is not None),
        "path_length": len(path),
        "num_query_params": len(query.split("&")) if query else 0,
        "has_double_slash_redirect": int("//" in path),
        "url_entropy": round(_shannon_entropy(url), 3),
    }


def _ssl_features(host: str, timeout: float = 5.0) -> dict:
    features = {"has_valid_ssl": 0, "ssl_cert_age_days": 0}
    try:
        import datetime
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_before = datetime.datetime.strptime(
                    cert["notBefore"], "%b %d %H:%M:%S %Y %Z"
                )
                age_days = (datetime.datetime.utcnow() - not_before).days
                features["has_valid_ssl"] = 1
                features["ssl_cert_age_days"] = max(age_days, 0)
    except Exception as exc:  # noqa: BLE001
        logger.debug("SSL feature extraction failed for %s: %s", host, exc)
    return features


def _domain_age_features(host: str) -> dict:
    """Derive domain age/expiry in days using WHOIS (best-effort)."""
    features = {"domain_age_days": 0, "domain_expiry_days": 0, "has_dns_record": 0}
    if _is_ip(host):
        return features
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = resolver.lifetime = 4
        resolver.resolve(host, "A")
        features["has_dns_record"] = 1
    except Exception:  # noqa: BLE001
        features["has_dns_record"] = 0

    try:
        import whois
        import datetime
        w = whois.whois(host)

        def _first(value):
            if isinstance(value, list):
                return value[0] if value else None
            return value

        created = _first(w.creation_date)
        expires = _first(w.expiration_date)
        # normalise tz-aware datetimes so subtraction below never raises
        if isinstance(created, datetime.datetime) and created.tzinfo:
            created = created.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        if isinstance(expires, datetime.datetime) and expires.tzinfo:
            expires = expires.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        now = datetime.datetime.utcnow()
        if isinstance(created, datetime.datetime):
            features["domain_age_days"] = max((now - created).days, 0)
        if isinstance(expires, datetime.datetime):
            features["domain_expiry_days"] = max((expires - now).days, 0)
    except Exception as exc:  # noqa: BLE001
        logger.debug("WHOIS feature extraction failed for %s: %s", host, exc)

    return features


def _content_features(url: str, host: str, timeout: float = 8.0) -> dict:
    """Fetch the live page and derive HTML/header-based features."""
    features = {
        "num_forms": 0, "num_password_fields": 0, "num_iframes": 0,
        "has_favicon": 0, "external_link_ratio": 0.0, "num_scripts": 0,
        "has_suspicious_keywords": 0, "has_meta_refresh": 0,
        "num_hyperlinks": 0, "has_hsts_header": 0, "has_csp_header": 0,
        "has_x_frame_options": 0, "title_domain_similarity": 0.0,
    }

    try:
        headers = {"User-Agent": "CyberForge-Toolkit/1.0"}
        resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True, verify=True)
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}

        features["has_hsts_header"] = int("strict-transport-security" in resp_headers)
        features["has_csp_header"] = int("content-security-policy" in resp_headers)
        features["has_x_frame_options"] = int("x-frame-options" in resp_headers)

        soup = BeautifulSoup(resp.text, "html.parser")

        forms = soup.find_all("form")
        features["num_forms"] = len(forms)
        features["num_password_fields"] = len(soup.find_all("input", {"type": "password"}))
        features["num_iframes"] = len(soup.find_all("iframe"))
        features["num_scripts"] = len(soup.find_all("script"))
        features["has_favicon"] = int(bool(soup.find("link", rel=lambda x: x and "icon" in x.lower())))
        features["has_meta_refresh"] = int(bool(soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})))

        links = soup.find_all("a", href=True)
        features["num_hyperlinks"] = len(links)
        if links:
            external = sum(1 for a in links if a["href"].startswith("http") and host not in a["href"])
            features["external_link_ratio"] = round(external / len(links), 3)

        page_text = soup.get_text(" ", strip=True).lower()
        features["has_suspicious_keywords"] = int(
            any(kw in page_text for kw in SUSPICIOUS_KEYWORDS)
        )

        title_tag = soup.find("title")
        if title_tag and title_tag.text:
            title_words = set(re.findall(r"[a-zA-Z]+", title_tag.text.lower()))
            domain_words = set(re.findall(r"[a-zA-Z]+", host.lower()))
            if title_words and domain_words:
                overlap = title_words & domain_words
                features["title_domain_similarity"] = round(
                    len(overlap) / max(len(domain_words), 1), 3
                )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Live content fetch failed for %s: %s", url, exc)

    return features


def extract_features(url: str) -> dict:
    """
    Master entry point: builds the full feature dict for a given URL by
    combining lexical, SSL, WHOIS/DNS, and live-content analysis.
    Returns a dict keyed by FEATURE_COLUMNS (safe defaults on failure).
    """
    parsed = urlparse(url)
    host = parsed.netloc.split(":")[0]

    features = {}
    features.update(_lexical_features(url))
    features.update(_ssl_features(host))
    features.update(_domain_age_features(host))
    features.update(_content_features(url, host))

    # Ensure every expected column exists (defensive defaults)
    ordered = {col: features.get(col, 0) for col in FEATURE_COLUMNS}
    return ordered


def features_to_vector(features: dict):
    """Convert a feature dict into an ordered list matching FEATURE_COLUMNS."""
    return [features.get(col, 0) for col in FEATURE_COLUMNS]
