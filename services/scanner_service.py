"""
services/scanner_service.py
-----------------------------
Website Security Scanner: SSL/TLS certificate inspection, HTTP security
headers, HTTPS/redirect configuration, robots.txt & sitemap discovery,
lightweight technology fingerprinting, and a weighted overall score with a
letter grade.

Only scan sites you own or are authorised to test.
"""

import re
import ssl
import socket
import datetime
from urllib.parse import urlparse, urljoin

import requests

from utils.helpers import risk_bucket
from utils.logger import get_logger

logger = get_logger(__name__)

# header -> (weight, severity if missing, remediation)
SECURITY_HEADERS = {
    "strict-transport-security": (20, "High", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to force HTTPS."),
    "content-security-policy": (25, "High", "Define a Content-Security-Policy to limit where scripts/styles can load from (mitigates XSS)."),
    "x-frame-options": (15, "Medium", "Add 'X-Frame-Options: DENY' (or CSP frame-ancestors) to prevent clickjacking."),
    "x-content-type-options": (15, "Medium", "Add 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing."),
    "referrer-policy": (10, "Low", "Add 'Referrer-Policy: strict-origin-when-cross-origin' to limit referrer leakage."),
    "permissions-policy": (15, "Low", "Add a Permissions-Policy header to restrict powerful browser features."),
}

_TECH_SIGNATURES = [
    ("WordPress", r"wp-content|wp-includes"),
    ("Drupal", r"drupal-settings-json|/sites/default/files"),
    ("Joomla", r"/media/jui/|joomla"),
    ("Shopify", r"cdn\.shopify\.com"),
    ("React", r"data-reactroot|__REACT_DEVTOOLS|react(\.min)?\.js"),
    ("Angular", r"ng-version|angular(\.min)?\.js"),
    ("Vue.js", r"vue(\.min)?\.js|data-v-[0-9a-f]{6,}"),
    ("jQuery", r"jquery[-.0-9]*(\.min)?\.js"),
    ("Bootstrap", r"bootstrap[-.0-9]*(\.min)?\.(css|js)"),
    ("Cloudflare", r"cloudflare"),
]


def _check_ssl(host: str, port: int = 443, timeout: float = 6.0) -> dict:
    info = {"valid": False, "issuer": None, "subject": None, "not_before": None,
            "not_after": None, "days_until_expiry": None, "protocol": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                info["protocol"] = ssock.version()
                fmt = "%b %d %H:%M:%S %Y %Z"
                nb = datetime.datetime.strptime(cert["notBefore"], fmt)
                na = datetime.datetime.strptime(cert["notAfter"], fmt)
                info["valid"] = True
                info["not_before"] = nb.isoformat()
                info["not_after"] = na.isoformat()
                info["days_until_expiry"] = (na - datetime.datetime.utcnow()).days
                flat = lambda rdns: {k: v for rdn in rdns for (k, v) in rdn}
                info["issuer"] = flat(cert.get("issuer", ())).get("organizationName")
                info["subject"] = flat(cert.get("subject", ())).get("commonName")
    except ssl.SSLCertVerificationError as exc:
        info["error"] = f"Certificate verification failed: {exc.verify_message}"
    except Exception as exc:  # noqa: BLE001
        info["error"] = str(exc)
    return info


def _fetch_optional(url: str, headers: dict, timeout: float):
    try:
        r = requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
        return r
    except requests.RequestException:
        return None


def scan_website(url: str, timeout: float = 8.0, user_agent: str = "CyberForge-Toolkit/1.0") -> dict:
    parsed = urlparse(url)
    host = parsed.hostname
    req_headers = {"User-Agent": user_agent}
    issues, recommendations = [], []

    # ---- main request (follow redirects, record chain) ----
    try:
        resp = requests.get(url, headers=req_headers, timeout=timeout, allow_redirects=True)
    except requests.exceptions.SSLError as exc:
        raise ValueError(f"SSL error while connecting: {exc}") from exc
    except requests.RequestException as exc:
        raise ValueError(f"Could not reach {url}: {exc}") from exc

    final = urlparse(resp.url)
    chain = [{"status": h.status_code, "url": h.url} for h in resp.history]
    chain.append({"status": resp.status_code, "url": resp.url})
    resp_headers = {k.lower(): v for k, v in resp.headers.items()}

    # ---- HTTPS / redirect config ----
    https_ok = final.scheme == "https"
    http_redirects_to_https = None
    if parsed.scheme == "https" and host:
        probe = _fetch_optional(f"http://{host}/", req_headers, timeout)
        if probe is not None:
            loc = probe.headers.get("Location", "")
            http_redirects_to_https = probe.is_redirect and loc.startswith("https://")
    if not https_ok:
        issues.append({"severity": "Critical", "issue": "Site is served over plain HTTP (no encryption)."})
        recommendations.append("Serve the site over HTTPS and redirect all HTTP traffic to it.")
    elif http_redirects_to_https is False:
        issues.append({"severity": "Medium", "issue": "HTTP version of the site does not redirect to HTTPS."})
        recommendations.append("Redirect all http:// requests to https:// with a 301.")

    # ---- SSL ----
    ssl_info = _check_ssl(host) if host else {"valid": False, "error": "No host"}
    ssl_score = 0
    if ssl_info["valid"]:
        ssl_score = 100
        d = ssl_info["days_until_expiry"]
        if d is not None and d < 0:
            ssl_score = 0
            issues.append({"severity": "Critical", "issue": "SSL certificate has expired."})
        elif d is not None and d < 30:
            ssl_score = 60
            issues.append({"severity": "Medium", "issue": f"SSL certificate expires in {d} days."})
            recommendations.append("Renew the SSL certificate before it expires.")
        if ssl_info["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            ssl_score = min(ssl_score, 40)
            issues.append({"severity": "High", "issue": f"Outdated protocol negotiated: {ssl_info['protocol']}."})
            recommendations.append("Disable TLS 1.0/1.1 and require TLS 1.2 or newer.")
    elif https_ok:
        issues.append({"severity": "High", "issue": f"SSL certificate could not be validated ({ssl_info.get('error')})."})
        recommendations.append("Install a valid certificate from a trusted certificate authority.")

    # ---- Security headers ----
    header_results, earned, possible = [], 0, 0
    for name, (weight, severity, fix) in SECURITY_HEADERS.items():
        present = name in resp_headers
        possible += weight
        if present:
            earned += weight
        else:
            issues.append({"severity": severity, "issue": f"Missing security header: {name}."})
            recommendations.append(fix)
        header_results.append({"header": name, "present": present, "value": resp_headers.get(name),
                               "severity_if_missing": severity})
    headers_score = round(earned / possible * 100) if possible else 0

    # ---- info-leak headers ----
    for leak in ("server", "x-powered-by", "x-aspnet-version"):
        if leak in resp_headers and re.search(r"\d", resp_headers[leak]):
            issues.append({"severity": "Low", "issue": f"'{leak}' header discloses version info: {resp_headers[leak]}."})
            recommendations.append(f"Remove or genericise the '{leak}' header to avoid revealing software versions.")

    # ---- robots.txt / sitemap ----
    base = f"{final.scheme}://{final.netloc}"
    robots = _fetch_optional(urljoin(base, "/robots.txt"), req_headers, timeout)
    sitemap = _fetch_optional(urljoin(base, "/sitemap.xml"), req_headers, timeout)
    robots_found = bool(robots is not None and robots.status_code == 200 and "text" in robots.headers.get("Content-Type", "text"))
    sitemap_found = bool(sitemap is not None and sitemap.status_code == 200)
    disallowed = []
    if robots_found:
        disallowed = [l.split(":", 1)[1].strip() for l in robots.text.splitlines()
                      if l.lower().startswith("disallow:") and l.split(":", 1)[1].strip()][:15]

    # ---- tech fingerprint ----
    body = resp.text[:200_000] if "text" in resp.headers.get("Content-Type", "") else ""
    haystack = (body + " " + " ".join(f"{k}:{v}" for k, v in resp_headers.items())).lower()
    technologies = sorted({name for name, pat in _TECH_SIGNATURES if re.search(pat, haystack, re.I)})
    if "server" in resp_headers:
        technologies.append(f"Server: {resp_headers['server']}")

    # ---- overall score ----
    https_score = 100 if https_ok and http_redirects_to_https is not False else (60 if https_ok else 0)
    overall = round(0.30 * https_score + 0.25 * ssl_score + 0.45 * headers_score)
    grade = "A" if overall >= 90 else "B" if overall >= 75 else "C" if overall >= 60 else "D" if overall >= 40 else "F"

    return {
        "url": url,
        "final_url": resp.url,
        "status_code": resp.status_code,
        "redirect_chain": chain,
        "https": {"enabled": https_ok, "http_redirects_to_https": http_redirects_to_https, "score": https_score},
        "ssl": {**ssl_info, "score": ssl_score},
        "headers": {"results": header_results, "score": headers_score},
        "robots_txt": {"found": robots_found, "disallowed_paths": disallowed},
        "sitemap_xml": {"found": sitemap_found},
        "technologies": technologies,
        "issues": issues,
        "recommendations": list(dict.fromkeys(recommendations)),
        "overall_score": overall,
        "grade": grade,
        "risk_level": risk_bucket(100 - overall),
    }
