"""
Input validation helpers shared across route/service layers.
Keeping validation centralized avoids duplicated regex/logic and makes
security-sensitive checks easier to audit.
"""

import re
import ipaddress
from urllib.parse import urlparse

# Host may be: a dotted domain, "localhost", an IPv4 address, or a bracketed IPv6.
_URL_REGEX = re.compile(
    r"^(https?://)?"
    r"((([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63})|localhost|(\d{1,3}(\.\d{1,3}){3})|(\[[0-9a-fA-F:]+\]))"
    r"(:\d{1,5})?"
    r"([/?#].*)?$"
)

_DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)

_HOST_REGEX = re.compile(r"^[a-zA-Z0-9.\-:]+$")


class ValidationError(Exception):
    """Raised when user-supplied input fails validation."""


def normalize_url(raw_url: str) -> str:
    """Ensure a URL has a scheme; raise ValidationError if malformed."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("URL must be a non-empty string.")

    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    if not _URL_REGEX.match(raw_url):
        raise ValidationError(f"'{raw_url}' does not look like a valid URL.")

    parsed = urlparse(raw_url)
    if not parsed.netloc:
        raise ValidationError("URL is missing a valid host/domain.")

    return raw_url


def is_valid_domain(domain: str) -> bool:
    if not domain:
        return False
    domain = domain.strip().lower()
    return bool(_DOMAIN_REGEX.match(domain))


def extract_domain(url_or_domain: str) -> str:
    """Extract bare domain (no scheme, no path, no port) from a URL/domain string."""
    value = url_or_domain.strip()
    if "://" not in value:
        value = "https://" + value
    return (urlparse(value).hostname or "").lower()


def is_valid_host(host: str) -> bool:
    """Validate a scan target: IPv4/IPv6 address or hostname."""
    if not host:
        return False
    host = host.strip()
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if host.lower() == "localhost":
        return True
    return bool(_HOST_REGEX.match(host)) and is_valid_domain(host)


def is_private_or_reserved_ip(host: str) -> bool:
    """
    Detect loopback/private/link-local addresses. Used to gate potentially
    dangerous scan targets in a public deployment (kept permissive by
    default for local/educational use but the check is available to
    enforce stricter policies).
    """
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def resolves_to_private_address(host: str) -> bool:
    """
    True if `host` (IP or hostname) is - or resolves to - a loopback,
    private, link-local or otherwise non-public address. Used to stop the
    server being used as an SSRF proxy when ALLOW_PRIVATE_TARGETS is off.
    """
    import socket
    host = (host or "").strip().strip("[]")
    if host.lower() == "localhost":
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return False  # unresolvable: nothing private to reach
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return True
    return False


def validate_port_range(start: int, end: int, max_range: int = 1024):
    if start < 1 or end > 65535 or start > end:
        raise ValidationError("Invalid port range supplied.")
    if (end - start) > max_range:
        raise ValidationError(f"Port range too large (max {max_range} ports per scan).")


def allowed_file_extension(filename: str, allowed_extensions: set) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in allowed_extensions
