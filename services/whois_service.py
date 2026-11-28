"""
services/whois_service.py
----------------------------
WHOIS & Domain Intelligence: registrar, creation/expiry dates, domain age,
and DNS records (A, AAAA, MX, NS, TXT, CNAME).
"""

import datetime

import dns.resolver
import whois as whois_lib

from utils.logger import get_logger

logger = get_logger(__name__)


def _first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _naive_utc(value):
    """WHOIS libs sometimes return timezone-aware datetimes; subtracting them
    from a naive utcnow() raises TypeError. Normalise to naive UTC."""
    if isinstance(value, datetime.datetime) and value.tzinfo is not None:
        return value.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return value


def get_whois_info(domain: str) -> dict:
    """Query WHOIS for registrar/dates/registrant info (best-effort, some
    registries redact data per GDPR/privacy policies)."""
    result = {
        "registrar": None, "creation_date": None, "expiration_date": None,
        "updated_date": None, "domain_age_days": None,
        "name_servers": [], "status": [], "whois_available": False,
        "error": None,
    }
    try:
        w = whois_lib.whois(domain)
        created = _naive_utc(_first(w.creation_date))
        expires = _naive_utc(_first(w.expiration_date))
        updated = _naive_utc(_first(w.updated_date))
        now = datetime.datetime.utcnow()

        result.update({
            "registrar": w.registrar,
            "creation_date": str(created) if created else None,
            "expiration_date": str(expires) if expires else None,
            "updated_date": str(updated) if updated else None,
            "name_servers": w.name_servers if isinstance(w.name_servers, list) else ([w.name_servers] if w.name_servers else []),
            "status": w.status if isinstance(w.status, list) else ([w.status] if w.status else []),
            "whois_available": bool(w.domain_name),
        })

        if isinstance(created, datetime.datetime):
            result["domain_age_days"] = (now - created).days

    except Exception as exc:  # noqa: BLE001
        logger.warning("WHOIS lookup failed for %s: %s", domain, exc)
        result["error"] = str(exc)

    return result


def get_dns_records(domain: str) -> dict:
    """Resolve common DNS record types for the domain."""
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    records = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 4

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [str(rdata).strip('"') for rdata in answers]
        except Exception:  # noqa: BLE001
            records[rtype] = []

    return records


def analyze_domain(domain: str) -> dict:
    """Full domain intelligence pipeline: WHOIS + DNS."""
    whois_info = get_whois_info(domain)
    dns_records = get_dns_records(domain)

    return {
        "domain": domain,
        "whois": whois_info,
        "dns_records": dns_records,
    }
