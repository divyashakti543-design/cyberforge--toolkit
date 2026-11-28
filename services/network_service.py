"""
services/network_service.py
------------------------------
Network Scanner: multi-threaded TCP port scanning, lightweight service /
banner identification, known-risk lookups against a local dataset, and an
aggregate host risk score.

SAFETY NOTE: This scanner is intended for scanning hosts the user owns or
has explicit authorization to test (e.g. localhost, lab environments).
Scanning third-party infrastructure without permission may be illegal in
many jurisdictions.
"""

import json
import os
import socket
import concurrent.futures

from utils.logger import get_logger
from utils.helpers import safe_round, risk_bucket

logger = get_logger(__name__)

_RISKY_PORTS_FILE = os.path.join(
    os.path.dirname(__file__), "..", "datasets", "risky_ports_services.json"
)

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 8888, 9200, 27017,
]


def _load_risky_ports() -> dict:
    try:
        with open(_RISKY_PORTS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        logger.warning("Risky ports dataset not found.")
        return {}


def _grab_banner(host: str, port: int, timeout: float) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(256).decode(errors="ignore").strip()
                return banner[:200]
            except Exception:  # noqa: BLE001
                return ""
    except Exception:  # noqa: BLE001
        return ""


def _scan_port(host: str, port: int, timeout: float) -> dict:
    result = {"port": port, "open": False, "service": None, "banner": ""}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((host, port))
            if code == 0:
                result["open"] = True
                try:
                    result["service"] = socket.getservbyport(port)
                except OSError:
                    result["service"] = "unknown"
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host: {host}") from exc
    except Exception as exc:  # noqa: BLE001
        logger.debug("Port scan error on %s:%s - %s", host, port, exc)

    return result


def scan_host(host: str, ports=None, timeout: float = 0.6, max_threads: int = 100) -> dict:
    """
    Scan a list of ports (defaults to common ports) on a target host using a
    thread pool for speed, then enrich results with known-risk metadata.
    """
    ports = ports or COMMON_PORTS
    risky_ports_db = _load_risky_ports()

    # Resolve once up-front (instead of once per port) and fail fast with a
    # clear message if the host does not exist.
    try:
        target_ip = socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"Could not resolve host: {host}") from exc

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(_scan_port, target_ip, port, timeout): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result["open"]:
                port_str = str(result["port"])
                risk_meta = risky_ports_db.get(port_str, {
                    "service": result["service"] or "unknown",
                    "risk": "Low",
                    "reason": "No known high-risk profile for this port.",
                })
                open_ports.append({
                    **result,
                    "risk_level": risk_meta["risk"],
                    "risk_reason": risk_meta["reason"],
                    "known_service_name": risk_meta["service"],
                })

    open_ports.sort(key=lambda p: p["port"])

    # --- Aggregate host risk score ---
    weight_map = {"Critical": 30, "High": 20, "Medium": 10, "Low": 3}
    raw_score = sum(weight_map.get(p["risk_level"], 3) for p in open_ports)
    risk_score = min(raw_score, 100)

    return {
        "host": host,
        "resolved_ip": target_ip,
        "ports_scanned": len(ports),
        "open_ports_count": len(open_ports),
        "open_ports": open_ports,
        "risk_score": risk_score,
        "risk_level": risk_bucket(risk_score),
    }
