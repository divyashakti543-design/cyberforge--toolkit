"""
CyberForge Cybersecurity Toolkit
---------------------------------
Central configuration module. All environment-dependent settings are loaded
here from environment variables (see .env.example) so the app can be
reconfigured without touching source code.
"""

import os
from dotenv import load_dotenv

# Load variables from a local .env file if present.
load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    """Base configuration shared across environments."""

    # --- Flask core ---
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-me")
    DEBUG = os.getenv("FLASK_DEBUG", "False").lower() == "true"
    ENV = os.getenv("FLASK_ENV", "development")

    # --- Paths ---
    BASE_DIR = BASE_DIR
    MODEL_DIR = os.path.join(BASE_DIR, "models")
    DATASET_DIR = os.path.join(BASE_DIR, "datasets")
    UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
    REPORTS_DIR = os.path.join(BASE_DIR, "reports_output")
    LOG_DIR = os.path.join(BASE_DIR, "logs")

    # --- Upload constraints ---
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_UPLOAD_MB", 25)) * 1024 * 1024
    ALLOWED_FILE_EXTENSIONS = {
        "exe", "dll", "pdf", "doc", "docx", "xls", "xlsx", "zip", "rar",
        "js", "vbs", "bat", "sh", "py", "jar", "apk", "bin", "txt", "csv",
    }

    # --- AI Model ---
    PHISHING_MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.keras")
    PHISHING_SCALER_PATH = os.path.join(MODEL_DIR, "phishing_scaler.joblib")
    PHISHING_META_PATH = os.path.join(MODEL_DIR, "phishing_meta.json")

    # --- Network scanner safety limits ---
    MAX_PORTS_TO_SCAN = int(os.getenv("MAX_PORTS_TO_SCAN", 1024))
    NETWORK_SCAN_TIMEOUT = float(os.getenv("NETWORK_SCAN_TIMEOUT", 0.6))
    MAX_SCAN_THREADS = int(os.getenv("MAX_SCAN_THREADS", 100))

    # --- Target restrictions ---
    # Local/educational default: scanning localhost & private IPs is allowed.
    # Set ALLOW_PRIVATE_TARGETS=False before exposing this app publicly so
    # it cannot be abused to probe internal networks (SSRF).
    ALLOW_PRIVATE_TARGETS = os.getenv("ALLOW_PRIVATE_TARGETS", "True").lower() == "true"

    # --- Web request timeouts ---
    REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", 8))
    USER_AGENT = os.getenv(
        "USER_AGENT",
        "CyberForge-Toolkit/1.0 (+https://github.com/cyberforge)"
    )

    # --- External API keys (optional, used if provided) ---
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")


class DevelopmentConfig(Config):
    DEBUG = os.getenv("FLASK_DEBUG", "True").lower() == "true"


class ProductionConfig(Config):
    DEBUG = False


config_map = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}


def get_config():
    env = os.getenv("FLASK_ENV", "default")
    return config_map.get(env, DevelopmentConfig)
