"""
services/phishing_service.py
-------------------------------
Thin service layer wrapping ai/predictor.py so route handlers don't talk
to the AI subsystem directly. Centralizes error handling and result
shaping for the phishing-detection module.
"""

from ai.predictor import predict_url
from utils.logger import get_logger

logger = get_logger(__name__)


def check_url(url: str, model_dir: str) -> dict:
    """Run the full AI phishing detection pipeline for a given URL."""
    logger.info("Running phishing detection for: %s", url)
    result = predict_url(url, model_dir)
    return result
