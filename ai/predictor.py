"""
ai/predictor.py
-----------------
Loads the trained Keras phishing-detection model + scaler and exposes a
single `predict_url()` function that returns an explainable result:
label, confidence, contributing reasons, and security recommendations.

Explainability approach: since a full SHAP/LIME pipeline is heavy for a
lightweight toolkit, we use a transparent rule-derived "reason engine"
that inspects the raw (unscaled) feature values directly and reports the
specific signals that pushed the prediction toward phishing or
legitimate — giving human-readable, auditable explanations alongside the
neural network's probability score.
"""

import os
import json
import threading

import numpy as np
import tensorflow as tf

from ai.feature_extractor import extract_features, features_to_vector, FEATURE_COLUMNS
from ai.preprocess import load_scaler, scale_single_sample
from utils.logger import get_logger

logger = get_logger(__name__)

_model_lock = threading.Lock()
_model_cache = {"model": None, "scaler": None, "meta": None}


def _load_artifacts(model_path, scaler_path, meta_path):
    with _model_lock:
        if _model_cache["model"] is None:
            if not os.path.exists(model_path):
                raise FileNotFoundError(
                    f"Phishing model not found at {model_path}. "
                    "Run `python ai/train_model.py` first."
                )
            logger.info("Loading phishing model from %s", model_path)
            _model_cache["model"] = tf.keras.models.load_model(model_path)
            _model_cache["scaler"] = load_scaler(scaler_path)
            if os.path.exists(meta_path):
                with open(meta_path, "r", encoding="utf-8") as f:
                    _model_cache["meta"] = json.load(f)
    return _model_cache["model"], _model_cache["scaler"], _model_cache["meta"]


# --- Explainability rules: (feature, condition, weight, phishing_reason, legit_reason) ---
def _generate_reasons(features: dict) -> dict:
    """
    Inspect raw feature values and generate human-readable reasons that
    explain WHY a URL looks suspicious or legitimate. Returns a dict with
    'phishing_signals' and 'legitimate_signals' lists.
    """
    phishing_signals = []
    legit_signals = []

    if features["has_ip_address"]:
        phishing_signals.append("URL uses a raw IP address instead of a domain name.")
    if features["has_at_symbol"]:
        phishing_signals.append("URL contains an '@' symbol, often used to obscure the real destination.")
    if not features["has_https"]:
        phishing_signals.append("Website does not use HTTPS encryption.")
    else:
        legit_signals.append("Website is served over HTTPS.")
    if features["suspicious_https_token"]:
        phishing_signals.append("Domain contains a misleading 'https'/'secure' token designed to look trustworthy.")
    if features["has_valid_ssl"]:
        legit_signals.append("A valid SSL/TLS certificate was presented.")
    else:
        phishing_signals.append("No valid SSL/TLS certificate could be verified.")
    if features["ssl_cert_age_days"] and features["ssl_cert_age_days"] < 30:
        phishing_signals.append("SSL certificate was issued very recently (under 30 days), common for throwaway phishing sites.")
    if features["domain_age_days"] and features["domain_age_days"] < 90:
        phishing_signals.append("Domain was registered very recently (under 90 days old).")
    elif features["domain_age_days"] and features["domain_age_days"] > 365:
        legit_signals.append(f"Domain has an established history (~{int(features['domain_age_days'])} days old).")
    if features["num_subdomains"] and features["num_subdomains"] >= 3:
        phishing_signals.append("URL uses an unusually high number of subdomains.")
    if features["num_hyphens"] and features["num_hyphens"] >= 4:
        phishing_signals.append("Domain/URL contains an unusually high number of hyphens.")
    if features["url_length"] and features["url_length"] > 100:
        phishing_signals.append("URL is unusually long, a common phishing/obfuscation tactic.")
    if features["num_password_fields"]:
        phishing_signals.append("Page contains a password input field — verify the destination carefully before entering credentials.")
    if features["num_iframes"] and features["num_iframes"] >= 2:
        phishing_signals.append("Page embeds multiple iframes, sometimes used to hide malicious content.")
    if features["has_suspicious_keywords"]:
        phishing_signals.append("Page text contains urgency/verification keywords typical of phishing (e.g. 'verify', 'suspended', 'urgent').")
    if features["has_meta_refresh"]:
        phishing_signals.append("Page uses an automatic meta-refresh redirect, sometimes used to bounce victims after credential capture.")
    if not features["has_hsts_header"]:
        phishing_signals.append("Missing HTTP Strict-Transport-Security (HSTS) header.")
    else:
        legit_signals.append("HSTS security header is present.")
    if not features["has_csp_header"]:
        pass  # too common to be a strong signal alone
    else:
        legit_signals.append("Content-Security-Policy header is present.")
    if features["title_domain_similarity"] is not None and features["title_domain_similarity"] < 0.15:
        phishing_signals.append("Page title has little relation to the domain name, suggesting brand impersonation.")
    elif features["title_domain_similarity"] and features["title_domain_similarity"] >= 0.4:
        legit_signals.append("Page title closely matches the domain/brand name.")
    if features["external_link_ratio"] and features["external_link_ratio"] > 0.6:
        phishing_signals.append("Majority of hyperlinks point to external domains, unusual for a legitimate landing page.")
    if features["has_dns_record"] == 0:
        phishing_signals.append("No resolvable DNS 'A' record found for this domain.")

    return {
        "phishing_signals": phishing_signals,
        "legitimate_signals": legit_signals,
    }


def _recommendations(is_phishing: bool, confidence: float) -> list:
    if is_phishing:
        recs = [
            "Do not enter any credentials, personal, or financial information on this site.",
            "Verify the sender/source through an independent, trusted channel before clicking any links.",
            "Report the URL to your organization's security team or a phishing reporting service (e.g. Google Safe Browsing, PhishTank).",
            "If you already entered credentials, change your password immediately and enable multi-factor authentication.",
        ]
        if confidence < 0.75:
            recs.append("Confidence is moderate — manually inspect the domain and certificate details before making a final judgment.")
        return recs
    return [
        "Still verify the domain spelling matches the brand you expect before entering sensitive data.",
        "Ensure the browser padlock/certificate details match the expected organization.",
        "Keep browser and security software up to date to catch threats this model may miss.",
    ]


def predict_url(url: str, model_dir: str) -> dict:
    """
    Full pipeline: extract live features -> scale -> predict -> explain.
    Returns a structured, JSON-serializable result dict.
    """
    model_path = os.path.join(model_dir, "phishing_model.keras")
    scaler_path = os.path.join(model_dir, "phishing_scaler.joblib")
    meta_path = os.path.join(model_dir, "phishing_meta.json")

    model, scaler, meta = _load_artifacts(model_path, scaler_path, meta_path)

    logger.info("Extracting live features for %s", url)
    features = extract_features(url)
    vector = features_to_vector(features)
    scaled = scale_single_sample(vector, scaler)

    prob_phishing = float(model.predict(scaled, verbose=0).flatten()[0])
    is_phishing = prob_phishing >= 0.5
    confidence = prob_phishing if is_phishing else (1 - prob_phishing)

    reasons = _generate_reasons(features)
    recommendations = _recommendations(is_phishing, confidence)

    return {
        "url": url,
        "prediction": "Phishing" if is_phishing else "Legitimate",
        "is_phishing": bool(is_phishing),
        "confidence": round(confidence * 100, 2),
        "raw_probability_phishing": round(prob_phishing * 100, 2),
        "features": features,
        "phishing_signals": reasons["phishing_signals"],
        "legitimate_signals": reasons["legitimate_signals"],
        "recommendations": recommendations,
        "model_version": (meta or {}).get("trained_at", "unknown"),
    }
