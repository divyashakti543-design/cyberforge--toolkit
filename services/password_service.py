"""
services/password_service.py
------------------------------
Password security analysis: strength scoring, character diversity
analysis, and actionable improvement suggestions. Internally uses
entropy, dictionary-matching, and weak-pattern heuristics to compute
the composite strength score, but does not expose those internals in
the API response.
"""

import os
import re
import math
from functools import lru_cache

from utils.helpers import safe_round
from utils.logger import get_logger

logger = get_logger(__name__)

_COMMON_PASSWORDS_FILE = os.path.join(
    os.path.dirname(__file__), "..", "datasets", "common_passwords.txt"
)


@lru_cache(maxsize=1)
def _load_common_passwords():
    try:
        with open(_COMMON_PASSWORDS_FILE, "r", encoding="utf-8") as f:
            return set(line.strip().lower() for line in f if line.strip())
    except FileNotFoundError:
        logger.warning("Common passwords dataset not found at %s", _COMMON_PASSWORDS_FILE)
        return set()


def _character_pool_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32
    return pool or 1


def calculate_entropy(password: str) -> float:
    """Shannon-style entropy estimate: log2(pool_size^length)."""
    pool_size = _character_pool_size(password)
    if not password:
        return 0.0
    return round(len(password) * math.log2(pool_size), 2)


def _character_diversity(password: str) -> dict:
    return {
        "has_lowercase": bool(re.search(r"[a-z]", password)),
        "has_uppercase": bool(re.search(r"[A-Z]", password)),
        "has_digits": bool(re.search(r"[0-9]", password)),
        "has_symbols": bool(re.search(r"[^a-zA-Z0-9]", password)),
        "unique_characters": len(set(password)),
        "length": len(password),
    }


def _detect_patterns(password: str) -> list:
    """Detect common weak patterns: sequences, repeats, keyboard walks, dates."""
    issues = []
    lower = password.lower()

    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains repeated characters (e.g. 'aaa', '111').")

    sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
    for seq in sequences:
        for i in range(len(seq) - 2):
            chunk = seq[i:i + 3]
            if chunk in lower or chunk[::-1] in lower:
                issues.append("Contains a predictable sequential or keyboard pattern.")
                break
        else:
            continue
        break

    if re.search(r"(19|20)\d{2}", password):
        issues.append("Contains a 4-digit year, often guessable (e.g. birth year).")

    if re.fullmatch(r"[a-zA-Z]+\d+", password) or re.fullmatch(r"\d+[a-zA-Z]+", password):
        issues.append("Simple 'word + numbers' structure is highly predictable.")

    return issues


def _dictionary_resistance(password: str, common_passwords: set) -> dict:
    lower = password.lower()
    exact_match = lower in common_passwords

    # Check if password is a common password with minor leetspeak/suffix tweaks
    stripped = re.sub(r"[\d!@#$%^&*]+$", "", lower)
    near_match = (not exact_match) and stripped in common_passwords and stripped != ""

    return {
        "found_in_common_list": exact_match,
        "near_match_common_password": near_match,
        "dictionary_resistant": not (exact_match or near_match),
    }


def _strength_score(password: str, entropy: float, common: dict, patterns: list, diversity: dict) -> dict:
    """
    Composite 0-100 strength score combining entropy, diversity, dictionary
    matches, and detected weak patterns.
    """
    score = 0.0

    # Entropy contributes up to 50 points (scaled, capped at ~100 bits)
    score += min(entropy, 100) / 100 * 50

    # Length contributes up to 20 points
    score += min(len(password), 20) / 20 * 20

    # Diversity contributes up to 20 points (5 each for 4 char classes)
    diversity_count = sum([
        diversity["has_lowercase"], diversity["has_uppercase"],
        diversity["has_digits"], diversity["has_symbols"],
    ])
    score += diversity_count * 5

    # Unique character ratio contributes up to 10 points
    if len(password) > 0:
        unique_ratio = diversity["unique_characters"] / len(password)
        score += unique_ratio * 10

    # Penalties
    if common["found_in_common_list"]:
        score -= 60
    elif common["near_match_common_password"]:
        score -= 35

    score -= len(patterns) * 8

    score = max(0.0, min(100.0, score))

    if score >= 85:
        label = "Very Strong"
    elif score >= 70:
        label = "Strong"
    elif score >= 50:
        label = "Moderate"
    elif score >= 30:
        label = "Weak"
    else:
        label = "Very Weak"

    return {"score": safe_round(score, 1), "label": label}


def _suggestions(password: str, diversity: dict, common: dict, patterns: list, score: float) -> list:
    tips = []
    if len(password) < 12:
        tips.append("Use at least 12-16 characters — length is the single biggest factor in password strength.")
    if not diversity["has_uppercase"]:
        tips.append("Add uppercase letters.")
    if not diversity["has_lowercase"]:
        tips.append("Add lowercase letters.")
    if not diversity["has_digits"]:
        tips.append("Add numbers.")
    if not diversity["has_symbols"]:
        tips.append("Add special symbols (e.g. !, @, #, %).")
    if common["found_in_common_list"] or common["near_match_common_password"]:
        tips.append("Avoid common passwords or predictable variations of them.")
    if patterns:
        tips.append("Avoid sequences, repeated characters, and keyboard walks (e.g. 'qwerty', '1234').")
    if score < 70:
        tips.append("Consider using a passphrase of 4-6 random unrelated words, or a password manager to generate/store a truly random password.")
    if not tips:
        tips.append("This password meets strong security criteria. Consider a unique password manager entry per site regardless.")
    return tips


def analyze_password(password: str) -> dict:
    """Full password analysis pipeline. Never logs or persists the raw password."""
    if not password:
        raise ValueError("Password must not be empty.")

    entropy = calculate_entropy(password)
    diversity = _character_diversity(password)
    patterns = _detect_patterns(password)
    common_passwords = _load_common_passwords()
    dictionary = _dictionary_resistance(password, common_passwords)
    strength = _strength_score(password, entropy, dictionary, patterns, diversity)
    suggestions = _suggestions(password, diversity, dictionary, patterns, strength["score"])

    return {
        "length": len(password),
        "strength_score": strength["score"],
        "strength_label": strength["label"],
        "character_diversity": diversity,
        "suggestions": suggestions,
    }
