"""
generate_sample_dataset.py
---------------------------
CyberForge ships with a small, SYNTHETIC dataset (`phiusiil_sample.csv`)
that mirrors the feature schema of the real PhiUSIIL Phishing URL Dataset
(Prasad & Chandra, 2023) so the project trains and runs fully offline.

For production use, download the real PhiUSIIL dataset (e.g. from the UCI
Machine Learning Repository or Kaggle) and place it at
`datasets/phiusiil_full.csv` using the same column schema defined in
`ai/feature_extractor.py::FEATURE_COLUMNS`. `ai/train_model.py` will
automatically prefer the full dataset over the sample if present.

Run:
    python datasets/generate_sample_dataset.py
"""

import os
import numpy as np
import pandas as pd

np.random.seed(42)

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


def _sample_legit(n):
    data = {
        "url_length": np.random.normal(38, 10, n).clip(10, 120),
        "domain_length": np.random.normal(14, 4, n).clip(4, 40),
        "num_dots": np.random.poisson(1.6, n).clip(1, 6),
        "num_hyphens": np.random.poisson(0.3, n).clip(0, 5),
        "num_underscores": np.random.poisson(0.05, n).clip(0, 3),
        "num_digits": np.random.poisson(1.0, n).clip(0, 10),
        "num_special_chars": np.random.poisson(0.5, n).clip(0, 8),
        "num_subdomains": np.random.poisson(0.6, n).clip(0, 4),
        "has_ip_address": np.random.binomial(1, 0.01, n),
        "has_at_symbol": np.random.binomial(1, 0.01, n),
        "has_https": np.random.binomial(1, 0.93, n),
        "suspicious_https_token": np.random.binomial(1, 0.02, n),
        "has_port": np.random.binomial(1, 0.02, n),
        "path_length": np.random.normal(18, 12, n).clip(0, 100),
        "num_query_params": np.random.poisson(0.8, n).clip(0, 8),
        "has_double_slash_redirect": np.random.binomial(1, 0.02, n),
        "url_entropy": np.random.normal(3.6, 0.4, n).clip(2, 5.5),
        "has_valid_ssl": np.random.binomial(1, 0.94, n),
        "ssl_cert_age_days": np.random.normal(400, 250, n).clip(1, 3000),
        "domain_age_days": np.random.normal(2200, 1500, n).clip(30, 10000),
        "domain_expiry_days": np.random.normal(500, 300, n).clip(1, 3000),
        "has_dns_record": np.random.binomial(1, 0.98, n),
        "num_forms": np.random.poisson(1.2, n).clip(0, 8),
        "num_password_fields": np.random.binomial(1, 0.35, n),
        "num_iframes": np.random.poisson(0.3, n).clip(0, 6),
        "has_favicon": np.random.binomial(1, 0.9, n),
        "external_link_ratio": np.random.beta(2, 6, n),
        "num_scripts": np.random.poisson(6, n).clip(0, 40),
        "has_suspicious_keywords": np.random.binomial(1, 0.05, n),
        "has_meta_refresh": np.random.binomial(1, 0.03, n),
        "num_hyperlinks": np.random.poisson(35, n).clip(0, 300),
        "has_hsts_header": np.random.binomial(1, 0.55, n),
        "has_csp_header": np.random.binomial(1, 0.4, n),
        "has_x_frame_options": np.random.binomial(1, 0.5, n),
        "title_domain_similarity": np.random.beta(6, 2, n),
    }
    return data


def _sample_phishing(n):
    data = {
        "url_length": np.random.normal(72, 22, n).clip(15, 250),
        "domain_length": np.random.normal(22, 8, n).clip(5, 60),
        "num_dots": np.random.poisson(3.2, n).clip(1, 10),
        "num_hyphens": np.random.poisson(2.1, n).clip(0, 10),
        "num_underscores": np.random.poisson(0.6, n).clip(0, 5),
        "num_digits": np.random.poisson(4.5, n).clip(0, 25),
        "num_special_chars": np.random.poisson(3.0, n).clip(0, 20),
        "num_subdomains": np.random.poisson(2.1, n).clip(0, 8),
        "has_ip_address": np.random.binomial(1, 0.18, n),
        "has_at_symbol": np.random.binomial(1, 0.1, n),
        "has_https": np.random.binomial(1, 0.55, n),
        "suspicious_https_token": np.random.binomial(1, 0.25, n),
        "has_port": np.random.binomial(1, 0.12, n),
        "path_length": np.random.normal(45, 30, n).clip(0, 200),
        "num_query_params": np.random.poisson(2.5, n).clip(0, 15),
        "has_double_slash_redirect": np.random.binomial(1, 0.2, n),
        "url_entropy": np.random.normal(4.4, 0.5, n).clip(2, 6.5),
        "has_valid_ssl": np.random.binomial(1, 0.45, n),
        "ssl_cert_age_days": np.random.normal(60, 70, n).clip(0, 800),
        "domain_age_days": np.random.normal(120, 150, n).clip(0, 2000),
        "domain_expiry_days": np.random.normal(120, 100, n).clip(0, 1500),
        "has_dns_record": np.random.binomial(1, 0.85, n),
        "num_forms": np.random.poisson(2.6, n).clip(0, 10),
        "num_password_fields": np.random.binomial(1, 0.7, n),
        "num_iframes": np.random.poisson(1.4, n).clip(0, 10),
        "has_favicon": np.random.binomial(1, 0.5, n),
        "external_link_ratio": np.random.beta(4, 3, n),
        "num_scripts": np.random.poisson(9, n).clip(0, 60),
        "has_suspicious_keywords": np.random.binomial(1, 0.6, n),
        "has_meta_refresh": np.random.binomial(1, 0.25, n),
        "num_hyperlinks": np.random.poisson(18, n).clip(0, 250),
        "has_hsts_header": np.random.binomial(1, 0.15, n),
        "has_csp_header": np.random.binomial(1, 0.1, n),
        "has_x_frame_options": np.random.binomial(1, 0.15, n),
        "title_domain_similarity": np.random.beta(2, 5, n),
    }
    return data


def generate(n_per_class=2500, out_path=None):
    legit = pd.DataFrame(_sample_legit(n_per_class))
    legit["label"] = 0  # 0 = legitimate

    phish = pd.DataFrame(_sample_phishing(n_per_class))
    phish["label"] = 1  # 1 = phishing

    df = pd.concat([legit, phish], ignore_index=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)

    # Round binary/count-like columns for realism
    int_like = [
        "num_dots", "num_hyphens", "num_underscores", "num_digits",
        "num_special_chars", "num_subdomains", "has_ip_address",
        "has_at_symbol", "has_https", "suspicious_https_token", "has_port",
        "num_query_params", "has_double_slash_redirect", "has_valid_ssl",
        "has_dns_record", "num_forms", "num_password_fields", "num_iframes",
        "has_favicon", "num_scripts", "has_suspicious_keywords",
        "has_meta_refresh", "num_hyperlinks", "has_hsts_header",
        "has_csp_header", "has_x_frame_options",
    ]
    for col in int_like:
        df[col] = df[col].round().astype(int)

    out_path = out_path or os.path.join(
        os.path.dirname(__file__), "phiusiil_sample.csv"
    )
    df.to_csv(out_path, index=False)
    print(f"Synthetic PhiUSIIL-style dataset written to {out_path} "
          f"({len(df)} rows, {len(FEATURE_COLUMNS)} features).")
    return df


if __name__ == "__main__":
    generate()
