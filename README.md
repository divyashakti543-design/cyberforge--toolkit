# CyberForge — Cybersecurity Toolkit

A full-stack cybersecurity assessment platform combining an explainable
TensorFlow phishing-detection model with seven additional security
modules, built with Flask, vanilla HTML/CSS/JS, and Chart.js.

> Built as a final-year portfolio project. Designed for **educational and
> authorized security-testing use only** — see [Legal & Ethical Use](#legal--ethical-use).

---

## ✨ Modules

| Module | Description |
|---|---|
| **AI Phishing URL Detection** | TensorFlow/Keras neural network trained on a PhiUSIIL-style feature schema (35 features: URL structure, SSL, HTML forms, redirects, headers, JS/iframes, domain age, etc). Live feature extraction on any URL you submit, with confidence score, explainable "why" signals, and recommendations. |
| **Password Security Analyzer** | Shannon entropy, composite strength score, common-password/dictionary matching, weak-pattern detection, brute-force time estimates across 4 attack scenarios, improvement suggestions. |
| **WHOIS & Domain Intelligence** | Registrar, creation/expiry dates, domain age, full DNS record set (A/AAAA/MX/NS/TXT/CNAME/SOA), local reputation scoring. |
| **Website Security Scanner** | SSL/TLS certificate inspection, HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), HTTPS/redirect config, robots.txt & sitemap discovery, lightweight technology fingerprinting, weighted overall score + letter grade. |
| **File Security Analyzer** | Upload any file → MD5/SHA1/SHA256 hashing, malware-hash dataset matching, extension-based risk profiling. Files are deleted immediately after analysis. |
| **Network Scanner** | Multi-threaded TCP port scan (common ports or custom range), service identification, known-risk annotations, weighted host risk score. |
| **Threat Intelligence Engine** | Cross-reference any URL/domain/hash/text against local curated datasets (malicious domains, malicious hashes, phishing keywords) in one lookup. |
| **Professional Report Generator** | Export any scan as a polished PDF (via ReportLab) or structured JSON, including summary, issues, AI prediction, risk score, and remediation steps. |

---

## 🏗️ Architecture

```
cyberforge/
├── app.py                     # Flask application factory & entry point
├── config.py                  # Centralized configuration (env-driven)
├── routes/                    # Flask Blueprints — thin HTTP layer only
│   ├── dashboard_routes.py
│   ├── phishing_routes.py
│   ├── password_routes.py
│   ├── whois_routes.py
│   ├── scanner_routes.py
│   ├── file_routes.py
│   ├── network_routes.py
│   ├── threat_routes.py
│   └── report_routes.py
├── services/                  # Business logic, framework-agnostic
│   ├── phishing_service.py
│   ├── password_service.py
│   ├── whois_service.py
│   ├── scanner_service.py
│   ├── file_service.py
│   ├── network_service.py
│   ├── threat_service.py
│   └── report_service.py
├── ai/                        # TensorFlow phishing-detection subsystem
│   ├── feature_extractor.py   # Live 35-feature extraction (SSL, HTML, DNS...)
│   ├── preprocess.py          # Dataset loading, scaling, persistence
│   ├── train_model.py         # Model architecture + training script
│   └── predictor.py           # Inference + explainable "reason engine"
├── datasets/                  # Local datasets (bundled, offline-friendly)
│   ├── phiusiil_sample.csv    # Synthetic PhiUSIIL-style training data
│   ├── generate_sample_dataset.py
│   ├── common_passwords.txt
│   ├── malicious_domains.csv
│   ├── malicious_hashes.csv
│   ├── phishing_keywords.txt
│   └── risky_ports_services.json
├── models/                    # Trained model artifacts (generated)
├── utils/                     # Shared logging, validation, helpers
├── static/{css,js}/           # Frontend assets (dark-mode UI, Chart.js)
├── templates/                 # Jinja2 templates (one per module)
├── uploads/                   # Transient file-upload scratch space
├── reports_output/            # Generated PDF/JSON reports
└── logs/                      # Rotating application logs
```

**Design principles:** routes only parse/validate HTTP input and call a
service function; services contain all business logic and never import
Flask; the `ai/` package is fully decoupled from Flask and could be
reused as a standalone library or CLI tool.

---

## 🚀 Setup & Run

### 1. Clone / unzip and create a virtual environment

```bash
cd cyberforge
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure environment

```bash
cp .env.example .env
# edit .env if you want to change the port, upload limits, etc.
```

### 4. Generate the training dataset (already included, but regenerable)

```bash
python datasets/generate_sample_dataset.py
```

> **About the dataset:** CyberForge ships with a synthetic, PhiUSIIL-style
> dataset (`datasets/phiusiil_sample.csv`) so the whole project trains and
> runs **fully offline**. For a real-world-accuracy model, download the
> actual [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
> (Prasad & Chandra, 2023), map its columns to the schema in
> `ai/feature_extractor.py::FEATURE_COLUMNS`, and save it as
> `datasets/phiusiil_full.csv` — `train_model.py` automatically prefers it.

### 5. Train the phishing-detection model

```bash
python ai/train_model.py
```

This trains a Dense(128)→BN→Dropout→Dense(64)→BN→Dropout→Dense(32)→Dropout→Dense(1,sigmoid)
Keras model and saves:
- `models/phishing_model.keras`
- `models/phishing_scaler.joblib`
- `models/phishing_meta.json` (metrics: accuracy, precision, recall, F1, ROC-AUC)

*(`app.py` will also attempt this automatically on first run if no model
is found — but running it manually first lets you see training progress
and metrics clearly.)*

### 6. Run the app

```bash
python app.py
```

Visit **http://localhost:5000**.

### Production

```bash
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```

---

## 🔌 API Reference (selected)

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/phishing/analyze` | POST `{ "url": "..." }` | Run AI phishing detection |
| `/api/password/analyze` | POST `{ "password": "..." }` | Analyze password strength |
| `/api/whois/analyze` | POST `{ "domain": "..." }` | WHOIS + DNS + reputation |
| `/api/scanner/scan` | POST `{ "url": "..." }` | Website security scan |
| `/api/file/analyze` | POST multipart `file=` | Hash + malware-DB check |
| `/api/network/scan` | POST `{ "host", "mode", ... }` | Port scan |
| `/api/threat/lookup` | POST `{ "indicator": "..." }` | Threat-intel cross-reference |
| `/api/report/generate` | POST `{ "format", "module", "data" }` | Generate PDF/JSON report |
| `/api/report/download/<filename>` | GET | Download a generated report |

All endpoints return `{ "success": bool, "data" | "error": ... }`.

---

## 🧠 Explainable AI Approach

Rather than a black-box confidence score, `ai/predictor.py` pairs the
neural network's probability with a transparent **rule-derived reason
engine** that inspects the same raw features the model saw (domain age,
SSL validity, subdomain count, password fields, suspicious keywords,
title/domain similarity, etc.) and reports the specific signals that
support a phishing or legitimate verdict — giving auditable,
human-readable explanations alongside the model's prediction.

---

## ⚖️ Legal & Ethical Use

- The **Network Scanner** and **Website Scanner** should only be pointed at
  hosts/domains you own or have explicit written authorization to test.
  Scanning third-party infrastructure without permission may violate the
  Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), or
  equivalent laws elsewhere.
- The **Phishing Detection**, **Password Analyzer**, **WHOIS**, **File
  Analyzer**, and **Threat Intelligence** modules are safe to use on any
  public URL/domain/file you have the rights to analyze.
- No password, file, or scan target you submit is persisted beyond the
  current request/session (uploaded files are deleted immediately after
  hashing; passwords are never logged or stored).

---

## 🛠️ Tech Stack

- **Backend:** Flask (Blueprints), Python 3.10+
- **AI/ML:** TensorFlow/Keras, scikit-learn, pandas, NumPy, Joblib
- **Web/Network:** Requests, BeautifulSoup4, python-whois, dnspython, `ssl`/`socket`
- **Reporting:** ReportLab (PDF)
- **Frontend:** HTML5, CSS3 (custom design system, dark/light themes), vanilla JS, Chart.js

---

## 📄 License

Provided as-is for educational and portfolio purposes.
