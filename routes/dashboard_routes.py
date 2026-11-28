"""routes/dashboard_routes.py - Home dashboard and static page routes."""

from flask import Blueprint, render_template

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def index():
    return render_template("index.html", active_page="dashboard")


@dashboard_bp.route("/phishing")
def phishing_page():
    return render_template("phishing.html", active_page="phishing")


@dashboard_bp.route("/password")
def password_page():
    return render_template("password.html", active_page="password")


@dashboard_bp.route("/whois")
def whois_page():
    return render_template("whois.html", active_page="whois")


@dashboard_bp.route("/file-analyzer")
def file_analyzer_page():
    return render_template("file_analyzer.html", active_page="file")


@dashboard_bp.route("/network")
def network_page():
    return render_template("network.html", active_page="network")


@dashboard_bp.route("/scanner")
def scanner_page():
    return render_template("scanner.html", active_page="scanner")


@dashboard_bp.route("/threat")
def threat_page():
    return render_template("threat.html", active_page="threat")
