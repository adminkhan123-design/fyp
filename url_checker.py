"""
URL Threat Detection and Cybersecurity Analysis System
Core module: URL validation, heuristic (rule-based) checks,
Machine Learning classification, combined risk score and history.

IMPORTANT:
- A "Normal" result does NOT guarantee that a website is safe.
- A "Suspicious" result does NOT prove that a website is malicious.
- Never open a suspicious URL in a browser for testing. Analyse it offline.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
from datetime import datetime
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "url_model.pkl")
DB_PATH = os.path.join(BASE_DIR, "analysis_history.db")

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "password", "banking", "wallet", "free",
    "winner", "prize", "bonus", "urgent", "suspended", "unlock",
    "signin", "sign-in", "recover", "billing", "payment",
]

BRAND_NAMES = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "whatsapp", "binance", "chase", "wellsfargo",
]

OFFICIAL_DOMAINS = {
    "paypal": "paypal.com", "google": "google.com",
    "microsoft": "microsoft.com", "apple": "apple.com",
    "amazon": "amazon.com", "facebook": "facebook.com",
    "instagram": "instagram.com", "netflix": "netflix.com",
    "whatsapp": "whatsapp.com", "binance": "binance.com",
    "chase": "chase.com", "wellsfargo": "wellsfargo.com",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

RISKY_TLDS = {"xyz", "top", "click", "link", "buzz", "work", "zip", "mov", "gq", "tk", "ml", "cf"}

_model = None
_model_load_attempted = False


def normalize_url(raw_url: str) -> tuple[str | None, str | None]:
    """Return (normalized_url, error_message)."""
    if raw_url is None:
        return None, "URL is empty."
    url = raw_url.strip()
    if not url:
        return None, "URL is empty."
    if " " in url:
        return None, "Spaces are not allowed in a URL."
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return None, "Only HTTP and HTTPS URLs are supported."
    if not parsed.netloc:
        return None, "URL domain is missing."

    host = (parsed.hostname or "").lower()
    if not host:
        return None, "URL domain is missing."

    # Allow a valid IP address as host.
    try:
        ipaddress.ip_address(host)
        return url, None
    except ValueError:
        pass

    if "." not in host:
        return None, "Domain must contain a dot, for example google.com."
    labels = host.split(".")
    if any(not label for label in labels):
        return None, "Domain format is invalid."
    if not re.fullmatch(r"[a-z0-9-]+", labels[-1]) or len(labels[-1]) < 2:
        return None, "Domain extension (TLD) is invalid."
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return None, "Domain contains invalid characters."
    return url, None


def extract_features(url: str) -> dict:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = url.lower()
    return {
        "url_length": len(url),
        "domain": host,
        "uses_https": parsed.scheme == "https",
        "dot_count": host.count("."),
        "hyphen_count": host.count("-"),
        "digit_count": sum(ch.isdigit() for ch in host),
        "subdomain_count": max(0, len(host.split(".")) - 2),
        "special_character_count": sum(url.count(ch) for ch in "@%_=&?"),
        "has_ip_address": _is_ip(host),
        "has_punycode": "xn--" in host,
        "has_at_symbol": "@" in url,
        "suspicious_keyword_count": sum(1 for word in SUSPICIOUS_KEYWORDS if word in full),
    }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def rule_based_analysis(url: str) -> tuple[int, list[str]]:
    """Return (heuristic risk score 0-100, detected indicators)."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = url.lower()
    features = extract_features(url)
    score = 0
    indicators: list[str] = []

    def add(points: int, message: str) -> None:
        nonlocal score
        score += points
        indicators.append(message)

    if parsed.scheme != "https":
        add(15, "Uses HTTP instead of HTTPS")
    if features["has_ip_address"]:
        add(25, "Uses an IP address instead of a domain name")
    if features["has_punycode"]:
        add(20, "Contains punycode (xn--), which can imitate real domains")
    if features["has_at_symbol"]:
        add(20, "Contains @ symbol, which can hide the real destination")
    if features["url_length"] > 75:
        add(10, "URL is unusually long")
    if features["hyphen_count"] >= 3:
        add(10, "Domain contains many hyphens")
    elif features["hyphen_count"] == 2:
        add(5, "Domain contains multiple hyphens")
    if features["subdomain_count"] >= 3:
        add(10, "Contains many subdomains")
    if features["digit_count"] >= 4:
        add(8, "Domain contains many digits")
    if host in SHORTENER_DOMAINS:
        add(15, "Uses a URL-shortening service, hiding the final destination")

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        add(8, f"Uses a frequently abused domain extension (.{tld})")

    found_keywords = [word for word in SUSPICIOUS_KEYWORDS if word in full]
    if found_keywords:
        add(min(20, 5 * len(found_keywords)),
            "Contains suspicious keyword(s): " + ", ".join(found_keywords[:5]))

    for brand, official in OFFICIAL_DOMAINS.items():
        if brand in host and not (host == official or host.endswith("." + official)):
            add(25, f"Brand name '{brand}' appears in a non-official domain")
            break

    if not indicators:
        indicators.append("No common suspicious indicators detected")
    return min(score, 100), indicators


def load_model():
    """Load the trained ML pipeline once. Return None if unavailable."""
    global _model, _model_load_attempted
    if _model_load_attempted:
        return _model
    _model_load_attempted = True
    if not os.path.exists(MODEL_PATH):
        return None
    try:
        import joblib
        _model = joblib.load(MODEL_PATH)
    except Exception:
        _model = None
    return _model


def ml_prediction(url: str) -> tuple[str | None, float | None]:
    """Return (ML label, suspicious probability 0-1)."""
    model = load_model()
    if model is None:
        return None, None
    try:
        probabilities = model.predict_proba([url])[0]
        classes = list(model.classes_)
        suspicious_probability = float(probabilities[classes.index(1)])
    except Exception:
        return None, None
    label = "Suspicious" if suspicious_probability >= 0.5 else "Normal"
    return label, suspicious_probability


def risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def analyze_url(raw_url: str) -> dict:
    """Complete analysis used by both the CLI and the GUI."""
    url, error = normalize_url(raw_url)
    if error:
        return {"valid": False, "error": error, "input_url": raw_url}

    rule_score, indicators = rule_based_analysis(url)
    ml_label, ml_probability = ml_prediction(url)

    if ml_probability is None:
        final_score = rule_score
        ml_text = "Model not trained yet (run train_model.py)"
    else:
        final_score = round(0.55 * rule_score + 0.45 * ml_probability * 100)
        ml_text = f"{ml_label} ({ml_probability * 100:.1f}% suspicious probability)"

    result = "Suspicious URL" if final_score >= 50 else "Normal URL"
    return {
        "valid": True,
        "url": url,
        "domain": extract_features(url)["domain"],
        "features": extract_features(url),
        "rule_score": rule_score,
        "ml_label": ml_label,
        "ml_probability": ml_probability,
        "ml_text": ml_text,
        "risk_score": int(final_score),
        "risk_level": risk_level(int(final_score)),
        "result": result,
        "indicators": indicators,
        "warning": (
            "Do not enter passwords or payment details until the website is verified."
            if result == "Suspicious URL"
            else "No strong warning signs were found, but this does not guarantee the website is safe."
        ),
    }


# ----------------------------- History (SQLite) -----------------------------

def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysed_at TEXT NOT NULL,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL
        )
        """
    )
    return connection


def save_history(analysis: dict) -> None:
    if not analysis.get("valid"):
        return
    with _connect() as connection:
        connection.execute(
            "INSERT INTO analysis_history (analysed_at, url, result, risk_score, risk_level) VALUES (?, ?, ?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), analysis["url"],
             analysis["result"], analysis["risk_score"], analysis["risk_level"]),
        )


def get_history(limit: int = 50) -> list[tuple]:
    with _connect() as connection:
        return connection.execute(
            "SELECT analysed_at, url, result, risk_score, risk_level "
            "FROM analysis_history ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()


def clear_history() -> None:
    with _connect() as connection:
        connection.execute("DELETE FROM analysis_history")


def format_report(analysis: dict) -> str:
    if not analysis.get("valid"):
        return f"Invalid URL: {analysis.get('error', 'Unknown error')}"
    lines = [
        "URL THREAT ANALYSIS REPORT",
        "=" * 42,
        f"Website URL      : {analysis['url']}",
        f"Domain           : {analysis['domain']}",
        f"Detection Result : {analysis['result']}",
        f"Risk Score       : {analysis['risk_score']}/100",
        f"Risk Level       : {analysis['risk_level']}",
        f"Rule-based Score : {analysis['rule_score']}/100",
        f"ML Classification: {analysis['ml_text']}",
        "",
        "Detected Indicators:",
    ]
    lines.extend(f"- {item}" for item in analysis["indicators"])
    lines.extend(["", f"Warning: {analysis['warning']}"])
    return "\n".join(lines)


def main() -> None:
    print("URL Threat Detection and Cybersecurity Analysis System")
    print("Type 'exit' to close.\n")
    while True:
        raw_url = input("Enter a website URL: ").strip()
        if raw_url.lower() in ("exit", "quit"):
            break
        analysis = analyze_url(raw_url)
        print("\n" + format_report(analysis) + "\n")
        save_history(analysis)


if __name__ == "__main__":
    main()
