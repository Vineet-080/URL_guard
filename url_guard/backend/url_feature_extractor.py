"""URL feature extraction for malicious URL classification and risk analysis."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import urlparse

FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_at",
    "num_ampersands",
    "num_digits",
    "digit_ratio",
    "subdomain_count",
    "is_https",
    "has_ip_address",
    "has_punycode",
    "has_suspicious_tld",
    "suspicious_keyword_count",
    "shannon_entropy",
    "is_shortener",
]

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "suspend",
    "urgent",
    "webscr",
    "paypal",
    "appleid",
    "microsoft",
    "office365",
    "recover",
    "unlock",
    "invoice",
    "bonus",
    "free-gift",
)

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "link",
    "zip",
    "mov",
    "country",
    "stream",
    "download",
    "xin",
    "icu",
    "buzz",
    "rest",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "bit.do",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
}


def normalize_url(raw_url: str) -> str:
    """Ensure the URL has a scheme so urlparse parses hostname reliably."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        return f"http://{cleaned}"
    return cleaned


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))


def extract_features_dict(raw_url: str) -> Dict[str, float]:
    """Extract a deterministic dictionary of lexical and structural URL features."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    lower_url = url.lower()

    url_length = len(url)
    num_digits = sum(ch.isdigit() for ch in url)
    digit_ratio = (num_digits / url_length) if url_length > 0 else 0.0

    host_labels = [lbl for lbl in hostname.split(".") if lbl]
    subdomain_count = max(0, len(host_labels) - 2) if not _is_ip_address(hostname) else 0
    tld = host_labels[-1] if host_labels else ""

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    return {
        "url_length": float(url_length),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(url.count("-")),
        "num_underscores": float(url.count("_")),
        "num_slashes": float(url.count("/")),
        "num_question_marks": float(url.count("?")),
        "num_equals": float(url.count("=")),
        "num_at": float(url.count("@")),
        "num_ampersands": float(url.count("&")),
        "num_digits": float(num_digits),
        "digit_ratio": float(round(digit_ratio, 4)),
        "subdomain_count": float(subdomain_count),
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_ip_address": 1.0 if _is_ip_address(hostname) else 0.0,
        "has_punycode": 1.0 if "xn--" in hostname else 0.0,
        "has_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "suspicious_keyword_count": float(keyword_hits),
        "shannon_entropy": float(round(_shannon_entropy(url), 4)),
        "is_shortener": 1.0 if hostname in URL_SHORTENERS else 0.0,
    }


def extract_features_vector(raw_url: str) -> List[float]:
    """Return an ordered feature vector matching FEATURE_NAMES for ML inference."""
    features = extract_features_dict(raw_url)
    return [features[name] for name in FEATURE_NAMES]


def analyze_url_signals(raw_url: str) -> Tuple[Dict[str, float], List[str]]:
    """Extract features and human-readable risk indicators for a URL."""
    features = extract_features_dict(raw_url)
    risk_factors: List[str] = []

    if features["is_https"] == 0.0:
        risk_factors.append("Unencrypted connection (HTTP instead of HTTPS)")
    if features["has_ip_address"] == 1.0:
        risk_factors.append("Uses raw IP address instead of a registered domain")
    if features["has_punycode"] == 1.0:
        risk_factors.append("Contains Punycode (xn--) which can mask lookalike domains")
    if features["num_at"] > 0:
        risk_factors.append("Contains '@' symbol in URL (possible credential/redirect trick)")
    if features["has_suspicious_tld"] == 1.0:
        risk_factors.append("Uses a high-abuse top-level domain (TLD)")
    if features["subdomain_count"] >= 3:
        risk_factors.append(f"Excessive subdomains ({int(features['subdomain_count'])} levels)")
    if features["suspicious_keyword_count"] >= 2:
        risk_factors.append(
            f"Multiple phishing-related keywords detected ({int(features['suspicious_keyword_count'])})"
        )
    elif features["suspicious_keyword_count"] == 1 and features["is_https"] == 0.0:
        risk_factors.append("Sensitive account keyword on an unencrypted URL")
    if features["url_length"] >= 90:
        risk_factors.append(f"Unusually long URL ({int(features['url_length'])} characters)")
    if features["num_hyphens"] >= 4:
        risk_factors.append("Heavy use of hyphens often seen in spoofed domains")
    if features["is_shortener"] == 1.0:
        risk_factors.append("URL shortener masks the final destination")
    if features["shannon_entropy"] >= 4.4 and features["url_length"] >= 45:
        risk_factors.append("High URL randomness/entropy (possible obfuscation)")

    return features, risk_factors
