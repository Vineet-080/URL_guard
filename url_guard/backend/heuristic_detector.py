"""Rule-based heuristic fallback detector when no trained ML model file is present."""

from __future__ import annotations

from typing import Dict, List, Tuple

from url_feature_extractor import analyze_url_signals


def heuristic_predict(url: str) -> Tuple[str, float, List[str], Dict[str, float]]:
    """
    Score a URL using weighted lexical & structural heuristics.

    Returns:
        (prediction, confidence, risk_factors, features)
    """
    features, risk_factors = analyze_url_signals(url)

    risk_score = 0.0

    if features["has_ip_address"] == 1.0:
        risk_score += 0.35
    if features["has_punycode"] == 1.0:
        risk_score += 0.30
    if features["num_at"] > 0:
        risk_score += 0.30
    if features["is_https"] == 0.0:
        risk_score += 0.15
    if features["has_suspicious_tld"] == 1.0:
        risk_score += 0.22
    if features["subdomain_count"] >= 3:
        risk_score += 0.18
    elif features["subdomain_count"] == 2:
        risk_score += 0.06
    if features["suspicious_keyword_count"] >= 2:
        risk_score += min(0.32, 0.12 * features["suspicious_keyword_count"])
    elif features["suspicious_keyword_count"] == 1:
        risk_score += 0.08
    if features["url_length"] >= 100:
        risk_score += 0.15
    elif features["url_length"] >= 75:
        risk_score += 0.08
    if features["num_hyphens"] >= 4:
        risk_score += 0.12
    if features["is_shortener"] == 1.0:
        risk_score += 0.12
    if features["digit_ratio"] >= 0.25:
        risk_score += 0.10
    if features["shannon_entropy"] >= 4.4 and features["url_length"] >= 45:
        risk_score += 0.10

    risk_score = min(0.99, max(0.01, risk_score))

    if risk_score >= 0.45:
        prediction = "malicious"
        confidence = round(min(0.99, 0.55 + (risk_score - 0.45) * 0.8), 4)
    else:
        prediction = "safe"
        confidence = round(min(0.99, 0.60 + (0.45 - risk_score) * 0.85), 4)

    return prediction, confidence, risk_factors, features
