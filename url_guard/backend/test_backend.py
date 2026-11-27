"""Automated tests for the URL Guard FastAPI backend and feature extractor."""

from fastapi.testclient import TestClient

from app import app
from url_feature_extractor import FEATURE_NAMES, extract_features_vector

client = TestClient(app)


def test_feature_vector_length() -> None:
    vec = extract_features_vector("https://example.com/login?next=/home")
    assert len(vec) == len(FEATURE_NAMES)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["mode"] in {"ml_model", "heuristic_fallback"}


def test_predict_safe_url() -> None:
    resp = client.post("/predict", json={"url": "https://docs.python.org/3/library/json.html"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["prediction"] == "safe"
    assert 0.0 <= data["confidence"] <= 1.0
    assert isinstance(data["risk_factors"], list)
    assert isinstance(data["tip"], str) and len(data["tip"]) > 0


def test_predict_malicious_url() -> None:
    resp = client.post(
        "/predict",
        json={"url": "http://192.168.1.10/paypal/login/verify-account.php?urgent=1"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["prediction"] == "malicious"
    assert data["confidence"] >= 0.5
    assert len(data["risk_factors"]) >= 2
    assert isinstance(data["tip"], str) and len(data["tip"]) > 0


def test_cors_chrome_extension_origin() -> None:
    resp = client.options(
        "/predict",
        headers={
            "Origin": "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert resp.status_code == 200
    assert (
        resp.headers.get("access-control-allow-origin")
        == "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef"
    )


if __name__ == "__main__":
    test_feature_vector_length()
    test_health_endpoint()
    test_predict_safe_url()
    test_predict_malicious_url()
    test_cors_chrome_extension_origin()
    print("All backend tests passed.")
