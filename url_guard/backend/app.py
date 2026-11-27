"""FastAPI local inference server for real-time malicious URL detection."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, List, Optional, Tuple

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from heuristic_detector import heuristic_predict
from url_feature_extractor import analyze_url_signals, extract_features_vector, normalize_url

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("url_guard_backend")

BASE_DIR = Path(__file__).resolve().parent
MODEL_CANDIDATES = [BASE_DIR / "model.joblib", BASE_DIR / "model.pkl"]


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL to inspect")


class PredictResponse(BaseModel):
    url: str
    prediction: str
    confidence: float
    risk_factors: List[str]
    tip: str


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_path: Optional[str]
    mode: str


CURATED_TIPS = {
    "malicious_https": "Never enter passwords or payment details on unencrypted HTTP pages—look for HTTPS and verify the exact domain spelling.",
    "malicious_ip": "Legitimate services rarely host login pages on raw IP addresses. Close the tab and navigate via an official bookmark.",
    "malicious_punycode": "Attackers register lookalike domains using international characters (Punycode). Always double-check the address bar before signing in.",
    "malicious_keyword": "Urgent 'verify' or 'account suspended' links are classic phishing lures. Open a new tab and log in through the official site instead.",
    "malicious_shortener": "Shortened URLs hide the real destination. Preview shortened links or avoid clicking them from unexpected messages.",
    "malicious_general": "When a link looks suspicious, do not download files or enter credentials. Verify the sender through a trusted channel first.",
    "safe_general": "Even on safe sites, use a password manager and enable phishing-resistant 2FA (authenticator app or security key) on important accounts.",
}


def _select_tip(prediction: str, risk_factors: List[str]) -> str:
    if prediction != "malicious":
        return CURATED_TIPS["safe_general"]

    joined = " ".join(risk_factors).lower()
    if "ip address" in joined:
        return CURATED_TIPS["malicious_ip"]
    if "punycode" in joined:
        return CURATED_TIPS["malicious_punycode"]
    if "http instead of https" in joined:
        return CURATED_TIPS["malicious_https"]
    if "shortener" in joined:
        return CURATED_TIPS["malicious_shortener"]
    if "keyword" in joined:
        return CURATED_TIPS["malicious_keyword"]
    return CURATED_TIPS["malicious_general"]


def _load_model() -> Tuple[Optional[Any], Optional[str]]:
    for candidate in MODEL_CANDIDATES:
        if not candidate.exists():
            continue
        try:
            try:
                import joblib  # type: ignore

                model = joblib.load(candidate)
                logger.info("Loaded ML model from %s using joblib.", candidate.name)
                return model, candidate.name
            except ImportError:
                import pickle

                with candidate.open("rb") as f:
                    model = pickle.load(f)
                logger.info("Loaded ML model from %s using pickle.", candidate.name)
                return model, candidate.name
        except Exception as exc:
            logger.warning("Failed to load model from %s: %s", candidate.name, exc)
    logger.info("No pre-trained model file found; using heuristic fallback detector.")
    return None, None


ML_MODEL, LOADED_MODEL_NAME = _load_model()

app = FastAPI(
    title="URL Guard Local Inference API",
    description="Local FastAPI backend for real-time malicious URL detection.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


def _predict_with_model(model: Any, url: str) -> Tuple[str, float, List[str]]:
    vector = [extract_features_vector(url)]
    _, risk_factors = analyze_url_signals(url)

    raw_pred = model.predict(vector)[0]
    if isinstance(raw_pred, str):
        is_malicious = raw_pred.strip().lower() in {"malicious", "phishing", "bad", "1", "true"}
    else:
        is_malicious = int(raw_pred) == 1

    confidence = 0.85
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(vector)[0]
        if len(probs) >= 2:
            # Assume class 1 is malicious if classes_ is numeric, or match label name
            mal_idx = 1
            if hasattr(model, "classes_"):
                classes = [str(c).lower() for c in model.classes_]
                for idx, label in enumerate(classes):
                    if label in {"malicious", "phishing", "bad", "1"}:
                        mal_idx = idx
                        break
            mal_prob = float(probs[mal_idx])
            confidence = mal_prob if is_malicious else (1.0 - mal_prob)

    prediction = "malicious" if is_malicious else "safe"
    return prediction, round(max(0.01, min(0.99, confidence)), 4), risk_factors


@app.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    return HealthResponse(
        status="ok",
        model_loaded=ML_MODEL is not None,
        model_path=LOADED_MODEL_NAME,
        mode="ml_model" if ML_MODEL is not None else "heuristic_fallback",
    )


@app.post("/predict", response_model=PredictResponse)
def predict_url(payload: PredictRequest) -> PredictResponse:
    normalized = normalize_url(payload.url)
    if not normalized:
        raise HTTPException(status_code=400, detail="A non-empty URL is required.")

    if ML_MODEL is not None:
        try:
            prediction, confidence, risk_factors = _predict_with_model(ML_MODEL, normalized)
        except Exception as exc:
            logger.warning("Model inference error (%s); falling back to heuristics.", exc)
            prediction, confidence, risk_factors, _ = heuristic_predict(normalized)
    else:
        prediction, confidence, risk_factors, _ = heuristic_predict(normalized)

    tip = _select_tip(prediction, risk_factors)

    return PredictResponse(
        url=normalized,
        prediction=prediction,
        confidence=confidence,
        risk_factors=risk_factors,
        tip=tip,
    )
