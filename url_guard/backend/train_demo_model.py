"""Optional helper script to train and export a baseline model.joblib for local testing."""

from __future__ import annotations

from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier

from url_feature_extractor import extract_features_vector

SAFE_SAMPLES = [
    "https://www.google.com/search?q=python+fastapi",
    "https://github.com/tiangolo/fastapi",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://developer.chrome.com/docs/extensions/mv3/",
    "https://en.wikipedia.org/wiki/Transport_Layer_Security",
    "https://stackoverflow.com/questions/tagged/javascript",
    "https://www.mozilla.org/en-US/security/",
    "https://openai.com/research",
    "https://www.cloudflare.com/learning/security/what-is-https/",
    "https://pypi.org/project/uvicorn/",
]

MALICIOUS_SAMPLES = [
    "http://192.168.1.45/paypal/login/verify-account.php?id=99281",
    "http://secure-login-update-paypal.tk/webscr/confirm?session=88371",
    "http://xn--pple-43d.com/icloud/unlock/verify-credential",
    "https://account-verify-microsoft-office365-login.xyz/auth?urgent=1",
    "http://bit.ly/3xFakeVerifyLogin",
    "http://login.banking.confirm.user-update.ml/password/recover?token=12345",
    "http://www.google.com@evil-phish-site.gq/signin",
    "http://free-gift-bonus-wallet-claim.icu/connect?wallet=0x918273645",
    "http://appleid-support-verify-suspend.top/login.html",
    "http://91.199.212.52/update-invoice-urgent/login",
]


def main() -> None:
    urls = SAFE_SAMPLES + MALICIOUS_SAMPLES
    labels = [0] * len(SAFE_SAMPLES) + [1] * len(MALICIOUS_SAMPLES)
    features = [extract_features_vector(u) for u in urls]

    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(features, labels)

    out_path = Path(__file__).resolve().parent / "model.joblib"
    joblib.dump(clf, out_path)
    print(f"Saved baseline model to {out_path}")


if __name__ == "__main__":
    main()
