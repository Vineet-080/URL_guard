# URL Guard — Local Malicious URL Detection Suite

A locally hosted real-time malicious URL detector pairing a **FastAPI** inference server (`backend/`) with a **Chrome Manifest V3** extension (`extension/`) and a curated **Cybersecurity, Online Safety & Privacy Tips** module.

## Project Structure

```text
url-guard-suite/
├── README.md
├── backend/
│   ├── app.py                     # FastAPI server (/predict, /health) with CORS & fallback
│   ├── url_feature_extractor.py   # 22-feature lexical & structural URL extractor
│   ├── heuristic_detector.py      # Rule-based fallback when model.joblib/pkl is absent
│   ├── train_demo_model.py        # Optional script to generate a baseline model.joblib
│   ├── requirements.txt           # Python dependencies
│   ├── run.sh                     # Linux/macOS startup script
│   ├── run.bat                    # Windows startup script
│   └── test_backend.py            # Automated backend tests
└── extension/
    ├── manifest.json              # Manifest V3 configuration
    ├── background.js              # Service worker (tab listeners, cache, allowlist, badge)
    ├── content_warning.js         # Shadow DOM warning banner ("Go Back" / "Proceed Anyway")
    ├── content_warning.css        # Host anchor styling
    ├── tips_data.js               # Curated cybersecurity & privacy tips
    ├── popup.html                 # Extension popup UI
    ├── popup.css                  # Popup dark-theme styling
    ├── popup.js                   # Popup state, manual scanner, toggle, & tips controller
    └── icons/
        ├── icon16.png
        ├── icon48.png
        └── icon128.png
```

## Step 1: Start the Local Inference Backend

1. (Optional) If you have a pre-trained scikit-learn model exported from your Jupyter notebook, place it at `backend/model.joblib` or `backend/model.pkl`.
   - Your model should accept the 22-feature vector produced by `extract_features_vector(url)` in `backend/url_feature_extractor.py`.
   - If no model file is present, the server automatically uses `heuristic_detector.py` as a fallback.
   - To generate a quick baseline `model.joblib` for testing, run `python train_demo_model.py` after installing dependencies.

2. Start the server:
   - **macOS / Linux:**
     ```bash
     cd backend
     ./run.sh
     ```
   - **Windows:**
     ```bat
     cd backend
     run.bat
     ```

3. Verify the server is running at `http://127.0.0.1:8000/health`.

## Step 2: Load the Chrome Extension

1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `url-guard-suite/extension/` folder.
4. Pin **URL Guard** from the Chrome toolbar puzzle menu to view live tab verdicts, run manual URL scans, toggle real-time scanning, and browse cybersecurity & privacy tips.
