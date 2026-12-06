"""Offline training script for the Isolation Forest behavioral anomaly detector."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

import joblib  # noqa: E402
from sklearn.ensemble import IsolationForest  # noqa: E402

from app.firewall.anomaly.engine import FEATURE_ORDER, generate_synthetic_baseline_features  # noqa: E402


def main() -> None:
    models_dir = Path(__file__).resolve().parents[1] / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    model_out = models_dir / "isolation_forest.joblib"
    meta_out = models_dir / "model_metadata.json"

    X = generate_synthetic_baseline_features(n_samples=600, seed=42)
    clf = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
    clf.fit(X)
    joblib.dump(clf, model_out)

    metadata = {
        "model_type": "IsolationForest",
        "artifact": model_out.name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_samples": int(len(X)),
        "training_source": "synthetic_baseline_distribution",
        "n_estimators": 150,
        "contamination": 0.05,
        "feature_order": FEATURE_ORDER,
        "note": "Trained on controlled synthetic baseline agent sessions; do not claim real production traffic calibration until real telemetry is collected.",
    }
    meta_out.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Trained IsolationForest on {len(X)} synthetic baseline samples -> {model_out}")


if __name__ == "__main__":
    main()
