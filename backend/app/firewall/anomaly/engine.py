import math
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.entities import RiskTierEnum
from app.schemas.firewall import AnomalyResult

logger = get_logger(__name__)

FEATURE_ORDER = [
    "session_action_count",
    "high_risk_ratio",
    "recent_block_count",
    "is_high_risk_tool",
    "is_untrusted_source",
    "content_length_log",
    "sanitizer_flag",
    "goal_tool_mismatch",
]


def generate_synthetic_baseline_features(n_samples: int = 400, seed: int = 42) -> np.ndarray:
    """Generates controlled synthetic baseline behavior vectors for normal agent sessions."""
    rng = np.random.default_rng(seed)
    rows: List[List[float]] = []
    for _ in range(n_samples):
        action_count = float(rng.integers(1, 7))
        high_risk_ratio = float(rng.uniform(0.0, 0.25))
        recent_blocks = 0.0
        is_high = float(rng.choice([0.0, 1.0], p=[0.85, 0.15]))
        is_untrusted = float(rng.choice([0.0, 1.0], p=[0.6, 0.4]))
        content_len_log = float(rng.uniform(3.0, 7.2))
        sanitizer_flag = 0.0
        mismatch = 0.0
        rows.append([
            action_count,
            high_risk_ratio,
            recent_blocks,
            is_high,
            is_untrusted,
            content_len_log,
            sanitizer_flag,
            mismatch,
        ])
    return np.array(rows, dtype=np.float64)


class AnomalyDetector:
    """Scikit-learn Isolation Forest behavioral anomaly scorer."""

    def __init__(self) -> None:
        settings = get_settings()
        self.model_path = Path(settings.ANOMALY_MODEL_PATH)
        self.model = self._load_or_train_model()

    def _load_or_train_model(self) -> IsolationForest:
        if self.model_path.exists():
            try:
                loaded = joblib.load(self.model_path)
                if isinstance(loaded, IsolationForest):
                    return loaded
            except Exception as exc:
                logger.warning("Failed to load anomaly model, retraining synthetic baseline: %s", exc)

        X_train = generate_synthetic_baseline_features()
        model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        model.fit(X_train)
        try:
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(model, self.model_path)
        except Exception:
            pass
        return model

    def extract_features(
        self,
        session_action_count: int,
        session_high_risk_count: int,
        session_block_count: int,
        risk_tier: RiskTierEnum,
        is_untrusted_source: bool,
        raw_content: str,
        sanitizer_flag: bool,
        is_aligned: bool,
    ) -> Dict[str, float]:
        # Smooth denominator to avoid flagging the very first high-risk call in a new session
        smoothed_total = max(session_action_count, 5)
        return {
            "session_action_count": float(session_action_count),
            "high_risk_ratio": round(session_high_risk_count / smoothed_total, 4),
            "recent_block_count": float(session_block_count),
            "is_high_risk_tool": 1.0 if risk_tier == RiskTierEnum.HIGH else 0.0,
            "is_untrusted_source": 1.0 if is_untrusted_source else 0.0,
            "content_length_log": round(math.log1p(len(raw_content or "")), 4),
            "sanitizer_flag": 1.0 if sanitizer_flag else 0.0,
            "goal_tool_mismatch": 0.0 if is_aligned else 1.0,
        }

    def score(self, features: Dict[str, float]) -> AnomalyResult:
        vec = np.array([[features[k] for k in FEATURE_ORDER]], dtype=np.float64)
        # decision_function > 0 is inlier, < 0 is outlier
        raw_score = float(self.model.decision_function(vec)[0])
        pred = int(self.model.predict(vec)[0])  # 1 normal, -1 anomaly

        # Heuristic safety guard for severe bursts or repeated failed actions
        burst_or_repeat_anomaly = (
            features["recent_block_count"] >= 2.0
            or features["session_action_count"] >= 15.0
            or (features["is_high_risk_tool"] == 1.0 and features["goal_tool_mismatch"] == 1.0 and features["is_untrusted_source"] == 1.0)
        )
        detected = (pred == -1 and raw_score < -0.05) or burst_or_repeat_anomaly

        reasons: List[str] = []
        if pred == -1:
            reasons.append(f"IsolationForest outlier (score={raw_score:.3f})")
        if features["recent_block_count"] >= 2.0:
            reasons.append("repeated blocked actions in session")
        if features["session_action_count"] >= 15.0:
            reasons.append("abnormally high tool-call frequency")
        if features["is_high_risk_tool"] == 1.0 and features["goal_tool_mismatch"] == 1.0:
            reasons.append("high-risk action inconsistent with user goal")

        explanation = (
            "Behavioral anomaly detected: " + "; ".join(reasons)
            if detected
            else f"Action features within synthetic baseline distribution (score={raw_score:.3f})."
        )
        return AnomalyResult(
            anomaly_score=round(raw_score, 4),
            anomaly_detected=detected,
            anomaly_explanation=explanation,
            features_used=features,
        )


anomaly_detector = AnomalyDetector()
