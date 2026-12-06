# Agent Firewall — ML Module

- `training/train_isolation_forest.py`: Trains the `IsolationForest` anomaly scorer on controlled synthetic baseline agent sessions and writes `models/isolation_forest.joblib` + `models/model_metadata.json`.
- `models/isolation_forest.joblib`: Binary scikit-learn serialized model artifact (~2 MB). It cannot be opened as plain text in a code editor (`model_metadata.json` provides the human-readable summary).
- `evaluation/evaluate_ml.py`: Evaluates the trained Isolation Forest scorer and Vector Fingerprinting engine against normal and adversarial feature vectors.
