"""
SentinelAI XDR - Zero-Day Anomaly Detector
Uses an Isolation Forest unsupervised model to detect novel/zero-day
behavioral deviations in network flow telemetry that signature-based
classifiers would miss.
"""

import numpy as np
from typing import Dict, Any
from sklearn.ensemble import IsolationForest


# ---------------------------------------------------------------------------
# Fit Isolation Forest on "normal" synthetic flow data at import time.
# In production, this model is retrained weekly via the Analytics feedback
# pipeline (Milestone 8). The saved model weights are stored in datasets/models/.
# ---------------------------------------------------------------------------

def _build_anomaly_model():
    """Build Isolation Forest trained on synthetic benign traffic patterns."""
    rng = np.random.default_rng(42)

    # Simulate normal enterprise traffic: low-medium flow rates, moderate packet sizes
    n_samples = 1500
    normal_traffic = rng.normal(
        loc=[0.5, 10, 8, 5000, 3000, 512, 64, 380, 100,
             300, 64, 250, 80, 50000, 80, 1.0, 0.5, 5, 0,
             5, 1, 0.3, 3, 0, 4, 0.8, 0.2, 2, 0,
             0, 0, 0, 0, 200, 160, 8, 5, 64, 512, 380, 90, 8100,
             1, 1, 0, 0, 10, 0, 0, 0, 0.8, 380, 380, 250, 200,
             0, 0, 0, 0, 0, 0, 10, 5000, 8, 3000, 65535, 65535,
             10, 20, 0.3, 0.05, 0.48, 0.18, 0.2, 0.03, 0.25, 0.12, 18],
        scale=80,
        size=(n_samples, 78),
    )
    normal_traffic = np.clip(np.nan_to_num(normal_traffic, nan=0.0), -1e6, 1e6)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.08,  # Expect ~8% anomaly rate in production
        random_state=42,
        n_jobs=-1,
    )
    model.fit(normal_traffic)
    return model


_ANOMALY_MODEL = _build_anomaly_model()

# Score thresholds (Isolation Forest returns negative scores — more negative = more anomalous)
THRESHOLD_HIGH = -0.20     # Very anomalous
THRESHOLD_MEDIUM = -0.10   # Moderately anomalous


def detect(features: np.ndarray) -> Dict[str, Any]:
    """
    Detect zero-day anomalies using Isolation Forest scoring.
    
    Isolation Forest anomaly_score range:
     - Scores near 0.0 → normal
     - Scores < -0.10 → anomalous
     - Scores < -0.20 → highly anomalous

    Returns standard detection payload.
    """
    features_clean = np.nan_to_num(features.reshape(1, -1), nan=0.0, posinf=1e6, neginf=-1e6)

    # IsolationForest.score_samples() returns negative anomaly scores
    raw_score = float(_ANOMALY_MODEL.score_samples(features_clean)[0])
    prediction = int(_ANOMALY_MODEL.predict(features_clean)[0])  # -1 = anomaly, 1 = normal

    is_anomaly = prediction == -1

    if not is_anomaly:
        return {
            "threat_detected": False,
            "attack_type": "BENIGN",
            "confidence": round(min(0.95, 0.70 + abs(raw_score)), 4),
            "severity": "LOW",
            "detector": "Anomaly",
        }

    # Map raw score to confidence & severity
    if raw_score < THRESHOLD_HIGH:
        confidence = min(0.97, 0.80 + abs(raw_score + THRESHOLD_HIGH) * 2)
        severity = "CRITICAL"
    elif raw_score < THRESHOLD_MEDIUM:
        confidence = min(0.85, 0.65 + abs(raw_score + THRESHOLD_MEDIUM) * 3)
        severity = "HIGH"
    else:
        confidence = 0.60
        severity = "MEDIUM"

    return {
        "threat_detected": True,
        "attack_type": "Anomaly",
        "confidence": round(confidence, 4),
        "severity": severity,
        "detector": "Anomaly",
        "detail": f"Isolation Forest anomaly score: {raw_score:.4f}",
    }
