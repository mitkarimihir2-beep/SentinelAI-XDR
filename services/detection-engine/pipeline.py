"""
SentinelAI XDR - Detection Engine Pipeline Orchestrator
Coordinates all 5 detectors in parallel and consolidates their outputs
into a single normalized threat event payload.
"""

import uuid
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, Optional

import numpy as np

from feature_extractor import extract_features_from_dict, FEATURE_NAMES
from detectors import nids_detector, ddos_detector, malware_detector, phishing_detector, anomaly_detector

# Priority ordering: higher priority detector result wins on tie
DETECTOR_PRIORITY = {
    "Malware": 5,
    "DDoS": 4,
    "Phishing": 3,
    "NIDS": 2,
    "Anomaly": 1,
}

# Severity → numeric score for ranking
SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _run_detector(detector_fn, *args, **kwargs) -> Dict[str, Any]:
    """Safely call a detector function and handle exceptions gracefully."""
    try:
        return detector_fn(*args, **kwargs)
    except Exception as e:
        return {
            "threat_detected": False,
            "attack_type": "BENIGN",
            "confidence": 0.0,
            "severity": "LOW",
            "detector": "ERROR",
            "error": str(e),
        }


def _select_winning_result(results: list[Dict]) -> Dict[str, Any]:
    """
    Select the highest-priority threat result from multiple detector outputs.
    Priority: CRITICAL > HIGH > MEDIUM > LOW > BENIGN
    Ties broken by DETECTOR_PRIORITY order then confidence.
    """
    threats = [r for r in results if r.get("threat_detected")]

    if not threats:
        # All detectors agree → benign
        avg_confidence = sum(r.get("confidence", 0) for r in results) / max(len(results), 1)
        return {
            "threat_detected": False,
            "attack_type": "BENIGN",
            "confidence": round(avg_confidence, 4),
            "severity": "LOW",
            "detector": "Ensemble",
        }

    # Sort: severity → detector priority → confidence
    threats.sort(key=lambda r: (
        SEVERITY_SCORE.get(r.get("severity", "LOW"), 0),
        DETECTOR_PRIORITY.get(r.get("detector", "NIDS"), 0),
        r.get("confidence", 0),
    ), reverse=True)

    winner = threats[0].copy()
    winner["detector"] = "Ensemble"  # Mark as ensemble result
    winner["contributing_detectors"] = [r.get("detector") for r in threats]
    return winner


def run_pipeline(
    raw_event: Dict[str, Any],
    url: Optional[str] = None,
    payload_hash: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Full detection pipeline entry point.

    Args:
        raw_event: Dictionary containing packet/flow fields (src_ip, dst_ip, fwd_packets, etc.)
        url:       Optional URL string for phishing analysis
        payload_hash: Optional SHA-256 for malware signature check

    Returns:
        Normalized detection event:
        {
            "event_id": str,
            "timestamp": str,
            "source_ip": str,
            "destination_ip": str,
            "protocol": str,
            "threat_detected": bool,
            "attack_type": str,
            "confidence": float,
            "severity": str,
            "detector": str,
        }
    """
    t_start = time.time()

    # Step 1: Extract 78 CICIDS2017 features
    features = extract_features_from_dict(raw_event)

    dst_port = int(raw_event.get("dst_port", 0))

    # Step 2: Run all 5 detectors in parallel using ThreadPoolExecutor
    detector_tasks = {
        "NIDS":     (nids_detector.detect, features),
        "DDoS":     (ddos_detector.detect, features),
        "Malware":  (malware_detector.detect, features, dst_port, payload_hash),
        "Phishing": (phishing_detector.detect, features, url),
        "Anomaly":  (anomaly_detector.detect, features),
    }

    results = []
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = {}
        for name, (fn, *args) in detector_tasks.items():
            futures[executor.submit(_run_detector, fn, *args)] = name

        for future in as_completed(futures):
            result = future.result()
            results.append(result)

    # Step 3: Select winning detection result
    final = _select_winning_result(results)

    # Step 4: Build normalized output event
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_ip": raw_event.get("src_ip", "0.0.0.0"),
        "destination_ip": raw_event.get("dst_ip", "0.0.0.0"),
        "src_port": int(raw_event.get("src_port", 0)),
        "dst_port": dst_port,
        "protocol": raw_event.get("protocol", "TCP"),
        "threat_detected": final["threat_detected"],
        "attack_type": final["attack_type"],
        "confidence": final["confidence"],
        "severity": final["severity"],
        "detector": final["detector"],
        "contributing_detectors": final.get("contributing_detectors", []),
        "processing_ms": round((time.time() - t_start) * 1000, 2),
        "feature_count": len(features),
    }

    return event
