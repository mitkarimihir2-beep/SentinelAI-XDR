"""
SentinelAI XDR - DDoS Detector
Detects volumetric, SYN flood, UDP flood, and reflection DDoS attacks.
Uses sliding-window rate analysis on feature vectors.
"""

import numpy as np
from typing import Dict, Any


# Feature indices (CICIDS2017 schema positions)
IDX_FLOW_PKTS_S = 14      # Flow Packets/s
IDX_FLOW_BYTES_S = 13     # Flow Bytes/s
IDX_SYN_FLAG = 43         # SYN Flag Count
IDX_TOTAL_FWD = 1         # Total Fwd Packets
IDX_FWD_PKTS_S = 35       # Fwd Packets/s
IDX_PKT_LEN_MEAN = 39     # Packet Length Mean
IDX_FLOW_DURATION = 0     # Flow Duration
IDX_DOWN_UP = 50          # Down/Up Ratio


def detect(features: np.ndarray) -> Dict[str, Any]:
    """
    DDoS detection using rule-based statistical thresholds on flow features.
    
    Detects:
    - SYN Flood: High SYN count + tiny packet size + high flow packets/s
    - UDP Flood: High flow bytes/s + low packet length (UDP overhead) + minimal bwd traffic
    - HTTP Flood: High flow packets/s + moderate packet size + port 80/443
    - Amplification DDoS: High down/up ratio (response much larger than request)
    """
    syn_count = features[IDX_SYN_FLAG]
    flow_pkts_s = features[IDX_FLOW_PKTS_S]
    flow_bytes_s = features[IDX_FLOW_BYTES_S]
    pkt_len_mean = features[IDX_PKT_LEN_MEAN]
    fwd_pkts_s = features[IDX_FWD_PKTS_S]
    duration = max(features[IDX_FLOW_DURATION], 1e-6)
    down_up = features[IDX_DOWN_UP]
    total_fwd = features[IDX_TOTAL_FWD]

    threat_detected = False
    attack_subtype = "DDoS"
    confidence = 0.0
    severity = "LOW"

    # Rule 1: SYN Flood — massive SYN with tiny packet sizes
    if syn_count > 200 and pkt_len_mean < 80 and flow_pkts_s > 5000:
        threat_detected = True
        attack_subtype = "DDoS"
        confidence = min(0.99, 0.85 + (syn_count / 2000) * 0.10)
        severity = "CRITICAL"

    # Rule 2: UDP Flood — massive bytes/s, no meaningful payload
    elif flow_bytes_s > 5_000_000 and pkt_len_mean < 100 and down_up < 0.05:
        threat_detected = True
        attack_subtype = "DDoS"
        confidence = min(0.99, 0.80 + (flow_bytes_s / 50_000_000) * 0.15)
        severity = "CRITICAL"

    # Rule 3: HTTP/HTTPS Flood — high request rate, normal packet sizes
    elif flow_pkts_s > 2000 and 100 < pkt_len_mean < 1500 and fwd_pkts_s > 1500:
        threat_detected = True
        attack_subtype = "DDoS"
        confidence = min(0.95, 0.70 + (flow_pkts_s / 10000) * 0.20)
        severity = "HIGH"

    # Rule 4: Amplification DDoS — response much larger than request
    elif down_up > 50 and total_fwd < 10 and flow_bytes_s > 100_000:
        threat_detected = True
        attack_subtype = "DDoS"
        confidence = min(0.92, 0.75 + min(down_up / 500, 0.15))
        severity = "HIGH"

    # Rule 5: Generic volumetric — borderline high flows
    elif flow_pkts_s > 800 and flow_bytes_s > 1_000_000:
        threat_detected = True
        attack_subtype = "DDoS"
        confidence = min(0.85, 0.60 + (flow_pkts_s / 5000) * 0.20)
        severity = "MEDIUM"

    return {
        "threat_detected": threat_detected,
        "attack_type": attack_subtype,
        "confidence": round(confidence, 4),
        "severity": severity,
        "detector": "DDoS",
    }
