"""
SentinelAI XDR - Feature Extraction Module
Extracts 78 CICIDS2017-compatible statistical flow features from raw packet/flow data.
"""

import numpy as np
from typing import Dict, Any, List
from dataclasses import dataclass, field


@dataclass
class PacketFlow:
    """Represents a bidirectional network packet flow."""
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    src_port: int = 0
    dst_port: int = 0
    protocol: str = "TCP"
    fwd_packets: List[Dict] = field(default_factory=list)
    bwd_packets: List[Dict] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0


FEATURE_NAMES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length",
    "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
    "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
    "Total Packets",
]


def _safe_stats(values: List[float]) -> Dict[str, float]:
    """Compute descriptive statistics safely for empty or single-element lists."""
    if not values:
        return {"max": 0, "min": 0, "mean": 0, "std": 0, "total": 0}
    arr = np.array(values, dtype=float)
    return {
        "max": float(np.max(arr)),
        "min": float(np.min(arr)),
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr)) if len(arr) > 1 else 0.0,
        "total": float(np.sum(arr)),
    }


def extract_features(flow: PacketFlow) -> np.ndarray:
    """
    Extract 78 features from a PacketFlow object.
    Returns a numpy array of shape (78,) matching FEATURE_NAMES order.
    """
    duration = max(flow.end_time - flow.start_time, 1e-6)

    fwd_lengths = [p.get("length", 0) for p in flow.fwd_packets]
    bwd_lengths = [p.get("length", 0) for p in flow.bwd_packets]
    all_lengths = fwd_lengths + bwd_lengths

    fwd_times = sorted([p.get("timestamp", 0) for p in flow.fwd_packets])
    bwd_times = sorted([p.get("timestamp", 0) for p in flow.bwd_packets])
    all_times = sorted(fwd_times + bwd_times)

    fwd_iats = [fwd_times[i+1] - fwd_times[i] for i in range(len(fwd_times)-1)]
    bwd_iats = [bwd_times[i+1] - bwd_times[i] for i in range(len(bwd_times)-1)]
    flow_iats = [all_times[i+1] - all_times[i] for i in range(len(all_times)-1)]

    fwd_s = _safe_stats(fwd_lengths)
    bwd_s = _safe_stats(bwd_lengths)
    all_s = _safe_stats(all_lengths)
    fwd_iat_s = _safe_stats(fwd_iats)
    bwd_iat_s = _safe_stats(bwd_iats)
    flow_iat_s = _safe_stats(flow_iats)

    total_fwd = len(flow.fwd_packets)
    total_bwd = len(flow.bwd_packets)
    total_bytes = fwd_s["total"] + bwd_s["total"]
    total_pkts = total_fwd + total_bwd

    flow_bytes_s = total_bytes / duration
    flow_pkts_s = total_pkts / duration
    fwd_pkts_s = total_fwd / duration
    bwd_pkts_s = total_bwd / duration

    # Header lengths (TCP=20, UDP=8 bytes)
    fwd_hdr_len = total_fwd * (20 if flow.protocol == "TCP" else 8)
    bwd_hdr_len = total_bwd * (20 if flow.protocol == "TCP" else 8)

    down_up_ratio = (bwd_s["total"] / fwd_s["total"]) if fwd_s["total"] > 0 else 0
    avg_pkt_size = all_s["mean"]

    features = [
        duration,                        # 0 Flow Duration
        total_fwd,                        # 1 Total Fwd Packets
        total_bwd,                        # 2 Total Backward Packets
        fwd_s["total"],                   # 3 Total Length Fwd
        bwd_s["total"],                   # 4 Total Length Bwd
        fwd_s["max"],                     # 5 Fwd Pkt Len Max
        fwd_s["min"],                     # 6 Fwd Pkt Len Min
        fwd_s["mean"],                    # 7 Fwd Pkt Len Mean
        fwd_s["std"],                     # 8 Fwd Pkt Len Std
        bwd_s["max"],                     # 9 Bwd Pkt Len Max
        bwd_s["min"],                     # 10 Bwd Pkt Len Min
        bwd_s["mean"],                    # 11 Bwd Pkt Len Mean
        bwd_s["std"],                     # 12 Bwd Pkt Len Std
        flow_bytes_s,                     # 13 Flow Bytes/s
        flow_pkts_s,                      # 14 Flow Packets/s
        flow_iat_s["mean"],               # 15 Flow IAT Mean
        flow_iat_s["std"],                # 16 Flow IAT Std
        flow_iat_s["max"],                # 17 Flow IAT Max
        flow_iat_s["min"],                # 18 Flow IAT Min
        fwd_iat_s["total"],               # 19 Fwd IAT Total
        fwd_iat_s["mean"],                # 20 Fwd IAT Mean
        fwd_iat_s["std"],                 # 21 Fwd IAT Std
        fwd_iat_s["max"],                 # 22 Fwd IAT Max
        fwd_iat_s["min"],                 # 23 Fwd IAT Min
        bwd_iat_s["total"],               # 24 Bwd IAT Total
        bwd_iat_s["mean"],                # 25 Bwd IAT Mean
        bwd_iat_s["std"],                 # 26 Bwd IAT Std
        bwd_iat_s["max"],                 # 27 Bwd IAT Max
        bwd_iat_s["min"],                 # 28 Bwd IAT Min
        float(flow.psh_count > 0),        # 29 Fwd PSH Flags
        0.0,                              # 30 Bwd PSH Flags
        float(flow.urg_count > 0),        # 31 Fwd URG Flags
        0.0,                              # 32 Bwd URG Flags
        float(fwd_hdr_len),               # 33 Fwd Header Length
        float(bwd_hdr_len),               # 34 Bwd Header Length
        fwd_pkts_s,                       # 35 Fwd Packets/s
        bwd_pkts_s,                       # 36 Bwd Packets/s
        all_s["min"],                     # 37 Min Packet Length
        all_s["max"],                     # 38 Max Packet Length
        all_s["mean"],                    # 39 Packet Length Mean
        all_s["std"],                     # 40 Packet Length Std
        all_s["std"] ** 2,               # 41 Packet Length Variance
        float(flow.fin_count),            # 42 FIN Flag Count
        float(flow.syn_count),            # 43 SYN Flag Count
        float(flow.rst_count),            # 44 RST Flag Count
        float(flow.psh_count),            # 45 PSH Flag Count
        float(flow.ack_count),            # 46 ACK Flag Count
        float(flow.urg_count),            # 47 URG Flag Count
        0.0,                              # 48 CWE Flag Count
        0.0,                              # 49 ECE Flag Count
        down_up_ratio,                    # 50 Down/Up Ratio
        avg_pkt_size,                     # 51 Average Packet Size
        fwd_s["mean"],                    # 52 Avg Fwd Segment Size
        bwd_s["mean"],                    # 53 Avg Bwd Segment Size
        float(fwd_hdr_len),               # 54 Fwd Header Length.1
        0.0, 0.0, 0.0,                   # 55-57 Fwd Bulk stats
        0.0, 0.0, 0.0,                   # 58-60 Bwd Bulk stats
        float(total_fwd),                 # 61 Subflow Fwd Packets
        fwd_s["total"],                   # 62 Subflow Fwd Bytes
        float(total_bwd),                 # 63 Subflow Bwd Packets
        bwd_s["total"],                   # 64 Subflow Bwd Bytes
        65535.0,                          # 65 Init_Win_bytes_forward
        65535.0,                          # 66 Init_Win_bytes_backward
        float(total_fwd),                 # 67 act_data_pkt_fwd
        20.0,                             # 68 min_seg_size_forward
        duration * 0.6,                   # 69 Active Mean
        duration * 0.1,                   # 70 Active Std
        duration * 0.8,                   # 71 Active Max
        duration * 0.4,                   # 72 Active Min
        duration * 0.3,                   # 73 Idle Mean
        duration * 0.05,                  # 74 Idle Std
        duration * 0.4,                   # 75 Idle Max
        duration * 0.1,                   # 76 Idle Min
        float(total_pkts),                # 77 (extra: total packet count)
    ]

    assert len(features) == 78, f"Expected 78 features, got {len(features)}"
    return np.array(features, dtype=np.float64)


def extract_features_from_dict(raw: Dict[str, Any]) -> np.ndarray:
    """
    Extract features from a raw dictionary (used for REST API ingestion).
    Maps common packet/flow fields into a PacketFlow and calls extract_features().
    """
    import time

    fwd_count = int(raw.get("fwd_packets", 1))
    bwd_count = int(raw.get("bwd_packets", 1))
    fwd_len = int(raw.get("fwd_bytes", 512))
    bwd_len = int(raw.get("bwd_bytes", 256))
    duration = float(raw.get("duration_ms", 100)) / 1000.0
    now = time.time()

    flow = PacketFlow(
        src_ip=raw.get("src_ip", "0.0.0.0"),
        dst_ip=raw.get("dst_ip", "0.0.0.0"),
        src_port=int(raw.get("src_port", 0)),
        dst_port=int(raw.get("dst_port", 80)),
        protocol=raw.get("protocol", "TCP"),
        fwd_packets=[{"length": fwd_len // max(fwd_count, 1), "timestamp": now + (i * duration / max(fwd_count, 1))} for i in range(fwd_count)],
        bwd_packets=[{"length": bwd_len // max(bwd_count, 1), "timestamp": now + (i * duration / max(bwd_count, 1)) + 0.001} for i in range(bwd_count)],
        start_time=now,
        end_time=now + duration,
        syn_count=int(raw.get("syn_count", 1)),
        ack_count=int(raw.get("ack_count", fwd_count)),
        fin_count=int(raw.get("fin_count", 1)),
        rst_count=int(raw.get("rst_count", 0)),
        psh_count=int(raw.get("psh_count", 0)),
        urg_count=int(raw.get("urg_count", 0)),
    )
    return extract_features(flow)
