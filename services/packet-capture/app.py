"""
SentinelAI XDR — Packet Capture Service API (M7)
FastAPI application exposing packet capture controls and forwarding to Detection Engine.
Port: 8010
"""

import json
import random
import urllib.request
from datetime import datetime
from fastapi import FastAPI, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from packet_capture import PacketCapture

app = FastAPI(
    title="SentinelAI XDR — Packet Capture Engine",
    description="M7: Live and simulated network packet capture & feature extraction service.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

DETECTION_ENGINE_URL = "http://localhost:8002"
capture_engine = PacketCapture(use_simulation=True)

# In-memory buffer of recent packets for the frontend packet viewer
recent_packets = []
MAX_BUFFER = 200


def forward_to_detection(packet_features: dict):
    """Forward extracted features to Detection Engine for classification."""
    try:
        data = json.dumps(packet_features).encode("utf-8")
        req = urllib.request.Request(
            f"{DETECTION_ENGINE_URL}/detect",
            data=data,
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def run_capture_cycle(count: int = 5, attack_bias: float = 0.3, forward: bool = True):
    """Capture a burst of packets and optionally forward to Detection Engine."""
    global recent_packets
    packets = capture_engine.capture_burst(count=count, attack_bias=attack_bias)
    results = []
    for pkt in packets:
        recent_packets.insert(0, pkt)
        features = capture_engine.extract_features(pkt)
        detection_result = None
        if forward:
            detection_result = forward_to_detection(features)
        results.append({
            "packet": pkt,
            "features": features,
            "detection": detection_result
        })
    recent_packets = recent_packets[:MAX_BUFFER]
    return results


# ── API Routes ───────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "Packet Capture Engine", "port": 8010}


@app.get("/interfaces")
def list_interfaces():
    """List available network interfaces for capture."""
    try:
        import scapy.all as scapy
        ifaces = list(scapy.get_if_list())
        return {"interfaces": ifaces, "count": len(ifaces), "mode": "LIVE"}
    except Exception:
        return {
            "interfaces": ["sim0 (Simulated)", "lo (Loopback)"],
            "count": 2,
            "mode": "SIMULATION"
        }


@app.post("/capture")
def capture_packets(count: int = 10, attack_bias: float = 0.3, forward_to_detection: bool = True):
    """
    Capture a burst of 'count' packets.
    attack_bias: 0.0 = all benign, 1.0 = all attacks. Default 0.3 (30% attack traffic).
    """
    results = run_capture_cycle(count=count, attack_bias=attack_bias, forward=forward_to_detection)
    return {
        "captured": len(results),
        "mode": "SIMULATED",
        "forwarded_to_detection": forward_to_detection,
        "timestamp": datetime.utcnow().isoformat(),
        "packets": results
    }


@app.get("/packets/live")
def get_live_packets(limit: int = 50):
    """Return the most recent captured packets from the rolling buffer."""
    return {
        "total_buffered": len(recent_packets),
        "returned": min(limit, len(recent_packets)),
        "packets": recent_packets[:limit]
    }


@app.get("/packets/stats")
def get_packet_stats():
    """Return traffic statistics from the current buffer."""
    if not recent_packets:
        return {"total": 0, "attack_packets": 0, "benign_packets": 0, "protocols": {}}

    attack_count = sum(1 for p in recent_packets if p.get("attack_hint"))
    benign_count = len(recent_packets) - attack_count
    protocols = {}
    for p in recent_packets:
        proto = p.get("protocol", "UNKNOWN")
        protocols[proto] = protocols.get(proto, 0) + 1

    return {
        "total": len(recent_packets),
        "attack_packets": attack_count,
        "benign_packets": benign_count,
        "attack_ratio": round(attack_count / len(recent_packets), 3),
        "protocols": protocols,
        "top_src_ips": _top_ips("src_ip"),
        "top_dst_ports": _top_ports()
    }


def _top_ips(field: str, n: int = 5) -> dict:
    counts = {}
    for p in recent_packets:
        ip = p.get(field, "unknown")
        counts[ip] = counts.get(ip, 0) + 1
    return dict(sorted(counts.items(), key=lambda x: -x[1])[:n])


def _top_ports(n: int = 5) -> dict:
    counts = {}
    for p in recent_packets:
        port = p.get("dst_port", 0)
        counts[str(port)] = counts.get(str(port), 0) + 1
    return dict(sorted(counts.items(), key=lambda x: -x[1])[:n])


@app.post("/simulate/attack")
def simulate_attack_traffic(attack_type: str = "DDoS", count: int = 20):
    """Simulate a specific attack traffic pattern and forward to detection."""
    bias_map = {"DDoS": 0.95, "Brute Force": 0.9, "Port Scan": 0.85, "Malware": 0.9, "Phishing": 0.7}
    bias = bias_map.get(attack_type, 0.8)
    results = run_capture_cycle(count=count, attack_bias=bias, forward=True)
    return {
        "attack_type": attack_type,
        "packets_injected": len(results),
        "results": results
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8010, reload=True)
