"""
SentinelAI XDR - Detection Engine FastAPI Service
Runs on Port 8002. Provides REST endpoints for packet flow ingestion,
feature inspection, and detection results.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from pipeline import run_pipeline
from event_emitter import emit_event, get_recent_events, get_queue_size
from feature_extractor import extract_features_from_dict, FEATURE_NAMES

app = FastAPI(
    title="SentinelAI XDR - Detection Engine",
    version="1.0.0",
    description="Multi-vector AI/ML detection engine: NIDS, Malware, Phishing, DDoS, Anomaly.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---- Request Models ----

class FlowEvent(BaseModel):
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    src_port: int = 0
    dst_port: int = 80
    protocol: str = "TCP"
    fwd_packets: int = 10
    bwd_packets: int = 8
    fwd_bytes: int = 5120
    bwd_bytes: int = 3072
    duration_ms: float = 100.0
    syn_count: int = 1
    ack_count: int = 10
    fin_count: int = 1
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    url: Optional[str] = None
    payload_hash: Optional[str] = None


class SimulatedAttack(BaseModel):
    attack_type: str = "DDoS"  # DDoS | Brute Force | Port Scan | Malware | Phishing | Anomaly


# ---- Synthetic attack profiles ----

ATTACK_PROFILES: Dict[str, Dict[str, Any]] = {
    "DDoS": {
        "src_ip": "45.33.32.156", "dst_ip": "10.0.0.5",
        "src_port": 54321, "dst_port": 80, "protocol": "TCP",
        "fwd_packets": 5000, "bwd_packets": 200,
        "fwd_bytes": 300000, "bwd_bytes": 12000,
        "duration_ms": 1000.0,
        "syn_count": 4998, "ack_count": 200,
        "fin_count": 0, "rst_count": 0, "psh_count": 0, "urg_count": 0,
    },
    "Brute Force": {
        "src_ip": "192.168.1.105", "dst_ip": "10.0.0.1",
        "src_port": 45123, "dst_port": 22, "protocol": "TCP",
        "fwd_packets": 500, "bwd_packets": 400,
        "fwd_bytes": 25000, "bwd_bytes": 20000,
        "duration_ms": 30000.0,
        "syn_count": 400, "ack_count": 500, "fin_count": 2,
        "rst_count": 1, "psh_count": 0, "urg_count": 0,
    },
    "Port Scan": {
        "src_ip": "198.51.100.42", "dst_ip": "10.0.0.1",
        "src_port": 12345, "dst_port": 0, "protocol": "TCP",
        "fwd_packets": 1, "bwd_packets": 0,
        "fwd_bytes": 60, "bwd_bytes": 0,
        "duration_ms": 1.0,
        "syn_count": 1, "ack_count": 0, "fin_count": 0,
        "rst_count": 0, "psh_count": 0, "urg_count": 0,
    },
    "Malware": {
        "src_ip": "10.0.0.12", "dst_ip": "185.220.101.5",
        "src_port": 54210, "dst_port": 4444, "protocol": "TCP",
        "fwd_packets": 15, "bwd_packets": 12,
        "fwd_bytes": 1500, "bwd_bytes": 1200,
        "duration_ms": 300000.0,
        "syn_count": 1, "ack_count": 15, "fin_count": 0,
        "rst_count": 0, "psh_count": 15, "urg_count": 0,
        "payload_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "Phishing": {
        "src_ip": "10.0.0.44", "dst_ip": "185.220.101.5",
        "src_port": 62134, "dst_port": 443, "protocol": "TCP",
        "fwd_packets": 8, "bwd_packets": 6,
        "fwd_bytes": 3200, "bwd_bytes": 45000,
        "duration_ms": 5000.0,
        "syn_count": 1, "ack_count": 8, "fin_count": 1,
        "rst_count": 0, "psh_count": 6, "urg_count": 0,
        "url": "http://paypa1.com/account-verify-now?token=abc123",
    },
    "Anomaly": {
        "src_ip": "10.0.0.77", "dst_ip": "172.16.0.50",
        "src_port": 31337, "dst_port": 9001, "protocol": "TCP",
        "fwd_packets": 2000, "bwd_packets": 2000,
        "fwd_bytes": 10000000, "bwd_bytes": 10000000,
        "duration_ms": 500.0,
        "syn_count": 50, "ack_count": 2000, "fin_count": 0,
        "rst_count": 0, "psh_count": 2000, "urg_count": 50,
    },
}


# ---- API Endpoints ----

@app.get("/health")
def health():
    return {
        "service": "detection-engine",
        "status": "healthy",
        "version": "1.0.0",
        "detectors": ["NIDS", "DDoS", "Malware", "Phishing", "Anomaly"],
        "queue_size": get_queue_size(),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.post("/detect")
async def detect_flow(flow: FlowEvent, background_tasks: BackgroundTasks):
    """
    Ingest a raw packet/flow event, run all 5 detectors, and emit the result.
    
    Returns the detection event payload.
    """
    raw = flow.dict()
    event = run_pipeline(raw, url=flow.url, payload_hash=flow.payload_hash)

    # Emit in background to avoid blocking response
    background_tasks.add_task(emit_event, event)

    return event


@app.post("/simulate")
async def simulate_attack(attack: SimulatedAttack, background_tasks: BackgroundTasks):
    """
    Inject a pre-defined synthetic attack profile through the detection pipeline.
    Designed for Attack Simulation Lab & demo flow.
    """
    profile = ATTACK_PROFILES.get(attack.attack_type)
    if not profile:
        raise HTTPException(status_code=400, detail=f"Unknown attack type: {attack.attack_type}. Valid: {list(ATTACK_PROFILES.keys())}")

    url = profile.pop("url", None)
    payload_hash = profile.pop("payload_hash", None)
    event = run_pipeline(profile, url=url, payload_hash=payload_hash)
    profile["url"] = url
    profile["payload_hash"] = payload_hash

    background_tasks.add_task(emit_event, event)
    return event


@app.post("/features")
def inspect_features(flow: FlowEvent):
    """
    Extract and return the 78 CICIDS2017 features for a given flow.
    Useful for ML debugging and analyst inspection.
    """
    raw = flow.dict()
    features = extract_features_from_dict(raw)
    return {
        "feature_count": len(features),
        "features": {name: round(float(val), 6) for name, val in zip(FEATURE_NAMES, features)},
    }


@app.get("/events/recent")
def recent_events(limit: int = 20):
    """Retrieve the most recent detection events from the in-memory buffer."""
    return {
        "count": min(limit, get_queue_size()),
        "events": get_recent_events(limit),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8002, reload=True)
