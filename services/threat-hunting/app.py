"""
SentinelAI XDR - Threat Hunting & Analytics FastAPI Service
Runs on Port 8007. Exposes endpoints for log searching, IoC sweeps, analytics, and model retraining.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from hunting_engine import ThreatHuntingEngine
from retraining_service import ModelRetrainingService

app = FastAPI(
    title="SentinelAI XDR - Threat Hunting & Analytics Engine",
    version="1.0.0",
    description="Proactive IoC sweeps, time-series telemetry searching, and ML model retraining."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

hunter = ThreatHuntingEngine()
retrainer = ModelRetrainingService()

class QueryRequest(BaseModel):
    source_ip: Optional[str] = None
    attack_type: Optional[str] = None
    severity: Optional[str] = None
    limit: Optional[int] = 20

class SweepRequest(BaseModel):
    indicator: str = "192.168.1.105"

class RetrainRequest(BaseModel):
    sample_count: Optional[int] = 150

@app.get("/health")
def health():
    return {
        "service": "threat-hunting",
        "status": "healthy",
        "version": "1.0.0",
        "capabilities": ["Telemetry_Query", "IoC_Sweep", "Analytics", "Model_Retraining"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/query")
def query_logs(req: QueryRequest):
    """Execute historical query across telemetry database."""
    return hunter.query_telemetry(
        source_ip=req.source_ip,
        attack_type=req.attack_type,
        severity=req.severity,
        limit=req.limit or 20
    )

@app.post("/sweep")
def sweep_ioc(req: SweepRequest):
    """Perform proactive IoC sweep across past log telemetry."""
    return hunter.sweep_ioc(req.indicator)

@app.get("/analytics")
def get_analytics():
    """Retrieve high-level threat trends and analytics overview."""
    return hunter.get_analytics()

@app.get("/telemetry")
def get_telemetry(attack_type: Optional[str] = None, limit: Optional[int] = 20):
    """Retrieve historical telemetry logs with optional filter."""
    events = hunter.query_telemetry(attack_type=attack_type, limit=limit or 20)
    return {"telemetry": events}

@app.post("/retrain")
def trigger_retraining(req: RetrainRequest):
    """Trigger ML detection model retraining routine."""
    return retrainer.trigger_retraining(req.sample_count or 150)

@app.get("/model-status")
def model_status():
    """Retrieve current ML model status and accuracy metrics."""
    return retrainer.get_model_status()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8007, reload=True)
