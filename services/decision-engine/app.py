"""
SentinelAI XDR - Decision Engine FastAPI Service
Runs on Port 8004. Evaluates enriched threat records and maps to action plans.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from risk_matrix import calculate_risk_and_action

app = FastAPI(
    title="SentinelAI XDR - Decision Engine",
    version="1.0.0",
    description="Risk matrix assessment and response decision engine."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class EnrichedEventPayload(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    threat_detected: bool
    attack_type: str
    confidence: float
    severity: str
    geoip: Optional[Dict[str, Any]] = None
    threat_feed: Optional[Dict[str, Any]] = None
    mitre_attack: Optional[Dict[str, Any]] = None
    correlation: Optional[Dict[str, Any]] = None

@app.get("/health")
def health():
    return {
        "service": "decision-engine",
        "status": "healthy",
        "version": "1.0.0",
        "capabilities": ["Risk_Matrix", "Action_Evaluator"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/evaluate")
def evaluate_event(payload: EnrichedEventPayload):
    """
    Evaluate enriched threat event and determine action path + recommended playbook.
    """
    event_dict = payload.dict()
    score, action, playbook = calculate_risk_and_action(event_dict)
    
    return {
        "event_id": payload.event_id,
        "risk_score": score,
        "action": action,
        "recommended_playbook": playbook,
        "timestamp": datetime.utcnow().isoformat()
    }

@app.get("/rules")
def get_rules():
    """Retrieve active risk matrix thresholds and severity multipliers."""
    return {
        "thresholds": {
            "AUTO_RESPONSE": "81 - 100",
            "RECOMMEND_RESPONSE": "61 - 80",
            "ALERT": "41 - 60",
            "LOG": "21 - 40",
            "IGNORE": "0 - 20"
        },
        "modifiers": {
            "threat_feed_match": "+10",
            "lateral_movement_suspected": "+15",
            "asset_criticality": {
                "CRITICAL": "+20",
                "HIGH": "+10",
                "MEDIUM": "0",
                "LOW": "-10"
            }
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8004, reload=True)
