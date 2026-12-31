"""
SentinelAI XDR - AI Copilot FastAPI Service
Runs on Port 8006. Provides AI assistant querying, incident explanation, and security recommendations.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from copilot_engine import AICopilotEngine

app = FastAPI(
    title="SentinelAI XDR - AI Security Copilot Engine",
    version="1.0.0",
    description="LLM-backed security assistant, query translator, and incident explainer."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

copilot = AICopilotEngine()

class QueryRequest(BaseModel):
    prompt: str = "Why was IP 192.168.1.105 blocked?"

class ExplainRequest(BaseModel):
    event_id: Optional[str] = "evt-101"
    source_ip: str = "192.168.1.105"
    destination_ip: str = "10.0.0.5"
    attack_type: str = "Brute Force"
    severity: str = "CRITICAL"
    confidence: float = 0.95

@app.get("/health")
def health():
    return {
        "service": "ai-copilot",
        "status": "healthy",
        "version": "1.0.0",
        "capabilities": ["NLP_Querying", "Incident_Explainer", "Remediation_Advisor"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/query")
def query_copilot(req: QueryRequest):
    """Process natural language security queries from dashboard assistant."""
    return copilot.answer_query(req.prompt)

@app.post("/explain")
def explain_alert(req: ExplainRequest):
    """Synthesize raw alert payload into plain English executive summary."""
    return copilot.explain_incident(req.dict())

@app.get("/recommend/{attack_type}")
def get_recommendations(attack_type: str):
    """Retrieve security hardening recommendations for an attack vector."""
    return {
        "attack_type": attack_type,
        "recommendations": copilot.get_recommendations(attack_type)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8006, reload=True)
