"""
SentinelAI XDR - Simulation Engine & Attack Lab FastAPI Service
Runs on Port 8008. Exposes attack lab scenarios, injection triggers, and batch simulations.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from attack_generator import AttackGenerator
from pipeline_injector import PipelineInjector

app = FastAPI(
    title="SentinelAI XDR - Simulation Engine & Attack Lab",
    version="1.0.0",
    description="Interactive attack simulation lab and live pipeline injector."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

generator = AttackGenerator()
injector = PipelineInjector()

class InjectRequest(BaseModel):
    attack_type: str = "DDoS"

class BatchSimulateRequest(BaseModel):
    scenarios: List[str] = ["Port Scan", "Brute Force", "DDoS"]

@app.get("/health")
def health():
    return {
        "service": "simulation-engine",
        "status": "healthy",
        "version": "1.0.0",
        "capabilities": ["Attack_Lab", "Pipeline_Injection", "Multi_Stage_Killchain"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.get("/scenarios")
def get_scenarios():
    """Retrieve list of available attack simulation scenarios."""
    return generator.get_all_scenarios()

@app.post("/inject")
def inject_attack(req: InjectRequest):
    """Trigger synthetic attack injection into Detection Engine pipeline."""
    return injector.inject_scenario(req.attack_type)

@app.post("/batch-simulate")
def batch_simulate(req: BatchSimulateRequest):
    """Execute multi-stage kill chain simulation sequence."""
    return injector.run_batch_simulation(req.scenarios)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8008, reload=True)
