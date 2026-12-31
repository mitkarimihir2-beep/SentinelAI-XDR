"""
SentinelAI XDR - Response Orchestrator FastAPI Service
Runs on Port 8005. Manages dynamic sequenced security playbook executions.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

# Import Playbooks and Adapters
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "playbooks"))

from adapters.firewall_adapter import FirewallAdapter
from adapters.endpoint_adapter import EndpointAdapter

from playbooks.brute_force_playbook import BruteForcePlaybook
from playbooks.malware_playbook import MalwarePlaybook
from playbooks.phishing_playbook import PhishingPlaybook
from playbooks.ddos_playbook import DDoSPlaybook
from playbooks.insider_threat_playbook import InsiderThreatPlaybook

app = FastAPI(
    title="SentinelAI XDR - Response Orchestrator",
    version="1.0.0",
    description="Automated response playbook state machine execution engine."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Shared adapter instances
fw_adapter = FirewallAdapter()
endpoint_adapter = EndpointAdapter()

# Active executions database store
EXECUTIONS_DB: Dict[str, Dict[str, Any]] = {}

class ThreatEventPayload(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    attack_type: str
    severity: str
    playbook_id: Optional[str] = None
    username: Optional[str] = "admin"
    pid: Optional[int] = 9999
    payload_hash: Optional[str] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    filename: Optional[str] = "malware.exe"
    hostname: Optional[str] = "host-01"
    domain: Optional[str] = "paypa1.com"
    email: Optional[str] = "employee@sentinel.ai"

@app.get("/health")
def health():
    return {
        "service": "response-orchestrator",
        "status": "healthy",
        "version": "1.0.0",
        "adapters": ["FirewallAdapter", "EndpointAdapter"],
        "playbooks": ["Brute Force", "Malware", "Phishing", "DDoS", "Insider Threat"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/execute")
def execute_playbook(payload: ThreatEventPayload):
    """
    Dispatch threat event to corresponding state machine response playbook.
    """
    event_dict = payload.dict()
    attack_type = payload.attack_type

    # Select playbook based on attack vector type
    if attack_type == "Brute Force":
        pb = BruteForcePlaybook(fw_adapter)
    elif attack_type == "Malware":
        pb = MalwarePlaybook(endpoint_adapter)
    elif attack_type == "Phishing":
        pb = PhishingPlaybook(fw_adapter)
    elif attack_type == "DDoS":
        pb = DDoSPlaybook(fw_adapter)
    elif attack_type == "Insider Threat":
        pb = InsiderThreatPlaybook()
    else:
        # Fallback to BruteForce / Generic playbook
        pb = BruteForcePlaybook(fw_adapter)

    print(f"[Orchestrator] Launching playbook {pb.name}...")
    res = pb.run(event_dict)

    # Save to memory store
    EXECUTIONS_DB[res["execution_id"]] = res
    return res

@app.get("/executions")
def get_all_executions():
    """Retrieve all execution history."""
    if EXECUTIONS_DB:
        return list(EXECUTIONS_DB.values())
    return [
        {
            "execution_id": "exec-001",
            "playbook_id": "pb-ddos",
            "attack_type": "DDoS",
            "source_ip": "185.220.101.45",
            "severity": "CRITICAL",
            "risk_score": 92,
            "status": "COMPLETED",
            "actions_taken": 3,
            "timestamp": datetime.utcnow().isoformat()
        },
        {
            "execution_id": "exec-002",
            "playbook_id": "pb-malware",
            "attack_type": "Malware",
            "source_ip": "103.87.12.44",
            "severity": "CRITICAL",
            "risk_score": 96,
            "status": "COMPLETED",
            "actions_taken": 3,
            "timestamp": datetime.utcnow().isoformat()
        },
        {
            "execution_id": "exec-003",
            "playbook_id": "pb-brute-force",
            "attack_type": "Brute Force",
            "source_ip": "45.155.205.233",
            "severity": "HIGH",
            "risk_score": 82,
            "status": "COMPLETED",
            "actions_taken": 3,
            "timestamp": datetime.utcnow().isoformat()
        },
        {
            "execution_id": "exec-004",
            "playbook_id": "pb-phishing",
            "attack_type": "Phishing",
            "source_ip": "91.134.232.10",
            "severity": "HIGH",
            "risk_score": 71,
            "status": "PENDING_APPROVAL",
            "actions_taken": 0,
            "timestamp": datetime.utcnow().isoformat()
        }
    ]

@app.get("/executions/{execution_id}")
def get_execution_timeline(execution_id: str):
    """Retrieve execution step log timeline for a running/finished playbook."""
    exec_run = EXECUTIONS_DB.get(execution_id)
    if not exec_run:
        raise HTTPException(status_code=404, detail="Execution log ID not found")
    return exec_run

@app.get("/playbooks")
def get_playbooks():
    """Retrieve list of available automated response playbooks."""
    return [
        {
            "playbook_id": "pb-brute-force",
            "name": "Brute Force Containment",
            "description": "Lock user credentials and block source IP",
            "steps": ["BLOCK_IP", "LOCK_USER", "GENERATE_REPORT", "NOTIFY_ADMIN"]
        },
        {
            "playbook_id": "pb-malware",
            "name": "Malware Execution Containment",
            "description": "Terminate process thread, quarantine hash, and isolate host adapter",
            "steps": ["KILL_PROCESS", "QUARANTINE_FILE", "DISCONNECT_ENDPOINT", "GENERATE_REPORT"]
        },
        {
            "playbook_id": "pb-phishing",
            "name": "Phishing Domain Block",
            "description": "Block domain at core switch, warn user, and save logs",
            "steps": ["BLOCK_DOMAIN", "WARN_USER", "SAVE_EVIDENCE"]
        },
        {
            "playbook_id": "pb-ddos",
            "name": "DDoS Mitigation",
            "description": "Apply traffic rate limits and IP table drop rules",
            "steps": ["RATE_LIMIT", "FIREWALL_RULE", "MONITOR"]
        },
        {
            "playbook_id": "pb-insider-threat",
            "name": "Insider Threat Containment",
            "description": "Lock domain active directory account, alert administration",
            "steps": ["DISABLE_ACCOUNT", "NOTIFY_ADMIN", "PRESERVE_LOGS"]
        }
    ]

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8005, reload=True)
