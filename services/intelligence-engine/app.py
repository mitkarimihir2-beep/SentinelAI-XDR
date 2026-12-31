"""
SentinelAI XDR - Intelligence Engine FastAPI Service
Runs on Port 8003. Provides REST endpoints for GeoIP, Threat Feed IOC matching,
MITRE ATT&CK mapping, and event enrichment.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from enricher import enrich_threat_event
from geoip_enricher import resolve_geoip
from threat_feeds import lookup_ioc
from mitre_mapper import map_mitre, MITRE_TAXONOMY
from correlator import get_attack_timeline

app = FastAPI(
    title="SentinelAI XDR - Intelligence Engine",
    version="1.0.0",
    description="Contextual threat intelligence: GeoIP, Threat Feeds, MITRE ATT&CK, Correlation."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class RawEventPayload(BaseModel):
    event_id: Optional[str] = "evt-dev-101"
    timestamp: Optional[str] = None
    source_ip: str = "192.168.1.105"
    destination_ip: str = "10.0.0.1"
    threat_detected: bool = True
    attack_type: str = "Brute Force"
    confidence: float = 0.95
    severity: str = "CRITICAL"
    url: Optional[str] = None
    payload_hash: Optional[str] = None

@app.get("/health")
def health():
    return {
        "service": "intelligence-engine",
        "status": "healthy",
        "version": "1.0.0",
        "capabilities": ["GeoIP", "ThreatFeeds", "MITRE_Mapper", "ThreatCorrelator"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/enrich")
def enrich_event(payload: RawEventPayload):
    """Enrich raw detection event with GeoIP, Threat Feeds, MITRE ATT&CK, and Correlation."""
    raw_dict = payload.dict()
    if not raw_dict.get("timestamp"):
        raw_dict["timestamp"] = datetime.utcnow().isoformat()
    return enrich_threat_event(raw_dict)

@app.get("/geoip/{ip}")
def get_geoip(ip: str):
    """Resolve GeoIP and ASN metadata for an IP address."""
    return resolve_geoip(ip)

@app.get("/ioc/{indicator}")
def get_ioc(indicator: str):
    """Lookup indicator in Threat Intelligence feeds."""
    return lookup_ioc(indicator)

@app.get("/mitre/{attack_type}")
def get_mitre(attack_type: str):
    """Retrieve MITRE ATT&CK technique breakdown for an attack vector."""
    return map_mitre(attack_type)

@app.get("/timeline/{ip}")
def get_timeline(ip: str):
    """Construct historical Attack Timeline for a source IP."""
    return {
        "source_ip": ip,
        "timeline": get_attack_timeline(ip)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8003, reload=True)
