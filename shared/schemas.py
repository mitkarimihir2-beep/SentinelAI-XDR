"""
SentinelAI XDR - Shared Data Schemas & Models
"""

from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from datetime import datetime

class RoleEnum(str, Enum):
    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    AUDITOR = "AUDITOR"
    OPERATOR = "OPERATOR"

class SeverityEnum(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class AttackTypeEnum(str, Enum):
    DDoS = "DDoS"
    MALWARE = "Malware"
    PHISHING = "Phishing"
    BRUTE_FORCE = "Brute Force"
    INSIDER_THREAT = "Insider Threat"
    PORT_SCAN = "Port Scan"
    SQL_INJECTION = "SQL Injection"
    ANOMALY = "Anomaly"

class IncidentStatusEnum(str, Enum):
    OPEN = "OPEN"
    RECOMMENDED = "RECOMMENDED"
    AUTO_RESPONDED = "AUTO_RESPONDED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"

# User Schemas
class UserLogin(BaseModel):
    username: str
    password: str

class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    role: RoleEnum = RoleEnum.ANALYST

class UserResponse(BaseModel):
    user_id: str
    username: str
    email: str
    role: RoleEnum
    is_active: bool
    created_at: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse

# Detection Payload Schema
class DetectionEvent(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str = "TCP"
    threat_detected: bool
    attack_type: AttackTypeEnum
    confidence: float = Field(..., ge=0.0, le=1.0)
    severity: SeverityEnum
    raw_features: Optional[Dict[str, Any]] = None

# Enriched Intelligence Schema
class EnrichedThreat(DetectionEvent):
    geo_country: Optional[str] = "United States"
    asn: Optional[str] = "AS15169 Google LLC"
    mitre_technique_id: Optional[str] = "T1110"
    mitre_technique_name: Optional[str] = "Brute Force"
    known_botnet: bool = False
    threat_score: int = 85

# Decision Schema
class ActionTypeEnum(str, Enum):
    IGNORE = "IGNORE"
    LOG = "LOG"
    ALERT = "ALERT"
    RECOMMEND_RESPONSE = "RECOMMEND_RESPONSE"
    AUTO_RESPONSE = "AUTO_RESPONSE"

class DecisionOutput(BaseModel):
    incident_id: str
    risk_score: int
    action: ActionTypeEnum
    recommended_playbook: Optional[str] = None
    timestamp: str

# Incident Schema
class IncidentResponse(BaseModel):
    incident_id: str
    title: str
    attack_type: str
    source_ip: str
    destination_ip: str
    severity: SeverityEnum
    confidence_score: float
    risk_score: int
    mitre_technique_id: str
    status: IncidentStatusEnum
    created_at: str
    resolved_at: Optional[str] = None

# Audit Log Schema
class AuditLogResponse(BaseModel):
    log_id: str
    username: str
    action: str
    ip_address: str
    details: Optional[Dict[str, Any]] = None
    timestamp: str
