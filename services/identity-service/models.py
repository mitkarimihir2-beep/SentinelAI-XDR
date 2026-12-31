import uuid
from datetime import datetime
from sqlalchemy import Column, String, Boolean, DateTime, Float, Integer, Text, ForeignKey, JSON
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()

def generate_uuid():
    return str(uuid.uuid4())

class UserModel(Base):
    __tablename__ = "users"

    user_id = Column(String, primary_key=True, default=generate_uuid)
    username = Column(String, unique=True, nullable=False)
    email = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False, default="ANALYST")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class IncidentModel(Base):
    __tablename__ = "incidents"

    incident_id = Column(String, primary_key=True, default=generate_uuid)
    title = Column(String, nullable=False)
    attack_type = Column(String, nullable=False)
    source_ip = Column(String, nullable=False)
    destination_ip = Column(String, nullable=False, default="10.0.0.1")
    severity = Column(String, nullable=False)
    confidence_score = Column(Float, nullable=False)
    risk_score = Column(Integer, nullable=False)
    mitre_technique_id = Column(String, nullable=False)
    status = Column(String, nullable=False, default="OPEN")
    created_at = Column(DateTime, default=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)

class PlaybookExecutionModel(Base):
    __tablename__ = "playbook_executions"

    exec_id = Column(String, primary_key=True, default=generate_uuid)
    incident_id = Column(String, ForeignKey("incidents.incident_id"), nullable=False)
    playbook_name = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    target_identifier = Column(String, nullable=False)
    status = Column(String, default="SUCCESS")
    details = Column(JSON, nullable=True)
    executed_at = Column(DateTime, default=datetime.utcnow)

class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    log_id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, nullable=True)
    username = Column(String, nullable=False)
    action = Column(String, nullable=False)
    ip_address = Column(String, default="127.0.0.1")
    details = Column(JSON, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

# ── M5: Missing Tables ──────────────────────────────────────────────────────

class PacketModel(Base):
    """Raw captured network packet metadata store."""
    __tablename__ = "packets"

    packet_id = Column(String, primary_key=True, default=generate_uuid)
    src_ip = Column(String, nullable=False)
    dst_ip = Column(String, nullable=False)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String, nullable=True)      # TCP / UDP / ICMP
    flags = Column(String, nullable=True)          # SYN, ACK, FIN, RST
    packet_size = Column(Integer, nullable=True)   # bytes
    flow_duration = Column(Float, nullable=True)   # seconds
    bytes_transferred = Column(Integer, nullable=True)
    frequency = Column(Float, nullable=True)       # packets/sec
    interface = Column(String, nullable=True)      # capture interface
    captured_at = Column(DateTime, default=datetime.utcnow)

class AlertModel(Base):
    """Notifications & alert records (Dashboard + Email)."""
    __tablename__ = "alerts"

    alert_id = Column(String, primary_key=True, default=generate_uuid)
    incident_id = Column(String, ForeignKey("incidents.incident_id"), nullable=True)
    alert_type = Column(String, nullable=False)    # DASHBOARD / EMAIL / TELEGRAM
    title = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String, nullable=False)
    recipient = Column(String, nullable=True)      # email address / chat_id
    sent_status = Column(String, default="PENDING") # PENDING / SENT / FAILED
    created_at = Column(DateTime, default=datetime.utcnow)
    sent_at = Column(DateTime, nullable=True)

class DeviceModel(Base):
    """Asset / Device registry."""
    __tablename__ = "devices"

    device_id = Column(String, primary_key=True, default=generate_uuid)
    ip_address = Column(String, unique=True, nullable=False)
    hostname = Column(String, nullable=True)
    device_type = Column(String, nullable=True)    # SERVER / WORKSTATION / ROUTER
    os_type = Column(String, nullable=True)
    criticality = Column(Integer, default=5)       # 1 (low) to 10 (critical)
    is_isolated = Column(Boolean, default=False)
    is_blocked = Column(Boolean, default=False)
    last_seen = Column(DateTime, default=datetime.utcnow)
    registered_at = Column(DateTime, default=datetime.utcnow)

class BlockedIPModel(Base):
    """Firewall block list maintained by Response Orchestrator."""
    __tablename__ = "blocked_ips"

    block_id = Column(String, primary_key=True, default=generate_uuid)
    ip_address = Column(String, unique=True, nullable=False)
    reason = Column(String, nullable=False)        # BRUTE_FORCE / DDOS / MALWARE
    incident_id = Column(String, ForeignKey("incidents.incident_id"), nullable=True)
    blocked_by = Column(String, default="AUTO_RESPONSE") # AUTO / analyst_username
    is_active = Column(Boolean, default=True)
    blocked_at = Column(DateTime, default=datetime.utcnow)
    unblocked_at = Column(DateTime, nullable=True)

class ResponseLogModel(Base):
    """Record of every automated or manual response action taken."""
    __tablename__ = "response_logs"

    response_id = Column(String, primary_key=True, default=generate_uuid)
    incident_id = Column(String, ForeignKey("incidents.incident_id"), nullable=True)
    action_type = Column(String, nullable=False)   # BLOCK_IP / QUARANTINE / KILL_PROCESS
    target = Column(String, nullable=False)        # IP / file path / process name
    executed_by = Column(String, default="AUTO")
    result = Column(String, default="SUCCESS")     # SUCCESS / FAILED / PARTIAL
    details = Column(JSON, nullable=True)
    executed_at = Column(DateTime, default=datetime.utcnow)

class ThreatLogModel(Base):
    """Complete raw threat event log for audit & hunting queries."""
    __tablename__ = "threat_logs"

    log_id = Column(String, primary_key=True, default=generate_uuid)
    event_id = Column(String, unique=True, nullable=False, default=generate_uuid)
    source_ip = Column(String, nullable=False)
    destination_ip = Column(String, nullable=True)
    attack_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    confidence = Column(Float, nullable=True)
    risk_score = Column(Integer, nullable=True)
    mitre_id = Column(String, nullable=True)
    action_taken = Column(String, nullable=True)
    raw_payload = Column(JSON, nullable=True)
    logged_at = Column(DateTime, default=datetime.utcnow)

class ReportModel(Base):
    """Generated executive report records."""
    __tablename__ = "reports"

    report_id = Column(String, primary_key=True, default=generate_uuid)
    report_type = Column(String, nullable=False)   # EXECUTIVE / COMPLIANCE / INCIDENT
    title = Column(String, nullable=False)
    generated_by = Column(String, default="SYSTEM")
    content = Column(JSON, nullable=True)
    file_path = Column(String, nullable=True)      # PDF path if saved
    total_incidents = Column(Integer, nullable=True)
    mttd_seconds = Column(Float, nullable=True)
    mttr_seconds = Column(Float, nullable=True)
    sla_compliance = Column(Float, nullable=True)
    generated_at = Column(DateTime, default=datetime.utcnow)
