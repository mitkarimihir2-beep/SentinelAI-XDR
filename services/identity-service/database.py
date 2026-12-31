import os
from datetime import datetime, timedelta
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from config import DATABASE_URL
from models import Base, UserModel, IncidentModel, PlaybookExecutionModel, AuditLogModel
from auth import hash_password

# Ensure directory for sqlite exists
if DATABASE_URL.startswith("sqlite"):
    db_path = DATABASE_URL.replace("sqlite:///", "")
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)

engine = create_engine(
    DATABASE_URL, 
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    """Initialize tables and seed default users and demo incidents."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # Seed Default Users
        if db.query(UserModel).count() == 0:
            users = [
                UserModel(
                    username="admin",
                    email="admin@sentinel.ai",
                    password_hash=hash_password("Admin123!"),
                    role="ADMIN"
                ),
                UserModel(
                    username="analyst",
                    email="analyst@sentinel.ai",
                    password_hash=hash_password("Analyst123!"),
                    role="ANALYST"
                ),
                UserModel(
                    username="auditor",
                    email="auditor@sentinel.ai",
                    password_hash=hash_password("Auditor123!"),
                    role="AUDITOR"
                ),
            ]
            db.add_all(users)
            db.commit()
            print("[INFO] Seeded default users: admin, analyst, auditor")

        # Seed Demo Incidents for Dashboard Shell
        if db.query(IncidentModel).count() == 0:
            demo_incidents = [
                IncidentModel(
                    title="Brute Force Attack Detected on Auth Endpoint",
                    attack_type="Brute Force",
                    source_ip="192.168.1.105",
                    destination_ip="10.0.0.1",
                    severity="CRITICAL",
                    confidence_score=0.96,
                    risk_score=88,
                    mitre_technique_id="T1110",
                    status="AUTO_RESPONDED",
                    created_at=datetime.utcnow() - timedelta(minutes=15)
                ),
                IncidentModel(
                    title="Volumetric SYN Flood DDoS Pattern Detected",
                    attack_type="DDoS",
                    source_ip="45.33.32.156",
                    destination_ip="10.0.0.5",
                    severity="HIGH",
                    confidence_score=0.91,
                    risk_score=78,
                    mitre_technique_id="T1498",
                    status="RECOMMENDED",
                    created_at=datetime.utcnow() - timedelta(minutes=45)
                ),
                IncidentModel(
                    title="Suspicious Executable Execution in Temp Directory",
                    attack_type="Malware",
                    source_ip="10.0.0.12",
                    destination_ip="10.0.0.12",
                    severity="CRITICAL",
                    confidence_score=0.98,
                    risk_score=92,
                    mitre_technique_id="T1059",
                    status="AUTO_RESPONDED",
                    created_at=datetime.utcnow() - timedelta(hours=2)
                ),
                IncidentModel(
                    title="Phishing URL Link Clicked by Internal User",
                    attack_type="Phishing",
                    source_ip="10.0.0.44",
                    destination_ip="185.220.101.5",
                    severity="MEDIUM",
                    confidence_score=0.82,
                    risk_score=55,
                    mitre_technique_id="T1566",
                    status="OPEN",
                    created_at=datetime.utcnow() - timedelta(hours=5)
                )
            ]
            db.add_all(demo_incidents)
            db.commit()

            # Seed Audit Logs
            db.add_all([
                AuditLogModel(
                    username="system",
                    action="SYSTEM_INIT",
                    ip_address="127.0.0.1",
                    details={"event": "Database initialized & demo telemetry seeded"}
                ),
                AuditLogModel(
                    username="admin",
                    action="USER_LOGIN",
                    ip_address="192.168.1.10",
                    details={"role": "ADMIN"}
                )
            ])
            db.commit()
            print("[INFO] Seeded demo incidents and audit logs")
    finally:
        db.close()

if __name__ == "__main__":
    init_db()
