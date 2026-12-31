"""
SentinelAI XDR — Notification Service API (M17)
FastAPI application exposing alert management, SMTP email dispatch,
and dashboard notification broadcasting.
Port: 8011
"""

import os
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from email_alert_engine import EmailAlertEngine

app = FastAPI(
    title="SentinelAI XDR — Notification & Alert Engine",
    description="M17: Email alerting, dashboard notifications, and alert management.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

email_engine = EmailAlertEngine()

# Pre-configure from environment variables if set
_smtp_user = os.environ.get("SMTP_USER", "")
_smtp_pass = os.environ.get("SMTP_PASS", "")
_smtp_to = os.environ.get("SMTP_TO", "")
if _smtp_user and _smtp_pass and _smtp_to:
    email_engine.configure(
        host="smtp.gmail.com",
        port=587,
        username=_smtp_user,
        password=_smtp_pass,
        from_email=_smtp_user,
        to_emails=[_smtp_to]
    )

# ── Request Models ─────────────────────────────────────────────────────────

class ThreatAlertRequest(BaseModel):
    title: str
    severity: str
    attack_type: str
    source_ip: str
    risk_score: int
    mitre_id: str = "T0000"
    action_taken: str = "AUTO_RESPONSE"

class ConfigureRequest(BaseModel):
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    username: str
    password: str
    from_email: str
    to_emails: List[str]

class TestEmailRequest(BaseModel):
    to_email: str

# ── API Routes ─────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "Notification & Alert Engine", "port": 8011}


@app.post("/alerts/send")
def send_alert(request: ThreatAlertRequest):
    """
    Send an email alert for a threat event.
    Only fires for CRITICAL/HIGH severity unless forced.
    """
    if request.severity.upper() not in ("CRITICAL", "HIGH"):
        return {
            "skipped": True,
            "reason": f"Severity {request.severity} is below alerting threshold (CRITICAL/HIGH only)",
            "alert_type": "NONE"
        }

    result = email_engine.send_threat_alert(
        title=request.title,
        severity=request.severity,
        attack_type=request.attack_type,
        source_ip=request.source_ip,
        risk_score=request.risk_score,
        mitre_id=request.mitre_id,
        action_taken=request.action_taken
    )
    return result


@app.post("/alerts/send-all-severity")
def send_alert_any_severity(request: ThreatAlertRequest):
    """Send an alert regardless of severity (for testing/demo)."""
    result = email_engine.send_threat_alert(
        title=request.title,
        severity=request.severity,
        attack_type=request.attack_type,
        source_ip=request.source_ip,
        risk_score=request.risk_score,
        mitre_id=request.mitre_id,
        action_taken=request.action_taken
    )
    return result


@app.get("/alerts/log")
def get_alert_log(limit: int = 50):
    """Return the alert history log."""
    return {
        "alerts": email_engine.get_alert_log(limit),
        "total": len(email_engine.get_alert_log(999))
    }


@app.post("/alerts/configure")
def configure_smtp(config: ConfigureRequest):
    """Configure SMTP credentials at runtime. Use Gmail App Password for security."""
    email_engine.configure(
        host=config.smtp_host,
        port=config.smtp_port,
        username=config.username,
        password=config.password,
        from_email=config.from_email,
        to_emails=config.to_emails
    )
    return {
        "status": "configured",
        "smtp_host": config.smtp_host,
        "from_email": config.from_email,
        "to_emails": config.to_emails,
        "message": "SMTP credentials saved. Email alerts are now active."
    }


@app.get("/alerts/config-status")
def get_config_status():
    """Return masked SMTP configuration status."""
    return email_engine.get_config_status()


@app.post("/alerts/test-email")
def test_email(request: TestEmailRequest):
    """Send a test email alert to verify SMTP configuration is working."""
    test_engine = EmailAlertEngine()
    cfg = email_engine.get_config_status()
    if not cfg["enabled"]:
        raise HTTPException(status_code=400, detail="SMTP not configured. Use /alerts/configure first.")

    # Temporarily override recipient
    status_cfg = email_engine.config.copy()
    old_to = status_cfg.get("to_emails", [])
    email_engine.config["to_emails"] = [request.to_email]

    result = email_engine.send_threat_alert(
        title="🧪 SentinelAI XDR — Test Alert Email",
        severity="CRITICAL",
        attack_type="Test Injection",
        source_ip="192.168.1.1",
        risk_score=88,
        mitre_id="T1059",
        action_taken="AUTO_RESPONSE"
    )

    email_engine.config["to_emails"] = old_to
    return result


@app.get("/alerts/stats")
def get_alert_stats():
    """Return alerting statistics."""
    cfg = email_engine.get_config_status()
    log = email_engine.get_alert_log(999)
    severity_counts = {}
    for a in log:
        s = a.get("severity", "UNKNOWN")
        severity_counts[s] = severity_counts.get(s, 0) + 1

    return {
        "total_alerts": len(log),
        "sent": cfg["total_alerts_sent"],
        "failed": cfg["total_alerts_failed"],
        "skipped": sum(1 for a in log if a["sent_status"] == "SKIPPED"),
        "by_severity": severity_counts,
        "smtp_enabled": cfg["enabled"]
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8011, reload=True)
