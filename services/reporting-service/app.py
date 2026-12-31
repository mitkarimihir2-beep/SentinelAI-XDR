"""
SentinelAI XDR - Reports, Audit & Compliance FastAPI Service
Runs on Port 8009. Exposes endpoints for report generation, CSV exporting, compliance, and audit logs.
"""

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

from report_generator import ReportGenerator
from audit_logger import AuditLogger

app = FastAPI(
    title="SentinelAI XDR - Reports, Audit & Compliance Engine",
    version="1.0.0",
    description="CSV/PDF report generator, SLA compliance exporter, and immutable audit trail logger."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

reporter = ReportGenerator()
audit = AuditLogger()

class ReportRequest(BaseModel):
    incidents: Optional[List[Dict[str, Any]]] = []

class AuditRecordRequest(BaseModel):
    actor: str = "admin@sentinel.ai"
    action: str = "CONFIG_UPDATE"
    target: str = "Firewall Rule Table"
    ip_address: Optional[str] = "10.0.0.12"

@app.get("/health")
def health():
    return {
        "service": "reporting-service",
        "status": "healthy",
        "version": "1.0.0",
        "capabilities": ["Executive_Reports", "CSV_Export", "SLA_Compliance", "Audit_Trail"],
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/generate-report")
def generate_report(req: ReportRequest):
    """Generate Executive Incident Summary and SLA Report."""
    return reporter.generate_executive_report(req.incidents or [])

@app.post("/export-csv")
def export_csv(req: ReportRequest):
    """Export incident telemetry to downloadable CSV format."""
    csv_data = reporter.generate_csv_export(req.incidents or [])
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelai_incident_export.csv"}
    )

@app.get("/compliance")
def get_compliance():
    """Retrieve ISO 27001, SOC 2, and NIST CSF compliance coverage metrics."""
    return reporter.get_compliance_summary()

@app.get("/audit-logs")
@app.get("/audit-trail")
def get_audit_logs(limit: int = 50):
    """Retrieve immutable audit trail ledger entries."""
    return audit.get_audit_trail(limit)

@app.post("/audit-logs")
def record_audit(req: AuditRecordRequest):
    """Record a new action entry in the security audit ledger."""
    return audit.log_action(req.actor, req.action, req.target, req.ip_address or "127.0.0.1")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8009, reload=True)
