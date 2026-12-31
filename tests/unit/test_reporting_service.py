"""
SentinelAI XDR — Reports, Audit & Compliance Unit Tests
Tests CSV export formatting, SLA metrics, compliance summaries, and audit trail logging.
Run with: pytest tests/unit/test_reporting_service.py -v
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.abspath("services/reporting-service"))

from report_generator import ReportGenerator
from audit_logger import AuditLogger

SAMPLE_INCIDENTS = [
    {
        "event_id": "evt-001", "timestamp": "2026-08-11T10:00:00Z",
        "source_ip": "192.168.1.105", "destination_ip": "10.0.0.5",
        "attack_type": "Brute Force", "severity": "CRITICAL",
        "confidence": 0.97, "action_taken": "AUTO_RESPONSE"
    },
    {
        "event_id": "evt-002", "timestamp": "2026-08-11T11:00:00Z",
        "source_ip": "45.33.32.156", "destination_ip": "10.0.0.1",
        "attack_type": "DDoS", "severity": "HIGH",
        "confidence": 0.93, "action_taken": "AUTO_RESPONSE"
    },
    {
        "event_id": "evt-003", "timestamp": "2026-08-11T12:00:00Z",
        "source_ip": "198.51.100.42", "destination_ip": "10.0.0.1",
        "attack_type": "Port Scan", "severity": "MEDIUM",
        "confidence": 0.80, "action_taken": "LOG"
    }
]

class TestReportGenerator:
    def setup_method(self):
        self.reporter = ReportGenerator()

    def test_executive_report_structure(self):
        report = self.reporter.generate_executive_report(SAMPLE_INCIDENTS)
        assert "metrics" in report
        assert "executive_summary" in report
        assert "mean_time_to_detect_mttd" in report["metrics"]
        assert "mean_time_to_respond_mttr" in report["metrics"]

    def test_executive_report_auto_response_count(self):
        report = self.reporter.generate_executive_report(SAMPLE_INCIDENTS)
        assert report["metrics"]["total_incidents_processed"] >= 2

    def test_csv_export_contains_headers(self):
        csv_output = self.reporter.generate_csv_export(SAMPLE_INCIDENTS)
        assert "event_id" in csv_output
        assert "attack_type" in csv_output
        assert "severity" in csv_output

    def test_csv_export_contains_incident_data(self):
        csv_output = self.reporter.generate_csv_export(SAMPLE_INCIDENTS)
        assert "192.168.1.105" in csv_output
        assert "Brute Force" in csv_output

    def test_compliance_summary_structure(self):
        compliance = self.reporter.get_compliance_summary()
        assert "frameworks" in compliance
        assert len(compliance["frameworks"]) == 3
        framework_names = [f["name"] for f in compliance["frameworks"]]
        assert any("NIST" in n for n in framework_names)
        assert any("ISO" in n for n in framework_names)

    def test_compliance_score_present(self):
        compliance = self.reporter.get_compliance_summary()
        assert "overall_compliance_score" in compliance


class TestAuditLogger:
    def setup_method(self):
        self.audit = AuditLogger()

    def test_log_action_creates_entry(self):
        entry = self.audit.log_action(
            actor="admin@sentinel.ai",
            action="FIREWALL_RULE_UPDATE",
            target="Perimeter Firewall",
            ip_address="10.0.0.12"
        )
        assert entry["actor"] == "admin@sentinel.ai"
        assert entry["action"] == "FIREWALL_RULE_UPDATE"
        assert entry["status"] == "RECORDED"

    def test_get_audit_trail_returns_entries(self):
        trail = self.audit.get_audit_trail()
        assert len(trail) > 0
        assert "audit_id" in trail[0]

    def test_audit_trail_limit(self):
        trail = self.audit.get_audit_trail(limit=2)
        assert len(trail) <= 2
