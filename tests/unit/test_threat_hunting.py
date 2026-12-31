"""
SentinelAI XDR — Threat Hunting & Analytics Unit Tests
Tests telemetry queries, IoC sweeps, threat analytics, and model retraining feedback loop.
Run with: pytest tests/unit/test_threat_hunting.py -v
"""

import sys
import os
import pytest

# Add threat hunting service to path
sys.path.insert(0, os.path.abspath("services/threat-hunting"))

from hunting_engine import ThreatHuntingEngine
from retraining_service import ModelRetrainingService

class TestThreatHuntingEngine:
    def setup_method(self):
        self.hunter = ThreatHuntingEngine()

    def test_query_all_telemetry(self):
        results = self.hunter.query_telemetry(limit=10)
        assert len(results) == 10
        assert "event_id" in results[0]

    def test_query_filtered_by_ip(self):
        results = self.hunter.query_telemetry(source_ip="192.168.1.105")
        assert len(results) > 0
        assert all(r["source_ip"] == "192.168.1.105" for r in results)

    def test_query_filtered_by_attack_type(self):
        results = self.hunter.query_telemetry(attack_type="Brute Force")
        assert len(results) > 0
        assert all(r["attack_type"] == "Brute Force" for r in results)

    def test_ioc_sweep_matching_ip(self):
        res = self.hunter.sweep_ioc("192.168.1.105")
        assert res["indicator"] == "192.168.1.105"
        assert res["match_count"] > 0

    def test_ioc_sweep_matching_hash(self):
        hash_val = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        res = self.hunter.sweep_ioc(hash_val)
        assert res["match_count"] > 0

    def test_get_analytics(self):
        analytics = self.hunter.get_analytics()
        assert analytics["total_telemetry_events"] == 50
        assert "attack_distribution" in analytics
        assert "severity_distribution" in analytics

class TestModelRetrainingService:
    def setup_method(self):
        self.retrainer = ModelRetrainingService()

    def test_model_status(self):
        status = self.retrainer.get_model_status()
        assert status["accuracy"] >= 0.90
        assert "RandomForestNIDS" in status["classifiers"]

    def test_trigger_retraining(self):
        init_acc = self.retrainer.accuracy_score
        res = self.retrainer.trigger_retraining(feedback_samples=200)
        assert res["status"] == "SUCCESS"
        assert res["samples_trained"] == 200
        assert res["new_accuracy"] > init_acc
