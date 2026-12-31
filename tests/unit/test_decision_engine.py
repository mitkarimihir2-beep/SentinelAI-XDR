"""
SentinelAI XDR — Decision Engine Unit Tests
Tests risk scoring matrix, thresholds, and asset modifiers.
Run with: pytest tests/unit/test_decision_engine.py -v
"""

import sys
import os
import pytest

# Add decision engine to sys path
sys.path.insert(0, os.path.abspath("services/decision-engine"))

from asset_registry import get_asset_info
from risk_matrix import calculate_risk_and_action

class TestAssetRegistry:
    def test_known_critical_asset(self):
        info = get_asset_info("10.0.0.5")
        assert info["criticality"] == "CRITICAL"
        assert info["risk_modifier"] == 20

    def test_known_low_asset(self):
        info = get_asset_info("10.0.0.15")
        assert info["criticality"] == "LOW"
        assert info["risk_modifier"] == -10

    def test_external_ip_asset(self):
        info = get_asset_info("8.8.8.8")
        assert info["criticality"] == "LOW"
        assert info["risk_modifier"] == 0

class TestRiskMatrix:
    def test_ignore_threshold(self):
        # Low severity, low confidence event
        event = {
            "severity": "LOW",
            "confidence": 0.5,
            "destination_ip": "10.0.0.15", # LOW criticality
            "attack_type": "Anomaly"
        }
        score, action, pb = calculate_risk_and_action(event)
        # base_risk = 15 * 0.5 = 7.5. asset modifier = -10. score = 0
        assert score == 0
        assert action == "IGNORE"

    def test_log_threshold(self):
        event = {
            "severity": "LOW",
            "confidence": 0.9,
            "destination_ip": "10.0.0.12", # MEDIUM
            "attack_type": "Anomaly"
        }
        score, action, pb = calculate_risk_and_action(event)
        # base_risk = 15 * 0.9 = 13.5 -> 13
        assert 0 < score <= 20
        assert action == "IGNORE" or action == "LOG"

    def test_alert_threshold(self):
        event = {
            "severity": "MEDIUM",
            "confidence": 0.9,
            "destination_ip": "10.0.0.12", # MEDIUM
            "attack_type": "Anomaly"
        }
        score, action, pb = calculate_risk_and_action(event)
        # base_risk = 35 * 0.9 = 31.5 -> 31
        assert action == "LOG" or action == "ALERT"

    def test_recommend_response_threshold(self):
        event = {
            "severity": "HIGH",
            "confidence": 0.95,
            "destination_ip": "10.0.0.12", # MEDIUM
            "attack_type": "DDoS"
        }
        score, action, pb = calculate_risk_and_action(event)
        # base_risk = 55 * 0.95 = 52.25 -> 52. Recommended Playbook generated
        assert score >= 50
        assert action in ("ALERT", "RECOMMEND_RESPONSE")
        if action == "RECOMMEND_RESPONSE":
            assert pb == "pb-ddos"

    def test_auto_response_with_critical_asset_boost(self):
        # High severity attack targeting crown jewel (DB Server)
        event = {
            "severity": "HIGH",
            "confidence": 0.95,
            "destination_ip": "10.0.0.5", # SQL DB Server (CRITICAL)
            "attack_type": "Brute Force"
        }
        score, action, pb = calculate_risk_and_action(event)
        # base_risk = 55 * 0.95 = 52.25. asset modifier = 20. score = 72
        assert score >= 72
        assert action in ("RECOMMEND_RESPONSE", "AUTO_RESPONSE")

    def test_auto_response_with_threat_feed_and_lateral_movement_boost(self):
        # Critical severity attack matching botnet list + lateral movement suspected
        event = {
            "severity": "CRITICAL",
            "confidence": 0.95,
            "destination_ip": "10.0.0.10", # AD Controller (CRITICAL)
            "attack_type": "Malware",
            "threat_feed": {
                "match_found": True,
                "known_botnet": True
            },
            "correlation": {
                "lateral_movement_suspected": True
            }
        }
        score, action, pb = calculate_risk_and_action(event)
        # base_risk = 75 * 0.95 = 71.25. asset modifier = 20. feed = 10. lateral = 15. score = 116 -> 100
        assert score == 100
        assert action == "AUTO_RESPONSE"
        assert pb == "pb-malware"
