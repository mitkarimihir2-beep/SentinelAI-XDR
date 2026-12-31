"""
SentinelAI XDR — AI Copilot Engine Unit Tests
Tests entity extraction, query answering, incident explanation, and recommendation logic.
Run with: pytest tests/unit/test_ai_copilot.py -v
"""

import sys
import os
import pytest

# Add AI copilot service to path
sys.path.insert(0, os.path.abspath("services/ai-copilot"))

from query_parser import parse_prompt_entities
from copilot_engine import AICopilotEngine

class TestQueryParser:
    def test_ip_extraction(self):
        res = parse_prompt_entities("Why was IP 192.168.1.105 blocked?")
        assert res["ip"] == "192.168.1.105"
        assert res["intent"] == "EXPLAIN_BLOCK"

    def test_attack_type_extraction(self):
        res = parse_prompt_entities("Show all high severity brute force incidents")
        assert res["attack_type"] == "Brute Force"

    def test_summarize_intent(self):
        res = parse_prompt_entities("Summarize today's cyber security attacks")
        assert res["intent"] == "SUMMARIZE_INCIDENTS"

    def test_recommendation_intent(self):
        res = parse_prompt_entities("How can we harden firewall settings?")
        assert res["intent"] == "RECOMMEND_HARDENING"

class TestCopilotEngine:
    def setup_method(self):
        self.copilot = AICopilotEngine()

    def test_explain_block_query(self):
        res = self.copilot.answer_query("Why was IP 45.33.32.156 blocked?")
        assert "45.33.32.156" in res["response"]
        assert len(res["suggested_actions"]) > 0

    def test_summarize_incidents_query(self):
        res = self.copilot.answer_query("Summarize today's attacks")
        assert "Executive Cyber Security Summary" in res["response"]
        assert res["confidence"] == 0.96

    def test_explain_incident_json(self):
        alert = {
            "event_id": "evt-88",
            "source_ip": "198.51.100.42",
            "destination_ip": "10.0.0.1",
            "attack_type": "DDoS",
            "severity": "CRITICAL",
            "confidence": 0.98
        }
        res = self.copilot.explain_incident(alert)
        assert res["incident_id"] == "evt-88"
        assert "198.51.100.42" in res["narrative_explanation"]
        assert "DDoS" in res["technical_summary"]

    def test_get_recommendations(self):
        recs = self.copilot.get_recommendations("Brute Force")
        assert len(recs) == 3
        assert "Multi-Factor Authentication" in recs[1] or "MFA" in recs[1]
