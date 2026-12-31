"""
SentinelAI XDR — Simulation Engine & Attack Lab Unit Tests
Tests scenario definitions, synthetic attack payload generation, and batch kill chain execution.
Run with: pytest tests/unit/test_simulation_engine.py -v
"""

import sys
import os
import pytest

# Add simulation engine to path
sys.path.insert(0, os.path.abspath("services/simulation-engine"))

from attack_generator import AttackGenerator, SCENARIO_DEFINITIONS
from pipeline_injector import PipelineInjector

class TestAttackGenerator:
    def setup_method(self):
        self.generator = AttackGenerator()

    def test_get_all_scenarios(self):
        scenarios = self.generator.get_all_scenarios()
        assert len(scenarios) == 6
        attack_types = [s["attack_type"] for s in scenarios]
        assert "DDoS" in attack_types
        assert "Brute Force" in attack_types
        assert "Malware" in attack_types
        assert "Phishing" in attack_types

    def test_generate_ddos_payload(self):
        payload = self.generator.generate_attack_payload("DDoS")
        assert payload["src_ip"] == "45.33.32.156"
        assert payload["dst_ip"] == "10.0.0.5"
        assert payload["syn_count"] == 4998

    def test_generate_malware_payload(self):
        payload = self.generator.generate_attack_payload("Malware")
        assert payload["dst_port"] == 4444
        assert payload["payload_hash"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

class TestPipelineInjector:
    def setup_method(self):
        self.injector = PipelineInjector()

    def test_inject_single_scenario(self):
        res = self.injector.inject_scenario("Brute Force")
        assert res["status"] == "INJECTED"
        assert res["attack_type"] == "Brute Force"
        assert "detection_result" in res

    def test_run_batch_simulation(self):
        scenarios = ["Port Scan", "Brute Force", "Malware"]
        results = self.injector.run_batch_simulation(scenarios)
        assert len(results) == 3
        assert results[0]["attack_type"] == "Port Scan"
        assert results[1]["attack_type"] == "Brute Force"
        assert results[2]["attack_type"] == "Malware"
