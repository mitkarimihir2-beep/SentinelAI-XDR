"""
SentinelAI XDR — Response Orchestrator Unit Tests
Tests base playbook, custom playbooks, state progression, and adapters.
Run with: pytest tests/unit/test_response_orchestrator.py -v
"""

import sys
import os
import pytest

# Add response orchestrator to path
sys.path.insert(0, os.path.abspath("services/response-orchestrator"))
sys.path.insert(0, os.path.abspath("services/response-orchestrator/playbooks"))

from adapters.firewall_adapter import FirewallAdapter
from adapters.endpoint_adapter import EndpointAdapter
from playbooks.base_playbook import BasePlaybook
from playbooks.brute_force_playbook import BruteForcePlaybook
from playbooks.malware_playbook import MalwarePlaybook
from playbooks.phishing_playbook import PhishingPlaybook
from playbooks.ddos_playbook import DDoSPlaybook
from playbooks.insider_threat_playbook import InsiderThreatPlaybook

class TestAdapters:
    def test_firewall_block_ip(self):
        fw = FirewallAdapter()
        res = fw.block_ip("192.168.1.100")
        assert res["status"] == "SUCCESS"
        assert "192.168.1.100" in fw.blocked_ips

    def test_firewall_block_domain(self):
        fw = FirewallAdapter()
        res = fw.block_domain("phishing-link.net")
        assert res["status"] == "SUCCESS"
        assert "phishing-link.net" in fw.blocked_domains

    def test_endpoint_kill_process(self):
        ep = EndpointAdapter()
        res = ep.kill_process(4512, "workstation-01")
        assert res["status"] == "SUCCESS"
        assert 4512 in ep.terminated_pids

    def test_endpoint_quarantine_file(self):
        ep = EndpointAdapter()
        res = ep.quarantine_file("hash123", "malware.exe", "workstation-01")
        assert res["status"] == "SUCCESS"
        assert "hash123" in ep.quarantined_hashes

class TestPlaybookStateMachines:
    def test_brute_force_playbook_execution(self):
        fw = FirewallAdapter()
        pb = BruteForcePlaybook(fw)
        
        event = {
            "source_ip": "192.168.1.105",
            "username": "target_user",
            "timestamp": "2026-08-07T20:00:00Z"
        }
        res = pb.run(event)
        
        assert res["status"] == "SUCCESS"
        assert len(res["timeline"]) == 10 # Ingestion + (4 steps * 2 logs) + Containment finished
        assert "192.168.1.105" in fw.blocked_ips

    def test_malware_playbook_execution(self):
        ep = EndpointAdapter()
        pb = MalwarePlaybook(ep)
        
        event = {
            "pid": 5050,
            "payload_hash": "hash5050",
            "filename": "trojan.exe",
            "hostname": "db-server-01",
            "timestamp": "2026-08-07T20:00:00Z"
        }
        res = pb.run(event)
        
        assert res["status"] == "SUCCESS"
        assert 5050 in ep.terminated_pids
        assert "hash5050" in ep.quarantined_hashes
        assert "db-server-01" in ep.isolated_endpoints

    def test_phishing_playbook_execution(self):
        fw = FirewallAdapter()
        pb = PhishingPlaybook(fw)
        
        event = {
            "domain": "secure-login-verify.com",
            "email": "analyst@sentinel.ai",
            "timestamp": "2026-08-07T20:00:00Z"
        }
        res = pb.run(event)
        
        assert res["status"] == "SUCCESS"
        assert "secure-login-verify.com" in fw.blocked_domains

    def test_ddos_playbook_execution(self):
        fw = FirewallAdapter()
        pb = DDoSPlaybook(fw)
        
        event = {
            "source_ip": "198.51.100.42",
            "timestamp": "2026-08-07T20:00:00Z"
        }
        res = pb.run(event)
        
        assert res["status"] == "SUCCESS"
        assert "198.51.100.42" in fw.blocked_ips

    def test_insider_threat_playbook_execution(self):
        pb = InsiderThreatPlaybook()
        event = {
            "username": "exfiltrator_employee",
            "timestamp": "2026-08-07T20:00:00Z"
        }
        res = pb.run(event)
        assert res["status"] == "SUCCESS"
