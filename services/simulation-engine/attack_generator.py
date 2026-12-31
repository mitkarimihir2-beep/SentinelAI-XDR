"""
SentinelAI XDR - Synthetic Attack Scenario Generator
Generates realistic telemetry event payloads for 6 attack scenarios in the Attack Simulation Lab.
"""

import time
import random
from typing import Dict, Any, List

SCENARIO_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "DDoS": {
        "scenario_id": "sim-ddos-01",
        "name": "Volumetric SYN Flood DDoS",
        "description": "Simulates 5,000 SYN packets/sec flood targeting primary Web Application Firewall (10.0.0.5).",
        "severity": "CRITICAL",
        "target_ip": "10.0.0.5",
        "source_ip": "45.33.32.156",
        "template": {
            "src_ip": "45.33.32.156", "dst_ip": "10.0.0.5",
            "src_port": 54321, "dst_port": 80, "protocol": "TCP",
            "fwd_packets": 5000, "bwd_packets": 200,
            "fwd_bytes": 300000, "bwd_bytes": 12000,
            "duration_ms": 1000.0,
            "syn_count": 4998, "ack_count": 200,
            "fin_count": 0, "rst_count": 0, "psh_count": 0, "urg_count": 0
        }
    },
    "Brute Force": {
        "scenario_id": "sim-brute-02",
        "name": "SSH Password Guessing Attack",
        "description": "Simulates rapid dictionary attack attempting password guessing on SSH server (10.0.0.1).",
        "severity": "HIGH",
        "target_ip": "10.0.0.1",
        "source_ip": "192.168.1.105",
        "template": {
            "src_ip": "192.168.1.105", "dst_ip": "10.0.0.1",
            "src_port": 45123, "dst_port": 22, "protocol": "TCP",
            "fwd_packets": 500, "bwd_packets": 400,
            "fwd_bytes": 25000, "bwd_bytes": 20000,
            "duration_ms": 30000.0,
            "syn_count": 400, "ack_count": 500, "fin_count": 2,
            "rst_count": 1, "psh_count": 0, "urg_count": 0,
            "username": "admin"
        }
    },
    "Port Scan": {
        "scenario_id": "sim-scan-03",
        "name": "Reconnaissance Subnet Port Scan",
        "description": "Simulates rapid TCP SYN port scan across subnet ports 1 to 1024.",
        "severity": "MEDIUM",
        "target_ip": "10.0.0.1",
        "source_ip": "198.51.100.42",
        "template": {
            "src_ip": "198.51.100.42", "dst_ip": "10.0.0.1",
            "src_port": 12345, "dst_port": 0, "protocol": "TCP",
            "fwd_packets": 1, "bwd_packets": 0,
            "fwd_bytes": 60, "bwd_bytes": 0,
            "duration_ms": 1.0,
            "syn_count": 1, "ack_count": 0, "fin_count": 0,
            "rst_count": 0, "psh_count": 0, "urg_count": 0
        }
    },
    "Malware": {
        "scenario_id": "sim-malware-04",
        "name": "Cobalt Strike C2 Beacon Execution",
        "description": "Simulates reverse shell connection to external C2 IP over non-standard port 4444.",
        "severity": "CRITICAL",
        "target_ip": "10.0.0.12",
        "source_ip": "185.220.101.5",
        "template": {
            "src_ip": "10.0.0.12", "dst_ip": "185.220.101.5",
            "src_port": 54210, "dst_port": 4444, "protocol": "TCP",
            "fwd_packets": 15, "bwd_packets": 12,
            "fwd_bytes": 1500, "bwd_bytes": 1200,
            "duration_ms": 300000.0,
            "syn_count": 1, "ack_count": 15, "fin_count": 0,
            "rst_count": 0, "psh_count": 15, "urg_count": 0,
            "payload_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "filename": "beacon.exe",
            "pid": 4512
        }
    },
    "Phishing": {
        "scenario_id": "sim-phishing-05",
        "name": "Credential Harvester Phishing Link",
        "description": "Simulates user clicking lookalike domain `http://paypa1.com/verify` in email payload.",
        "severity": "HIGH",
        "target_ip": "185.220.101.5",
        "source_ip": "10.0.0.44",
        "template": {
            "src_ip": "10.0.0.44", "dst_ip": "185.220.101.5",
            "src_port": 62134, "dst_port": 443, "protocol": "TCP",
            "fwd_packets": 8, "bwd_packets": 6,
            "fwd_bytes": 3200, "bwd_bytes": 45000,
            "duration_ms": 5000.0,
            "syn_count": 1, "ack_count": 8, "fin_count": 1,
            "rst_count": 0, "psh_count": 6, "urg_count": 0,
            "url": "http://paypa1.com/account-verify-now?token=abc123",
            "domain": "paypa1.com"
        }
    },
    "Insider Threat": {
        "scenario_id": "sim-insider-06",
        "name": "Unauthorized Data Exfiltration",
        "description": "Simulates internal valid account downloading 10GB database backup outside office hours.",
        "severity": "CRITICAL",
        "target_ip": "172.16.0.50",
        "source_ip": "10.0.0.77",
        "template": {
            "src_ip": "10.0.0.77", "dst_ip": "172.16.0.50",
            "src_port": 31337, "dst_port": 9001, "protocol": "TCP",
            "fwd_packets": 2000, "bwd_packets": 2000,
            "fwd_bytes": 10000000, "bwd_bytes": 10000000,
            "duration_ms": 500.0,
            "syn_count": 50, "ack_count": 2000, "fin_count": 0,
            "rst_count": 0, "psh_count": 2000, "urg_count": 50,
            "username": "insider_employee"
        }
    }
}

class AttackGenerator:
    def get_all_scenarios(self) -> List[Dict[str, Any]]:
        """Return list of available simulation scenarios."""
        return [
            {
                "attack_type": k,
                "scenario_id": v["scenario_id"],
                "name": v["name"],
                "description": v["description"],
                "severity": v["severity"],
                "target_ip": v["target_ip"],
                "source_ip": v["source_ip"]
            }
            for k, v in SCENARIO_DEFINITIONS.items()
        ]

    def generate_attack_payload(self, attack_type: str) -> Dict[str, Any]:
        """Generate synthetic attack event dictionary for a given attack type."""
        scenario = SCENARIO_DEFINITIONS.get(attack_type)
        if not scenario:
            scenario = SCENARIO_DEFINITIONS["DDoS"]

        payload = scenario["template"].copy()
        payload["simulation_id"] = f"sim-{int(time.time())}"
        payload["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return payload
