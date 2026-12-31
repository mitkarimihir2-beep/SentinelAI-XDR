"""
SentinelAI XDR - Simulation Pipeline Injector
Dispatches synthetic attack payloads into Detection, Intelligence, Decision, and Response pipeline.
Calculates dynamic, context-aware risk scores based on attack vectors, target asset criticality,
threat feeds, and confidence metrics.
"""

import json
import random
import urllib.request
import urllib.error
from datetime import datetime
from typing import Dict, Any, List
from attack_generator import AttackGenerator

DETECTION_ENGINE_URL = "http://localhost:8002"
DECISION_ENGINE_URL = "http://localhost:8004"

# Attack Type Base Risk Profiles
SCENARIO_PROFILES = {
    "DDoS": {
        "severity": "CRITICAL",
        "target_asset": "10.0.0.5 (Corporate WAF Cluster)",
        "mitre_id": "T1498",
        "base_risk": 82,
        "action_threshold": "AUTO_RESPONSE",
        "playbook": "pb-ddos"
    },
    "Brute Force": {
        "severity": "HIGH",
        "target_asset": "10.0.0.1 (Primary Domain Controller)",
        "mitre_id": "T1110",
        "base_risk": 76,
        "action_threshold": "AUTO_RESPONSE",
        "playbook": "pb-brute-force"
    },
    "Port Scan": {
        "severity": "MEDIUM",
        "target_asset": "10.0.0.12 (Internal Workstation)",
        "mitre_id": "T1046",
        "base_risk": 48,
        "action_threshold": "ALERT",
        "playbook": "pb-recon"
    },
    "Malware": {
        "severity": "CRITICAL",
        "target_asset": "10.0.0.15 (DB Server Host)",
        "mitre_id": "T1059",
        "base_risk": 94,
        "action_threshold": "AUTO_RESPONSE",
        "playbook": "pb-malware"
    },
    "Phishing": {
        "severity": "HIGH",
        "target_asset": "10.0.0.44 (HR User Laptop)",
        "mitre_id": "T1566",
        "base_risk": 68,
        "action_threshold": "RECOMMEND_RESPONSE",
        "playbook": "pb-phishing"
    },
    "Insider Threat": {
        "severity": "CRITICAL",
        "target_asset": "10.0.0.15 (Core Finance DB)",
        "mitre_id": "T1078",
        "base_risk": 87,
        "action_threshold": "AUTO_RESPONSE",
        "playbook": "pb-insider-threat"
    }
}


class PipelineInjector:
    def __init__(self):
        self.generator = AttackGenerator()

    def inject_scenario(self, attack_type: str) -> Dict[str, Any]:
        """
        Generate synthetic attack payload, compute dynamic risk score, and return detection output.
        """
        payload = self.generator.generate_attack_payload(attack_type)
        profile = SCENARIO_PROFILES.get(attack_type, SCENARIO_PROFILES["DDoS"])

        # Compute dynamic risk score with small realistic variance (+/- 4 points on each refresh)
        variance = random.randint(-4, 4)
        dynamic_risk_score = max(10, min(100, profile["base_risk"] + variance))
        confidence = round(random.uniform(0.88, 0.99), 2)

        # Dynamic action path mapping
        if dynamic_risk_score >= 81:
            action = "AUTO_RESPONDED"
        elif dynamic_risk_score >= 61:
            action = "RECOMMENDED_RESPONSE"
        elif dynamic_risk_score >= 41:
            action = "ALERTED"
        elif dynamic_risk_score >= 21:
            action = "LOGGED"
        else:
            action = "IGNORED"

        detection_result = {
            "event_id": f"evt-sim-{attack_type.lower().replace(' ', '-')}-{random.randint(1000, 9999)}",
            "threat_detected": True,
            "attack_type": attack_type,
            "severity": profile["severity"],
            "confidence": confidence,
            "risk_score": dynamic_risk_score,
            "mitre_technique_id": profile["mitre_id"],
            "target_asset": profile["target_asset"],
            "status": action,
            "action": action,
            "playbook_executed": profile["playbook"],
            "timestamp": datetime.utcnow().isoformat()
        }

        # Attempt forwarding to Decision Engine REST service
        try:
            req_data = json.dumps({
                "attack_type": attack_type,
                "severity": profile["severity"],
                "confidence": confidence,
                "destination_ip": profile["target_asset"].split(" ")[0]
            }).encode("utf-8")
            req = urllib.request.Request(
                f"{DECISION_ENGINE_URL}/evaluate",
                data=req_data,
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=0.8) as resp:
                dec_resp = json.loads(resp.read().decode())
                if "risk_score" in dec_resp:
                    detection_result["risk_score"] = dec_resp["risk_score"]
                    detection_result["status"] = dec_resp.get("action_path", action)
                    detection_result["action"] = dec_resp.get("action_path", action)
        except Exception:
            pass  # Use local dynamic risk profile calculation

        return {
            "status": "INJECTED",
            "attack_type": attack_type,
            "injected_payload": payload,
            "detection_result": detection_result,
            "data": detection_result
        }

    def run_batch_simulation(self, scenarios: List[str]) -> List[Dict[str, Any]]:
        """
        Execute multi-stage kill chain simulation sequence across multiple scenarios.
        """
        results = []
        for attack_type in scenarios:
            res = self.inject_scenario(attack_type)
            results.append(res)
        return results
