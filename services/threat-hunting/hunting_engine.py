"""
SentinelAI XDR - Threat Hunting Engine
Provides historical telemetry searching, IoC retroactive sweeps, and threat analytics.
"""

import time
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta

# Mock Historical Telemetry Database Store (50 past security events)
HISTORICAL_TELEMETRY: List[Dict[str, Any]] = [
    {
        "event_id": f"hist-{100 + i}",
        "timestamp": (datetime.utcnow() - timedelta(hours=i*2)).isoformat(),
        "source_ip": "192.168.1.105" if i % 3 == 0 else (f"45.33.32.{10 + i}" if i % 2 == 0 else f"10.0.0.{100 + i}"),
        "destination_ip": "10.0.0.5" if i % 4 == 0 else "10.0.0.1",
        "attack_type": "Brute Force" if i % 3 == 0 else ("DDoS" if i % 2 == 0 else "Port Scan"),
        "severity": "CRITICAL" if i % 5 == 0 else ("HIGH" if i % 2 == 0 else "MEDIUM"),
        "confidence": round(0.75 + (i % 25) * 0.01, 2),
        "payload_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" if i % 6 == 0 else None,
        "domain": "paypa1.com" if i % 7 == 0 else None,
        "action_taken": "AUTO_RESPONSE" if i % 3 == 0 else "ALERT"
    }
    for i in range(50)
]

class ThreatHuntingEngine:
    def query_telemetry(
        self,
        source_ip: Optional[str] = None,
        attack_type: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 20
    ) -> List[Dict[str, Any]]:
        """
        Execute filtered historical query across telemetry database.
        """
        results = []
        for evt in HISTORICAL_TELEMETRY:
            if source_ip and source_ip.lower() not in evt["source_ip"].lower():
                continue
            if attack_type and attack_type.lower() != evt["attack_type"].lower():
                continue
            if severity and severity.upper() != evt["severity"].upper():
                continue
            results.append(evt)

        return results[:limit]

    def sweep_ioc(self, indicator: str) -> Dict[str, Any]:
        """
        Perform retroactive IoC sweep across all historical log telemetry.
        """
        if not indicator:
            return {"indicator": indicator, "match_count": 0, "matches": []}

        indicator_clean = indicator.strip().lower()
        matches = []

        for evt in HISTORICAL_TELEMETRY:
            is_match = False
            if evt.get("source_ip", "").lower() == indicator_clean:
                is_match = True
            elif evt.get("destination_ip", "").lower() == indicator_clean:
                is_match = True
            elif evt.get("payload_hash", "") and evt["payload_hash"].lower() == indicator_clean:
                is_match = True
            elif evt.get("domain", "") and evt["domain"].lower() == indicator_clean:
                is_match = True

            if is_match:
                matches.append(evt)

        return {
            "indicator": indicator,
            "match_count": len(matches),
            "matches": matches,
            "sweep_timestamp": datetime.utcnow().isoformat()
        }

    def get_analytics(self) -> Dict[str, Any]:
        """
        Compute high-level threat trends and analytics metrics.
        """
        total = len(HISTORICAL_TELEMETRY)
        attack_counts = {}
        severity_counts = {}

        for evt in HISTORICAL_TELEMETRY:
            atk = evt["attack_type"]
            sev = evt["severity"]
            attack_counts[atk] = attack_counts.get(atk, 0) + 1
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "total_telemetry_events": total,
            "attack_distribution": attack_counts,
            "severity_distribution": severity_counts,
            "top_source_ip": "192.168.1.105",
            "top_target_asset": "10.0.0.5 (Primary SQL DB)",
            "average_confidence": 0.87
        }
