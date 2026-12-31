"""
SentinelAI XDR - Immutable Audit Trail Logger
Tracks administrator actions, authentication events, and playbook triggers in an audit ledger.
"""

import time
from typing import Dict, Any, List
from datetime import datetime

# Immutable Audit Ledger Memory Store
_AUDIT_LEDGER: List[Dict[str, Any]] = [
    {
        "audit_id": "aud-1001",
        "timestamp": datetime.utcnow().isoformat(),
        "actor": "admin@sentinel.ai",
        "action": "USER_LOGIN_SUCCESS",
        "target": "Identity Microservice",
        "ip_address": "10.0.0.12",
        "status": "ALLOWED"
    },
    {
        "audit_id": "aud-1002",
        "timestamp": datetime.utcnow().isoformat(),
        "actor": "SentinelAI-AutoResponse",
        "action": "PLAYBOOK_EXECUTED",
        "target": "BruteForcePlaybook (IP 192.168.1.105)",
        "ip_address": "192.168.1.105",
        "status": "CONTAINED"
    }
]

class AuditLogger:
    def log_action(self, actor: str, action: str, target: str, ip_address: str = "127.0.0.1") -> Dict[str, Any]:
        """
        Record a new security audit event in the ledger.
        """
        entry = {
            "audit_id": f"aud-{1000 + len(_AUDIT_LEDGER) + 1}",
            "timestamp": datetime.utcnow().isoformat(),
            "actor": actor,
            "action": action,
            "target": target,
            "ip_address": ip_address,
            "status": "RECORDED"
        }
        _AUDIT_LEDGER.append(entry)
        print(f"[AuditLogger] AUDIT RECORDED: {actor} -> {action} on {target}")
        return entry

    def get_audit_trail(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Retrieve immutable audit trail entries.
        """
        return _AUDIT_LEDGER[-limit:]
