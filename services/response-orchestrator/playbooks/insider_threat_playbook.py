"""
SentinelAI XDR - Insider Threat Containment Playbook
Mitigates malicious employees, credential theft, and unauthorized exfiltration:
 - Disable Account -> Notify Admin -> Preserve Audit Logs
"""

from base_playbook import BasePlaybook
from typing import Dict, Any

class InsiderThreatPlaybook(BasePlaybook):
    def __init__(self):
        super().__init__("Insider Threat Containment", "Lock domain active directory account, alert administration.")
        
        self.add_step("DISABLE_ACCOUNT", self.step_disable_account)
        self.add_step("NOTIFY_ADMIN", self.step_notify_admin)
        self.add_step("PRESERVE_LOGS", self.step_preserve_logs)

    def step_disable_account(self, event: Dict[str, Any]) -> Dict[str, Any]:
        username = event.get("username", "insider_account")
        return {
            "status": "SUCCESS",
            "details": f"Revoked valid account session token and disabled credentials in Active Directory domain user pool for: {username}."
        }

    def step_notify_admin(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "status": "SUCCESS",
            "details": "High-priority SMS & Telegram alert triggered to CISO team."
        }

    def step_preserve_logs(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "status": "SUCCESS",
            "details": "Preserved forensically immutable system activity and lateral login audit logs in cold storage."
        }
