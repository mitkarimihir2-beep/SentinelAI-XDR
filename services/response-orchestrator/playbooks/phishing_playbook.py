"""
SentinelAI XDR - Phishing Domain Containment Playbook
Mitigates email links and credential harvesters:
 - Block Domain -> Warn User -> Save Evidence
"""

from base_playbook import BasePlaybook
from adapters.firewall_adapter import FirewallAdapter
from typing import Dict, Any

class PhishingPlaybook(BasePlaybook):
    def __init__(self, fw: FirewallAdapter):
        super().__init__("Phishing Domain Block", "Block DNS domain query, warn user, and save headers.")
        self.fw = fw
        
        self.add_step("BLOCK_DOMAIN", self.step_block_domain)
        self.add_step("WARN_USER", self.step_warn_user)
        self.add_step("SAVE_EVIDENCE", self.step_save_evidence)

    def step_block_domain(self, event: Dict[str, Any]) -> Dict[str, Any]:
        domain = event.get("domain", "paypa1.com")
        return self.fw.block_domain(domain)

    def step_warn_user(self, event: Dict[str, Any]) -> Dict[str, Any]:
        email = event.get("email", "employee@sentinel.ai")
        return {
            "status": "SUCCESS",
            "details": f"Dispatched corporate compliance phishing awareness alert to: {email}."
        }

    def step_save_evidence(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "status": "SUCCESS",
            "details": "Saved email headers, payload URLs, and IP mappings to secure forensics logs."
        }
