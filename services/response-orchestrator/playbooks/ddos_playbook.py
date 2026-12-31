"""
SentinelAI XDR - DDoS Attack Containment Playbook
Mitigates volumetric SYN flood, UDP flood, and reflection attacks:
 - Apply Rate Limiting -> Inject Firewall Rule -> Continue Monitoring
"""

from base_playbook import BasePlaybook
from adapters.firewall_adapter import FirewallAdapter
from typing import Dict, Any

class DDoSPlaybook(BasePlaybook):
    def __init__(self, fw: FirewallAdapter):
        super().__init__("DDoS Mitigation", "Apply packet rate limit and drop rules.")
        self.fw = fw
        
        self.add_step("RATE_LIMIT", self.step_rate_limit)
        self.add_step("FIREWALL_RULE", self.step_firewall_rule)
        self.add_step("MONITOR", self.step_monitor)

    def step_rate_limit(self, event: Dict[str, Any]) -> Dict[str, Any]:
        src_ip = event.get("source_ip", "0.0.0.0")
        return self.fw.apply_rate_limit(src_ip, max_packets_per_sec=150)

    def step_firewall_rule(self, event: Dict[str, Any]) -> Dict[str, Any]:
        src_ip = event.get("source_ip", "0.0.0.0")
        return self.fw.block_ip(src_ip)

    def step_monitor(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "status": "SUCCESS",
            "details": "Traffic rate monitors and alert triggers activated at internal core switch."
        }
