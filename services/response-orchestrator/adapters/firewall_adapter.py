"""
SentinelAI XDR - Firewall Response Adapter
Simulates blocking source IPs and malicious domains.
"""

from typing import Dict, Any

class FirewallAdapter:
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_domains = set()

    def block_ip(self, ip_address: str) -> Dict[str, Any]:
        """Add IP to local host firewall drop table."""
        if not ip_address:
            return {"status": "FAILED", "error": "No IP address specified"}
        
        self.blocked_ips.add(ip_address)
        print(f"[FirewallAdapter] BLOCKED IP: {ip_address}")
        return {
            "status": "SUCCESS",
            "action": "BLOCK_IP",
            "target": ip_address,
            "rule_added": f"iptables -A INPUT -s {ip_address} -j DROP",
            "details": f"Source IP {ip_address} isolated at corporate gateway firewall."
        }

    def block_domain(self, domain: str) -> Dict[str, Any]:
        """Add domain to perimeter DNS blocklist."""
        if not domain:
            return {"status": "FAILED", "error": "No domain specified"}

        self.blocked_domains.add(domain)
        print(f"[FirewallAdapter] BLOCKED DOMAIN: {domain}")
        return {
            "status": "SUCCESS",
            "action": "BLOCK_DOMAIN",
            "target": domain,
            "rule_added": f"dnsmasq -A /{domain}/0.0.0.0",
            "details": f"Phishing domain {domain} null-routed at core DNS resolver."
        }

    def apply_rate_limit(self, ip_address: str, max_packets_per_sec: int = 100) -> Dict[str, Any]:
        """Apply rate limiting policy to an IP address."""
        if not ip_address:
            return {"status": "FAILED", "error": "No IP specified"}

        print(f"[FirewallAdapter] RATE LIMITED IP: {ip_address} to {max_packets_per_sec} pps")
        return {
            "status": "SUCCESS",
            "action": "RATE_LIMIT_IP",
            "target": ip_address,
            "rule_added": f"iptables -A INPUT -s {ip_address} -m limit --limit {max_packets_per_sec}/s -j ACCEPT",
            "details": f"Traffic from source {ip_address} restricted to {max_packets_per_sec} packets/second."
        }
