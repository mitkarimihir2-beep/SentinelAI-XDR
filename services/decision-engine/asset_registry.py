"""
SentinelAI XDR - Asset Criticality Registry
Defines asset roles and criticalities to compute contextual risk score modifiers.
"""

from typing import Dict, Any, Optional

# Mock Asset database containing critical corporate systems
ASSET_DATABASE: Dict[str, Dict[str, Any]] = {
    "10.0.0.1": {
        "hostname": "gateway-router",
        "role": "Perimeter Router",
        "criticality": "CRITICAL",
        "risk_modifier": 20
    },
    "10.0.0.5": {
        "hostname": "db-server-primary",
        "role": "SQL Database Server",
        "criticality": "CRITICAL",
        "risk_modifier": 20
    },
    "10.0.0.10": {
        "hostname": "ad-domain-controller",
        "role": "Active Directory Controller",
        "criticality": "CRITICAL",
        "risk_modifier": 20
    },
    "10.0.0.12": {
        "hostname": "analyst-workstation-01",
        "role": "Analyst Host",
        "criticality": "MEDIUM",
        "risk_modifier": 0
    },
    "10.0.0.15": {
        "hostname": "testing-sandbox",
        "role": "Dev Environment Host",
        "criticality": "LOW",
        "risk_modifier": -10
    },
    "10.0.0.44": {
        "hostname": "hr-workstation",
        "role": "HR Desktop Client",
        "criticality": "MEDIUM",
        "risk_modifier": 0
    }
}

def get_asset_info(ip_address: str) -> Dict[str, Any]:
    """
    Retrieve asset details and criticality risk modifier for an IP address.
    """
    if not ip_address:
        return {"hostname": "unknown", "criticality": "MEDIUM", "risk_modifier": 0}

    # Match exact IP in database
    asset = ASSET_DATABASE.get(ip_address)
    if asset:
        return asset

    # Default fallback for unlisted corporate IPs
    if ip_address.startswith("10."):
        return {
            "hostname": "unregistered-intranet-host",
            "role": "Intranet Client",
            "criticality": "MEDIUM",
            "risk_modifier": 0
        }

    # Default fallback for external internet IPs
    return {
        "hostname": "external-internet-ip",
        "role": "External Node",
        "criticality": "LOW",
        "risk_modifier": 0
    }
