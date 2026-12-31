"""
SentinelAI XDR - MITRE ATT&CK Mapper
Maps attack types and signatures to formal MITRE ATT&CK Techniques, Tactics, and Mitigations.
"""

from typing import Dict, Any

MITRE_TAXONOMY: Dict[str, Dict[str, Any]] = {
    "Brute Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "sub_technique": "T1110.001 (Password Guessing)",
        "description": "Adversaries attempt to gain access to accounts by systematically guessing passwords or credentials.",
        "mitigation": "M1036 (Account Use Policies) - Implement multi-factor authentication (MFA) and IP lockout rules."
    },
    "DDoS": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "sub_technique": "T1498.001 (Direct Network Flood)",
        "description": "Adversaries conduct Network DoS attacks to degrade or block availability of target services via high packet volumes.",
        "mitigation": "M1037 (Filter Network Traffic) - Apply upstream rate limits, BGP Anycast routing, and firewall SYN drop rules."
    },
    "Malware": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution / Defense Evasion",
        "sub_technique": "T1059.001 (PowerShell / Native Exec)",
        "description": "Adversaries execute malicious scripts or binary payloads to establish persistent command and control.",
        "mitigation": "M1040 (Execution Prevention) - Terminate suspicious process PIDs, quarantine payload hashes, and restrict script execution."
    },
    "Phishing": {
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "tactic": "Initial Access",
        "sub_technique": "T1566.002 (Spearphishing Link)",
        "description": "Adversaries send phishing messages with malicious links to lure users into providing credentials or executing payloads.",
        "mitigation": "M1054 (Software Configuration) - Block malicious domain at DNS/Gateway, warn internal user, and revoke compromised tokens."
    },
    "Insider Threat": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion / Initial Access",
        "sub_technique": "T1078.003 (Local Accounts)",
        "description": "Adversaries use credentials of existing valid accounts to perform unauthorized data exfiltration or access confidential systems.",
        "mitigation": "M1018 (User Account Management) - Disable active user account, notify SOC administrator, and preserve immutable audit logs."
    },
    "Port Scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Reconnaissance / Discovery",
        "sub_technique": "T1046 (Port Scanning)",
        "description": "Adversaries scan network IP ranges to identify open ports, active services, and potential vulnerable endpoints.",
        "mitigation": "M1037 (Filter Network Traffic) - Block scanner source IP and restrict external port visibility via perimeter firewalls."
    },
    "SQL Injection": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "sub_technique": "T1190 (Web Application Exploit)",
        "description": "Adversaries attempt to exploit software vulnerabilities in web applications to query or manipulate underlying database records.",
        "mitigation": "M1050 (Exploit Protection) - Enable Web Application Firewall (WAF) SQLi rules and use parameterized SQL queries."
    },
    "Anomaly": {
        "technique_id": "T1095",
        "technique_name": "Non-Application Layer Protocol",
        "tactic": "Command and Control",
        "sub_technique": "T1095 (Zero-Day Anomaly Flow)",
        "description": "Adversaries use non-standard or zero-day behavioral communication patterns to evade perimeter signature rules.",
        "mitigation": "M1031 (Network Intrusion Prevention) - Isolate anomalous host and conduct deep packet inspection."
    }
}

def map_mitre(attack_type: str) -> Dict[str, Any]:
    """
    Map an attack vector to its formal MITRE ATT&CK technique breakdown.

    Returns:
        {
            "mitre_technique_id": str,
            "technique_name": str,
            "tactic": str,
            "sub_technique": str,
            "description": str,
            "mitigation": str
        }
    """
    hit = MITRE_TAXONOMY.get(attack_type)
    if hit:
        return {
            "mitre_technique_id": hit["technique_id"],
            "technique_name": hit["technique_name"],
            "tactic": hit["tactic"],
            "sub_technique": hit["sub_technique"],
            "description": hit["description"],
            "mitigation": hit["mitigation"]
        }

    # Default fallback mapping
    return {
        "mitre_technique_id": "T1000",
        "technique_name": "Unclassified Security Event",
        "tactic": "General Intrusion",
        "sub_technique": "T1000",
        "description": "General threat telemetry event recorded by SentinelAI detection engine.",
        "mitigation": "M1037 (Filter Network Traffic) - Monitor and analyze event telemetry."
    }
