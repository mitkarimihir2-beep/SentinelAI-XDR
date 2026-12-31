"""
SentinelAI XDR - AI Copilot Query & Entity Parser
Parses natural language prompts to extract IP addresses, attack types, users, and time windows.
"""

import re
from typing import Dict, Any, Optional, List

# Common attack vector keywords
ATTACK_KEYWORDS = {
    "brute force": "Brute Force",
    "ddos": "DDoS",
    "dos": "DDoS",
    "flood": "DDoS",
    "malware": "Malware",
    "trojan": "Malware",
    "ransomware": "Malware",
    "phishing": "Phishing",
    "insider": "Insider Threat",
    "port scan": "Port Scan",
    "scan": "Port Scan",
    "sqli": "SQL Injection",
    "sql injection": "SQL Injection",
    "zero day": "Anomaly",
    "anomaly": "Anomaly"
}

def parse_prompt_entities(prompt: str) -> Dict[str, Any]:
    """
    Extract entity targets (IPs, attack vectors, usernames, timeframes) from prompt string.
    """
    if not prompt:
        return {"intent": "GENERAL_HELP", "ip": None, "attack_type": None, "username": None}

    prompt_lower = prompt.lower().strip()

    # 1. Extract IP Address
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", prompt)
    extracted_ip = ip_match.group(0) if ip_match else None

    # 2. Extract Attack Type
    extracted_attack = None
    for kw, label in ATTACK_KEYWORDS.items():
        if kw in prompt_lower:
            extracted_attack = label
            break

    # 3. Extract Username if mentioned
    user_match = re.search(r"\buser\s+([a-zA-Z0-9_\-\.\@]+)\b", prompt_lower)
    extracted_user = user_match.group(1) if user_match else None

    # 4. Determine Primary Intent
    if "why" in prompt_lower and ("block" in prompt_lower or "lock" in prompt_lower or "isolate" in prompt_lower):
        intent = "EXPLAIN_BLOCK"
    elif "summarize" in prompt_lower or "summary" in prompt_lower or "overview" in prompt_lower:
        intent = "SUMMARIZE_INCIDENTS"
    elif "recommend" in prompt_lower or "harden" in prompt_lower or "mitigate" in prompt_lower:
        intent = "RECOMMEND_HARDENING"
    elif extracted_ip or extracted_attack:
        intent = "SEARCH_INCIDENTS"
    else:
        intent = "GENERAL_HELP"

    return {
        "intent": intent,
        "ip": extracted_ip,
        "attack_type": extracted_attack,
        "username": extracted_user,
        "raw_prompt": prompt
    }
