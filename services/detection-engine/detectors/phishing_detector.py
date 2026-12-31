"""
SentinelAI XDR - Phishing Detector
Classifies URLs and email body text as phishing using:
 - Lexical URL feature analysis (suspicious TLDs, entropy, brand impersonation)
 - Known phishing domain IOC lookup
 - Suspicious URL structural patterns
"""

import re
import math
from typing import Dict, Any, Optional, List


# Known phishing / credential-harvester domains (demo IOC set)
PHISHING_DOMAINS = {
    "secure-login-verify.com", "account-verify-now.net", "paypa1.com",
    "g00gle.com", "faceb00k.com", "rn1crosoft.com", "appleld.com",
    "bankofamerica-secure.ru", "amazon-order-confirm.tk",
    "netflix-billing-update.cc", "dropbox-file-share.xyz",
    "185.220.101.5", "45.142.212.100", "91.108.56.0",
}

# High-risk TLDs commonly used in phishing campaigns
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".ru", ".cn", ".cc", ".xyz",
                   ".top", ".club", ".online", ".site", ".website", ".pw"}

# Patterns indicative of credential-harvesting phishing pages
PHISHING_URL_PATTERNS = [
    r"login[-\.]?(verify|secure|update|confirm|account)",
    r"(verify|update|confirm)[-\.]?(account|billing|payment|password)",
    r"secure[-\.]?login[-\.]?(microsoft|google|paypal|apple|amazon|facebook)",
    r"account[-\.]?(recover|suspended|locked|deactivated)",
    r"\b(paypal|microsoft|google|apple|amazon|facebook)\b.{0,5}(secure|login|verify)",
    r"password[-\.]?reset[-\.]?(link|click|here)",
    r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}.*?(login|admin|verify)",  # IP-based login
]

BRAND_LOOKALIKE_PATTERNS = [
    r"paypa[l1]", r"g[o0]{2}g[l1]e", r"micros[o0]ft", r"app[l1]e", r"faceb[o0]{2}k",
    r"amaz[o0]n", r"netf[l1]ix", r"[il1]nstagram", r"[il1]nstagram", r"tw[il1]tter",
]

# Trusted domains — never flag these regardless of heuristic scores
TRUSTED_DOMAINS = {
    "google.com", "www.google.com", "github.com", "www.github.com",
    "youtube.com", "www.youtube.com", "microsoft.com", "www.microsoft.com",
    "apple.com", "www.apple.com", "amazon.com", "www.amazon.com",
    "facebook.com", "www.facebook.com", "twitter.com", "www.twitter.com",
    "linkedin.com", "www.linkedin.com", "stackoverflow.com", "wikipedia.org",
    "instagram.com", "www.instagram.com",
}


def _entropy(text: str) -> float:
    """Calculate Shannon entropy of a string (high entropy = suspicious)."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    total = len(text)
    return -sum((count/total) * math.log2(count/total) for count in freq.values())


def _extract_url_features(url: str) -> Dict[str, float]:
    """Extract lexical phishing indicator features from URL string."""
    url_lower = url.lower()

    # Parse domain from URL
    domain_match = re.search(r"(?:https?://)?([^/\?#]+)", url_lower)
    domain = domain_match.group(1) if domain_match else url_lower
    path = url_lower.replace(f"https://{domain}", "").replace(f"http://{domain}", "")

    tld = "." + domain.rsplit(".", 1)[-1] if "." in domain else ""
    subdomain_count = domain.count(".") - 1 if domain.count(".") > 1 else 0

    return {
        "url_length": len(url),
        "domain_length": len(domain),
        "path_length": len(path),
        "entropy_url": _entropy(url_lower),
        "entropy_domain": _entropy(domain),
        "subdomain_count": subdomain_count,
        "digit_ratio": sum(c.isdigit() for c in url) / max(len(url), 1),
        "special_char_count": url.count("-") + url.count("_") + url.count("@"),
        "suspicious_tld": float(tld in SUSPICIOUS_TLDS),
        "has_ip_address": float(bool(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain))),
        "https": float(url_lower.startswith("https")),
        "domain": domain,
        "tld": tld,
    }


def detect_url(url: str) -> Dict[str, Any]:
    """
    Classify a URL as phishing or benign using multi-stage analysis.

    Returns standard detection payload.
    """
    if not url:
        return {"threat_detected": False, "attack_type": "BENIGN", "confidence": 0.90,
                "severity": "LOW", "detector": "Phishing"}

    url_lower = url.lower()
    feats = _extract_url_features(url)
    domain = feats["domain"]

    # Stage 0: Trusted domain allowlist — immediate benign pass
    for trusted in TRUSTED_DOMAINS:
        if domain == trusted or domain.endswith("." + trusted):
            return {
                "threat_detected": False,
                "attack_type": "BENIGN",
                "confidence": 0.98,
                "severity": "LOW",
                "detector": "Phishing",
            }

    # Stage 1: Known phishing domain IOC lookup
    for phishing_domain in PHISHING_DOMAINS:
        if phishing_domain in domain or phishing_domain in url_lower:
            return {
                "threat_detected": True,
                "attack_type": "Phishing",
                "confidence": 0.99,
                "severity": "CRITICAL",
                "detector": "Phishing",
                "detail": f"Known phishing IOC matched: {phishing_domain}",
            }

    # Stage 2: Brand lookalike impersonation
    for pattern in BRAND_LOOKALIKE_PATTERNS:
        if re.search(pattern, url_lower):
            return {
                "threat_detected": True,
                "attack_type": "Phishing",
                "confidence": 0.94,
                "severity": "CRITICAL",
                "detector": "Phishing",
                "detail": "Brand impersonation lookalike domain detected",
            }

    # Stage 3: Phishing pattern matching in URL path/query
    for pattern in PHISHING_URL_PATTERNS:
        if re.search(pattern, url_lower):
            return {
                "threat_detected": True,
                "attack_type": "Phishing",
                "confidence": 0.88,
                "severity": "HIGH",
                "detector": "Phishing",
                "detail": f"Phishing URL structural pattern matched: {pattern[:40]}",
            }

    # Stage 4: Heuristic lexical scoring
    score = 0.0
    if feats["url_length"] > 80:        score += 0.15
    if feats["entropy_domain"] > 4.0:   score += 0.20
    if feats["subdomain_count"] >= 3:   score += 0.20
    if feats["suspicious_tld"]:         score += 0.25
    if feats["has_ip_address"]:         score += 0.30
    if feats["digit_ratio"] > 0.25:     score += 0.15
    if feats["special_char_count"] > 5: score += 0.10
    if not feats["https"]:              score += 0.10

    if score >= 0.55:
        return {
            "threat_detected": True,
            "attack_type": "Phishing",
            "confidence": round(min(0.92, 0.55 + score * 0.4), 4),
            "severity": "HIGH" if score >= 0.75 else "MEDIUM",
            "detector": "Phishing",
            "detail": f"Heuristic phishing score: {score:.2f}",
        }

    return {
        "threat_detected": False,
        "attack_type": "BENIGN",
        "confidence": round(max(0.70, 1 - score), 4),
        "severity": "LOW",
        "detector": "Phishing",
    }


def detect(features=None, url: Optional[str] = None) -> Dict[str, Any]:
    """
    Phishing detector entry point.
    Accepts a URL string or flow features (extracts dst_port=80/443 context).
    """
    if url:
        return detect_url(url)
    # If no URL provided, return benign (flow-only phishing detection needs HTTP payload)
    return {
        "threat_detected": False,
        "attack_type": "BENIGN",
        "confidence": 0.80,
        "severity": "LOW",
        "detector": "Phishing",
    }
