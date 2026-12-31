"""
SentinelAI XDR - Risk Matrix and Action Evaluator
Computes the composite risk score (0-100) and maps it to target actions:
 - 0-20: IGNORE
 - 21-40: LOG
 - 41-60: ALERT
 - 61-80: RECOMMEND_RESPONSE
 - 81-100: AUTO_RESPONSE
"""

from typing import Dict, Any, Tuple
from asset_registry import get_asset_info

# Base Risk mapping by Severity
BASE_SEVERITY_RISK = {
    "CRITICAL": 75,
    "HIGH": 55,
    "MEDIUM": 35,
    "LOW": 15
}

# Action thresholds
THRESHOLDS = [
    (81, "AUTO_RESPONSE"),
    (61, "RECOMMEND_RESPONSE"),
    (41, "ALERT"),
    (21, "LOG"),
    (0, "IGNORE")
]

def calculate_risk_and_action(enriched_event: Dict[str, Any]) -> Tuple[int, str, str]:
    """
    Compute context-aware composite risk score (0-100) and decide action path.

    Risk Calculation:
      base_risk = BASE_SEVERITY_RISK[severity] * confidence
      + asset_criticality_modifier (up to +20 or -10)
      + threat_feed_modifier (+10 if match found)
      + lateral_movement_modifier (+15 if lateral movement suspected)

    Returns:
        Tuple[risk_score, action_path, recommended_playbook]
    """
    severity = enriched_event.get("severity", "MEDIUM").upper()
    confidence = enriched_event.get("confidence", 0.85)
    dst_ip = enriched_event.get("destination_ip", "10.0.0.1")
    attack_type = enriched_event.get("attack_type", "Anomaly")

    # 1. Base Risk Calculation
    base_val = BASE_SEVERITY_RISK.get(severity, 35)
    raw_score = base_val * confidence

    # 2. Asset Criticality Modifier
    asset_info = get_asset_info(dst_ip)
    asset_modifier = asset_info.get("risk_modifier", 0)

    # 3. Threat Feed Modifier
    feed_info = enriched_event.get("threat_feed", {})
    feed_modifier = 10 if feed_info.get("match_found") else 0

    # 4. Correlation Modifier
    corr_info = enriched_event.get("correlation", {})
    lateral_modifier = 15 if corr_info.get("lateral_movement_suspected") else 0

    # 5. Composite Risk Score
    composite_score = int(raw_score + asset_modifier + feed_modifier + lateral_modifier)
    composite_score = max(0, min(100, composite_score))  # Clamp to 0-100

    # 6. Map to Target Action Path
    action_path = "IGNORE"
    for threshold, action in THRESHOLDS:
        if composite_score >= threshold:
            action_path = action
            break

    # 7. Select Recommended Playbook if applicable
    recommended_playbook = None
    if action_path in ("RECOMMEND_RESPONSE", "AUTO_RESPONSE"):
        recommended_playbook = f"pb-{attack_type.lower().replace(' ', '-')}"

    return composite_score, action_path, recommended_playbook
