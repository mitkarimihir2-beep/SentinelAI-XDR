"""
SentinelAI XDR - Intelligence Enricher Orchestrator
Transforms raw detection payloads into context-rich, enriched threat records.
"""

from typing import Dict, Any
from geoip_enricher import resolve_geoip
from threat_feeds import lookup_ioc
from mitre_mapper import map_mitre
from correlator import record_event_telemetry, correlate_threat, get_attack_timeline

def enrich_threat_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Transform raw detection payload into an enriched threat object.

    Example Transformation:
    Raw: { "threat_detected": True, "attack_type": "Brute Force", "confidence": 0.95, "severity": "CRITICAL", "source_ip": "192.168.1.105" }
    Enriched Summary: "Known Botnet · Critical · 95% · MITRE T1110 · Multiple Devices Affected"
    """
    src_ip = raw_event.get("source_ip", "0.0.0.0")
    dst_ip = raw_event.get("destination_ip", "10.0.0.1")
    attack_type = raw_event.get("attack_type", "Anomaly")
    confidence = raw_event.get("confidence", 0.85)
    severity = raw_event.get("severity", "HIGH")
    timestamp = raw_event.get("timestamp", "")

    # 1. GeoIP & ASN Enrichment
    geo_info = resolve_geoip(src_ip)

    # 2. Threat Feed & Botnet Lookup
    feed_info = lookup_ioc(src_ip)
    if not feed_info["match_found"] and raw_event.get("payload_hash"):
        feed_info = lookup_ioc(raw_event["payload_hash"])
    if not feed_info["match_found"] and raw_event.get("url"):
        feed_info = lookup_ioc(raw_event["url"])

    # 3. MITRE ATT&CK Mapping
    mitre_info = map_mitre(attack_type)

    # 4. Record Telemetry & Correlate Threat
    record_event_telemetry(src_ip, dst_ip, attack_type, severity, timestamp)
    corr_info = correlate_threat(src_ip, attack_type, severity)
    timeline = get_attack_timeline(src_ip)

    # 5. Construct Human & AI-Readable Summary Banner
    summary_parts = []
    if feed_info.get("known_botnet"):
        summary_parts.append(f"Known Botnet ({feed_info.get('botnet_name') or 'Malicious'})")
    elif feed_info.get("match_found"):
        summary_parts.append(f"Threat Feed Match ({feed_info.get('source_feed')})")
    else:
        summary_parts.append(f"Origin: {geo_info['country']}")

    summary_parts.append(f"Severity: {severity}")
    summary_parts.append(f"{int(confidence * 100)}% Confidence")
    summary_parts.append(f"MITRE {mitre_info['mitre_technique_id']}")

    if corr_info["multi_device_impact"]:
        summary_parts.append(f"Multiple Devices Affected ({corr_info['affected_device_count']})")
    else:
        summary_parts.append(corr_info["correlation_summary"])

    formatted_summary = " · ".join(summary_parts)

    # 6. Calculate Composite Risk Modifier
    base_risk = int(confidence * 100)
    if feed_info.get("known_botnet"):
        base_risk = min(100, base_risk + 10)
    if corr_info["lateral_movement_suspected"]:
        base_risk = min(100, base_risk + 15)

    return {
        "event_id": raw_event.get("event_id"),
        "timestamp": timestamp,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "threat_detected": raw_event.get("threat_detected", True),
        "attack_type": attack_type,
        "confidence": confidence,
        "severity": severity,
        "composite_risk_score": base_risk,
        "intelligence_summary": formatted_summary,
        "geoip": geo_info,
        "threat_feed": feed_info,
        "mitre_attack": mitre_info,
        "correlation": corr_info,
        "attack_timeline": timeline
    }
