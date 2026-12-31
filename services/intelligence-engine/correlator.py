"""
SentinelAI XDR - Threat Correlator & Attack Timeline Builder
Correlates security telemetry events across IPs, endpoints, and time windows
to construct unified Attack Timelines and assess multi-device impact.
"""

import time
from collections import defaultdict, deque
from typing import Dict, Any, List

# In-memory sliding window history of events per Source IP (sliding window of 100 events per IP)
_IP_EVENT_HISTORY: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
_TARGET_DEVICE_MAP: Dict[str, set] = defaultdict(set)


def record_event_telemetry(source_ip: str, destination_ip: str, attack_type: str, severity: str, timestamp: str):
    """Record event telemetry in sliding window memory for threat correlation."""
    event_summary = {
        "timestamp": timestamp,
        "attack_type": attack_type,
        "severity": severity,
        "destination_ip": destination_ip,
        "time": time.time()
    }
    _IP_EVENT_HISTORY[source_ip].append(event_summary)
    _TARGET_DEVICE_MAP[source_ip].add(destination_ip)


def get_attack_timeline(source_ip: str) -> List[Dict[str, Any]]:
    """
    Construct a chronological Attack Timeline for a source IP.

    Returns:
        List of timeline step objects.
    """
    history = list(_IP_EVENT_HISTORY[source_ip])
    if not history:
        return [
            {
                "step_number": 1,
                "step_name": "Initial Ingestion",
                "description": f"First security telemetry event recorded from {source_ip}.",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            }
        ]

    timeline = []
    for idx, evt in enumerate(history, 1):
        timeline.append({
            "step_number": idx,
            "step_name": f"Event #{idx}: {evt['attack_type']}",
            "description": f"{evt['attack_type']} pattern observed targeting destination {evt['destination_ip']} (Severity: {evt['severity']}).",
            "timestamp": evt["timestamp"]
        })
    return timeline


def correlate_threat(source_ip: str, attack_type: str, severity: str) -> Dict[str, Any]:
    """
    Correlate current threat against historical telemetry for this source IP.

    Returns:
        {
            "historical_event_count": int,
            "affected_device_count": int,
            "affected_devices": List[str],
            "multi_device_impact": bool,
            "lateral_movement_suspected": bool,
            "correlation_summary": str
        }
    """
    history = list(_IP_EVENT_HISTORY[source_ip])
    devices = list(_TARGET_DEVICE_MAP[source_ip])
    
    event_count = len(history) + 1
    device_count = max(len(devices), 1)
    multi_device = device_count > 1
    lateral_movement = multi_device and (attack_type in ["Brute Force", "Malware", "Insider Threat"])

    if multi_device:
        summary = f"Multiple Devices Affected ({device_count} targets)"
    elif event_count > 5:
        summary = f"High Frequency Repeated Attack ({event_count} incidents)"
    else:
        summary = "Single Target Incident"

    return {
        "historical_event_count": event_count,
        "affected_device_count": device_count,
        "affected_devices": devices if devices else ["10.0.0.1"],
        "multi_device_impact": multi_device,
        "lateral_movement_suspected": lateral_movement,
        "correlation_summary": summary
    }
