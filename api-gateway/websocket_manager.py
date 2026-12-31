import asyncio
import json
import random
from typing import List
from fastapi import WebSocket
from datetime import datetime, timezone

class WebSocketManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        try:
            await websocket.accept()
            if websocket not in self.active_connections:
                self.active_connections.append(websocket)
            print(f"[WS] Client connected. Total active: {len(self.active_connections)}")
        except Exception as e:
            print(f"[WS] Connect error: {e}")

    def disconnect(self, websocket: WebSocket):
        try:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
                print(f"[WS] Client disconnected. Remaining: {len(self.active_connections)}")
        except Exception:
            pass

    async def broadcast(self, message: dict):
        disconnected = []
        # Copy list to prevent mutation during iteration
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)
        for conn in disconnected:
            self.disconnect(conn)

ws_manager = WebSocketManager()

async def generate_mock_threat_stream():
    """Background task to broadcast real-time threat telemetry every 3-5 seconds."""
    attack_types = ["DDoS", "Malware", "Phishing", "Brute Force", "Insider Threat", "Port Scan", "SQL Injection"]
    severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    sources = ["192.168.1.105", "45.33.32.156", "185.220.101.5", "10.0.0.88", "198.51.100.42", "203.0.113.19"]
    mitre_map = {
        "DDoS": "T1498",
        "Malware": "T1059",
        "Phishing": "T1566",
        "Brute Force": "T1110",
        "Insider Threat": "T1078",
        "Port Scan": "T1046",
        "SQL Injection": "T1190"
    }
    
    while True:
        try:
            await asyncio.sleep(4)
            if ws_manager.active_connections:
                attack = random.choice(attack_types)
                sev = random.choice(severities)
                score = random.randint(35, 98)
                payload = {
                    "event_type": "LIVE_THREAT_EVENT",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "data": {
                        "event_id": f"evt-{random.randint(1000, 9999)}",
                        "attack_type": attack,
                        "severity": sev,
                        "risk_score": score,
                        "confidence": round(random.uniform(0.75, 0.99), 2),
                        "source_ip": random.choice(sources),
                        "destination_ip": "10.0.0.1",
                        "mitre_technique_id": mitre_map.get(attack, "T1000"),
                        "status": "AUTO_RESPONDED" if score >= 81 else ("RECOMMENDED" if score >= 61 else "LOGGED")
                    }
                }
                await ws_manager.broadcast(payload)
        except asyncio.CancelledError:
            break
        except Exception as e:
            # Prevent background loop crash on unexpected error
            print(f"[WS Stream Warning] {e}")
            await asyncio.sleep(2)
