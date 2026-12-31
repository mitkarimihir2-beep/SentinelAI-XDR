"""
SentinelAI XDR — Packet Capture Engine (M7)
Captures live network packets using PyShark/Scapy, extracts metadata,
stores in DB, and forwards to the Detection Engine pipeline.

Falls back gracefully to high-fidelity simulated packet streams when
Npcap/WinPcap is not available (ideal for demo environments).
"""

import random
import time
import uuid
import asyncio
import socket
from datetime import datetime
from typing import Optional

COMMON_PROTOCOLS = ["TCP", "UDP", "ICMP"]
COMMON_FLAGS = ["SYN", "ACK", "SYN-ACK", "FIN", "RST", "SYN-ACK-PSH"]

INTERNAL_IPS = [
    "10.0.0.1", "10.0.0.2", "10.0.0.5", "10.0.0.12",
    "10.0.0.15", "10.0.0.44", "192.168.1.10", "192.168.1.20"
]
EXTERNAL_IPS = [
    "192.168.1.105", "45.33.32.156", "198.51.100.42",
    "185.220.101.5", "91.108.4.1", "203.0.113.99", "198.18.0.1"
]

# Attack-pattern packet profiles
ATTACK_PROFILES = [
    {
        "attack_type": "DDoS",
        "src_ip": "45.33.32.156",
        "dst_ip": "10.0.0.5",
        "dst_port": 80,
        "protocol": "TCP",
        "flags": "SYN",
        "packet_size": random.randint(40, 60),
        "frequency": random.uniform(400, 600),
    },
    {
        "attack_type": "Brute Force",
        "src_ip": "192.168.1.105",
        "dst_ip": "10.0.0.1",
        "dst_port": 22,
        "protocol": "TCP",
        "flags": "SYN-ACK",
        "packet_size": random.randint(200, 400),
        "frequency": random.uniform(50, 120),
    },
    {
        "attack_type": "Port Scan",
        "src_ip": "198.51.100.42",
        "dst_ip": "10.0.0.12",
        "dst_port": random.randint(1, 1024),
        "protocol": "TCP",
        "flags": "SYN",
        "packet_size": random.randint(40, 80),
        "frequency": random.uniform(20, 60),
    },
    {
        "attack_type": "Malware",
        "src_ip": "10.0.0.12",
        "dst_ip": "185.220.101.5",
        "dst_port": 4444,
        "protocol": "TCP",
        "flags": "ACK",
        "packet_size": random.randint(500, 1200),
        "frequency": random.uniform(1, 5),
    }
]


class PacketCapture:
    """
    Network packet capture engine.
    Supports live capture (requires Npcap) and simulated packet generation.
    """

    def __init__(self, interface: str = None, use_simulation: bool = True):
        self.interface = interface
        self.use_simulation = use_simulation
        self._running = False
        self._captured_packets = []

    def _detect_interface(self) -> Optional[str]:
        """Auto-detect default network interface."""
        try:
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            return local_ip
        except Exception:
            return None

    def _try_live_capture(self):
        """Attempt live packet capture via Scapy. Requires Npcap on Windows."""
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP

            def packet_handler(pkt):
                if IP in pkt:
                    packet_meta = {
                        "packet_id": str(uuid.uuid4()),
                        "src_ip": pkt[IP].src,
                        "dst_ip": pkt[IP].dst,
                        "src_port": pkt.sport if hasattr(pkt, "sport") else None,
                        "dst_port": pkt.dport if hasattr(pkt, "dport") else None,
                        "protocol": pkt[IP].proto,
                        "flags": str(pkt[TCP].flags) if TCP in pkt else "N/A",
                        "packet_size": len(pkt),
                        "frequency": None,
                        "interface": self.interface or "auto",
                        "captured_at": datetime.utcnow().isoformat(),
                        "source": "LIVE_CAPTURE"
                    }
                    self._captured_packets.append(packet_meta)

            print("[PacketCapture] ✓ Npcap detected — starting live capture...")
            sniff(prn=packet_handler, store=False, count=50, timeout=10)
            return True

        except Exception as e:
            print(f"[PacketCapture] Npcap not available ({e}). Using simulated streams.")
            return False

    def generate_simulated_packet(self, attack_bias: float = 0.25) -> dict:
        """
        Generate a high-fidelity simulated packet for demo/testing.
        attack_bias: probability (0–1) of generating an attack-pattern packet.
        """
        if random.random() < attack_bias:
            profile = random.choice(ATTACK_PROFILES)
            return {
                "packet_id": str(uuid.uuid4()),
                "src_ip": profile["src_ip"],
                "dst_ip": profile["dst_ip"],
                "src_port": random.randint(1024, 65535),
                "dst_port": profile["dst_port"],
                "protocol": profile["protocol"],
                "flags": profile["flags"],
                "packet_size": profile["packet_size"],
                "flow_duration": round(random.uniform(0.001, 2.5), 4),
                "bytes_transferred": profile["packet_size"] * random.randint(1, 10),
                "frequency": profile["frequency"],
                "interface": "sim0",
                "captured_at": datetime.utcnow().isoformat(),
                "source": "SIMULATED",
                "attack_hint": profile["attack_type"]
            }
        else:
            # Normal benign traffic
            return {
                "packet_id": str(uuid.uuid4()),
                "src_ip": random.choice(INTERNAL_IPS),
                "dst_ip": random.choice(INTERNAL_IPS + ["8.8.8.8", "1.1.1.1"]),
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([80, 443, 22, 53, 3306, 5432]),
                "protocol": random.choice(COMMON_PROTOCOLS),
                "flags": random.choice(COMMON_FLAGS),
                "packet_size": random.randint(64, 1500),
                "flow_duration": round(random.uniform(0.01, 10.0), 4),
                "bytes_transferred": random.randint(64, 15000),
                "frequency": round(random.uniform(0.1, 20.0), 2),
                "interface": "sim0",
                "captured_at": datetime.utcnow().isoformat(),
                "source": "SIMULATED",
                "attack_hint": None
            }

    def capture_burst(self, count: int = 10, attack_bias: float = 0.3) -> list:
        """Capture or simulate a burst of 'count' packets and return them."""
        # Try live capture first
        if not self.use_simulation:
            success = self._try_live_capture()
            if success and self._captured_packets:
                pkts = self._captured_packets[:count]
                self._captured_packets = []
                return pkts

        # Fall back to simulation
        packets = [self.generate_simulated_packet(attack_bias) for _ in range(count)]
        return packets

    def extract_features(self, packet: dict) -> dict:
        """
        Extract CICIDS2017-style ML features from a packet metadata dict.
        Returns a feature vector ready for Detection Engine input.
        """
        return {
            "src_ip": packet.get("src_ip", "0.0.0.0"),
            "dst_ip": packet.get("dst_ip", "0.0.0.0"),
            "src_port": packet.get("src_port", 0) or 0,
            "dst_port": packet.get("dst_port", 80) or 80,
            "protocol": packet.get("protocol", "TCP"),
            "flags": packet.get("flags", ""),
            "flow_duration": packet.get("flow_duration", 0.0) or 0.0,
            "fwd_packet_length_max": packet.get("packet_size", 0) or 0,
            "fwd_packet_length_mean": packet.get("packet_size", 0) or 0,
            "bwd_packet_length_max": int((packet.get("packet_size", 0) or 0) * 0.8),
            "bwd_packet_length_mean": int((packet.get("packet_size", 0) or 0) * 0.7),
            "flow_bytes_per_second": round(
                (packet.get("bytes_transferred", 0) or 0) /
                max(packet.get("flow_duration", 1.0) or 1.0, 0.001), 2
            ),
            "flow_packets_per_second": packet.get("frequency", 0.0) or 0.0,
            "fwd_iat_mean": round(1.0 / max(packet.get("frequency", 1.0) or 1.0, 0.001), 4),
            "bwd_iat_mean": round(1.2 / max(packet.get("frequency", 1.0) or 1.0, 0.001), 4),
            "syn_flag_count": 1 if "SYN" in (packet.get("flags", "") or "") else 0,
            "ack_flag_count": 1 if "ACK" in (packet.get("flags", "") or "") else 0,
            "fin_flag_count": 1 if "FIN" in (packet.get("flags", "") or "") else 0,
            "rst_flag_count": 1 if "RST" in (packet.get("flags", "") or "") else 0,
            "total_length_of_fwd_packets": packet.get("bytes_transferred", 0) or 0,
        }
