"""
SentinelAI XDR — Intelligence Engine Unit Tests
Tests GeoIP resolution, Threat Feed IOC matching, MITRE ATT&CK mapping, and event enrichment.
Run with: pytest tests/unit/test_intelligence_engine.py -v
"""

import sys
import os
import pytest

# Add intelligence engine to sys path
sys.path.insert(0, os.path.abspath("services/intelligence-engine"))

from geoip_enricher import resolve_geoip, is_private_ip
from threat_feeds import lookup_ioc
from mitre_mapper import map_mitre
from correlator import record_event_telemetry, correlate_threat, get_attack_timeline
from enricher import enrich_threat_event

class TestGeoIPEnricher:
    def test_private_ip_detection(self):
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("10.0.0.5") is True
        assert is_private_ip("127.0.0.1") is True
        assert is_private_ip("45.33.32.156") is False

    def test_known_public_ip_resolution(self):
        geo = resolve_geoip("45.33.32.156")
        assert geo["country"] == "United States"
        assert geo["country_code"] == "US"
        assert "Linode" in geo["asn"]

    def test_tor_exit_node_detection(self):
        geo = resolve_geoip("185.220.101.5")
        assert geo["is_tor"] is True
        assert geo["country_code"] == "DE"

class TestThreatFeeds:
    def test_known_botnet_ip_lookup(self):
        feed = lookup_ioc("192.168.1.105")
        assert feed["match_found"] is True
        assert feed["known_botnet"] is True
        assert feed["botnet_name"] == "Mirai-v2"

    def test_known_malware_hash_lookup(self):
        feed = lookup_ioc("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        assert feed["match_found"] is True
        assert "Cobalt" in feed["threat_actor"]

    def test_clean_ip_lookup(self):
        feed = lookup_ioc("8.8.8.8")
        assert feed["match_found"] is False
        assert feed["known_botnet"] is False

class TestMitreMapper:
    def test_brute_force_mitre_mapping(self):
        mitre = map_mitre("Brute Force")
        assert mitre["mitre_technique_id"] == "T1110"
        assert mitre["tactic"] == "Credential Access"

    def test_ddos_mitre_mapping(self):
        mitre = map_mitre("DDoS")
        assert mitre["mitre_technique_id"] == "T1498"
        assert mitre["tactic"] == "Impact"

    def test_malware_mitre_mapping(self):
        mitre = map_mitre("Malware")
        assert mitre["mitre_technique_id"] == "T1059"

class TestCorrelator:
    def test_single_event_correlation(self):
        ip = "198.51.100.42"
        record_event_telemetry(ip, "10.0.0.1", "Port Scan", "MEDIUM", "2026-07-31T00:00:00Z")
        corr = correlate_threat(ip, "Port Scan", "MEDIUM")
        assert corr["affected_device_count"] == 1
        assert corr["multi_device_impact"] is False

    def test_multi_device_lateral_movement(self):
        ip = "192.168.1.200"
        record_event_telemetry(ip, "10.0.0.10", "Brute Force", "HIGH", "2026-07-31T00:00:00Z")
        record_event_telemetry(ip, "10.0.0.20", "Brute Force", "HIGH", "2026-07-31T00:01:00Z")
        corr = correlate_threat(ip, "Brute Force", "HIGH")
        assert corr["affected_device_count"] == 2
        assert corr["multi_device_impact"] is True
        assert corr["lateral_movement_suspected"] is True

class TestEnricher:
    def test_full_threat_enrichment_transformation(self):
        raw = {
            "event_id": "evt-test-999",
            "timestamp": "2026-07-31T00:00:00Z",
            "source_ip": "192.168.1.105",
            "destination_ip": "10.0.0.1",
            "threat_detected": True,
            "attack_type": "Brute Force",
            "confidence": 0.95,
            "severity": "CRITICAL"
        }
        enriched = enrich_threat_event(raw)
        
        assert "intelligence_summary" in enriched
        assert "Known Botnet" in enriched["intelligence_summary"]
        assert "MITRE T1110" in enriched["intelligence_summary"]
        assert enriched["composite_risk_score"] >= 90
        assert enriched["mitre_attack"]["mitre_technique_id"] == "T1110"
        assert enriched["geoip"]["is_private"] is True
