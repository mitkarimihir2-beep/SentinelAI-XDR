# Intelligence Engine

Microservice responsible for:
- Threat Intelligence feed aggregation (AbuseIPDB, AlienVault OTX, Abuse.ch)
- GeoIP enrichment & ASN metadata resolution
- MITRE ATT&CK technique mapping (e.g. T1078, T1110)
- Known Malware & Known Botnet IP/hash lookup
- Event correlation & attack timeline construction
- Computing baseline contextual risk factors
