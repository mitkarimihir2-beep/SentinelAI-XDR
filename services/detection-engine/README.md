# Detection Engine

Microservice responsible for:
- Live network packet capture & PCAP parsing (Scapy / PyPcap)
- Real-time flow feature extraction (78+ statistical features based on CICIDS2017 schema)
- Multi-vector AI/ML detectors:
  - Intrusion Detection (Random Forest / XGBoost)
  - Malware Detection (File signature & behavioral classifier)
  - Phishing Detection (URL & email content NLP model)
  - DDoS Detection (Volume & rate anomaly detector)
  - Anomaly Detection (Isolation Forest / Autoencoder)
- Emitting standard detection payload `{ threat_detected, attack_type, confidence, severity }` to Redis Streams bus.
