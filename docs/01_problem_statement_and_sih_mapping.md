# Problem Statement & SIH Problem-Statement Mapping

## 1. Problem Statement Definition

### 1.1 The Cyber Defense Crisis in Modern Enterprise SOCs
Modern Security Operations Centers (SOCs) face an existential crisis driven by three compounding factors:
1. **Extreme Alert Fatigue**: Traditional Intrusion Detection Systems (IDS) and Security Information and Event Management (SIEM) tools produce tens of thousands of alerts daily. Over 70% of these alerts are false positives or low-priority noise, leading to analyst burnout and missed critical signals.
2. **Detection-Response Lag (MTTD & MTTR)**: Legacy security stacks operate in silos. An alert detected by a packet sniffer requires manual investigation by a Tier-1 analyst, escalation to Tier-2, enrichment via external threat intelligence, and manual firewall/endpoint policy modification. This results in Mean Time to Detect (MTTD) of hours and Mean Time to Respond (MTTR) of days, whereas modern ransomware and botnets compromise enterprise networks within seconds.
3. **Fragmented Security Stack**: Security teams must navigate disconnected interfaces for network intrusion, endpoint detection, threat intelligence feeds, incident ticketing, and reporting, creating critical blind spots across attack vectors.

### 1.2 The Paradigm Shift: Reframing from IDS to AI-SOC (XDR)
SentinelAI XDR shifts the defense paradigm away from passive alert logging:
- ❌ **Legacy IDS**: Passive packet capture that outputs static alert logs to a crowded dashboard.
- ✅ **SentinelAI XDR (AI-SOC)**: An autonomous, AI-driven Extended Detection & Response platform that connects multi-vector detection (network, endpoint, web, phishing), real-time threat intelligence enrichment, dynamic risk scoring, state-machine automated response playbooks, an interactive AI Copilot, threat hunting, and predictive analytics in a single unified pipeline.

---

## 2. SIH (Smart India Hackathon) Problem Statement Alignment

| SIH Domain Requirement | Traditional System Limitations | SentinelAI XDR Solution & Implementation |
|---|---|---|
| **Real-Time Threat Detection** | Rule-only packet inspection fails against zero-day anomalies and encrypted payloads. | Multi-vector ML ensemble models (IDS, Malware, Phishing, DDoS, Anomaly) processing high-rate telemetry via async queues. |
| **Autonomous Incident Response** | Manual firewall/endpoint configuration causes critical delay. | State-machine response playbooks executing automated IP blocking, process termination, account locking, and domain quarantine. |
| **Threat Intelligence Integration** | Feeds are stored statically and require manual IP lookup. | Automated threat feed aggregation (AbuseIPDB, AlienVault OTX), GeoIP resolution, and MITRE ATT&CK technique mapping (e.g. T1078, T1110). |
| **Explainable AI & Analyst Assistance** | Black-box ML models offer no reasoning for generated alerts. | LLM-backed AI Copilot providing natural-language reasoning ("Why was IP X blocked?") and executive incident summaries. |
| **Threat Hunting & Historical Visibility** | Search across raw logs is slow and requires complex SQL/Lucene queries. | Dedicated Threat Hunting engine with visual query builder and NL-to-Query translation. |
| **Demonstrable Live Security Validation** | Static mockups or scripted demos with fake data. | Built-in Attack Simulation Lab generating real synthetic attack vectors (Port Scan, SQLi, DDoS, Malware, Phishing) flowing through the live detection-to-response pipeline. |

---

## 3. Scope & System Boundaries

### In-Scope Capabilities
1. **Multi-Vector Detection**: Network IDS, Malware signatures/behavior, Phishing URL/email NLP, DDoS rate anomalies, statistical payload anomalies.
2. **Contextual Enrichment & Intelligence**: GeoIP lookup, Threat feed IOC matching, MITRE ATT&CK taxonomy alignment, attack timeline construction.
3. **Risk Scoring Engine**: 5-tier risk matrix (Ignore [0–20], Log [21–40], Alert [41–60], Recommend [61–80], Auto-Response [81–100]).
4. **Automated Response Playbooks**: Sequenced execution for Brute Force, Malware, Phishing, DDoS, and Insider Threat vectors.
5. **AI Copilot**: NL queries, root cause analysis, executive reporting, security remediation advice.
6. **Threat Hunting**: Historical log sweeping, machine communication graphs, IoC matching.
7. **Attack Simulation Lab**: On-demand attack execution for live judge evaluation and pipeline validation.

### Out-of-Scope (Future Enterprise Modules)
- Hardware-level physical TAP appliance design (simulated via virtual network interfaces).
- Commercial cloud SIEM migration integrations (AWS GuardDuty native connectors).
