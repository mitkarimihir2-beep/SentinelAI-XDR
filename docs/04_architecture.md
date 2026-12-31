# Platform Architecture & Runtime Data Pipeline — SentinelAI XDR

---

## 1. System Architecture Overview

SentinelAI XDR is built as a cloud-native microservice system communicating asynchronously over a high-throughput event message bus (Redis 7 Streams + Pub/Sub) and synchronously via FastAPI REST endpoints and WebSockets.

```
                           ┌─────────────────────────┐
                           │   React 18 Dashboard    │
                           │ (Vite, CSS Modules, WS) │
                           └────────────┬────────────┘
                                        │
                                HTTPS / WebSocket
                                        │
                                        ▼
                       ┌─────────────────────────────────┐
                       │       FastAPI API Gateway       │
                       │ (Auth Middleware, WS Proxy)     │
                       └────────────────┬────────────────┘
                                        │
┌────────────────┬──────────────┬───────┴────────┬──────────────┬────────────────┐
│                │              │                │              │                │
▼                ▼              ▼                ▼              ▼                ▼
Identity     Detection      Intelligence     Decision       AI Copilot      Simulation
Service      Engine         Engine           Engine         Engine          Engine
 (JWT)     (ML Ensemble)  (MITRE/GeoIP)   (Risk Matrix)   (LLM / RAG)    (Attack Lab)
                 │              │                │              │
                 └──────────────┴───────┬────────┴──────────────┘
                                        │ Redis Event Bus
                                        ▼
                             Response Orchestrator
                             (State-Machine Playbooks)
                                        │
                        ┌───────────────┼───────────────┐
                        ▼               ▼               ▼
                  Firewall Adapter Endpoint Adapter Notification Svc
                        │               │               │
                        ▼               ▼               ▼
                    Block IP       Kill Process    Email / Telegram
```

---

## 2. End-to-End Runtime Data Pipeline

The runtime pipeline processes every packet and system event through 12 sequential processing stages:

```
[1] Network / Event Capture (Scapy / Socket Ingestion)
     │
     ▼
[2] Packet Parser & Feature Extraction (78 CICIDS2017 features)
     │
     ▼
[3] Multi-Vector AI Detection Engine (Scikit-Learn / PyTorch classifiers)
     │ Output: { threat_detected: bool, attack_type: string, confidence: float, severity: string }
     ▼
[4] Threat Intelligence Engine (GeoIP lookup, Threat Feed IOC matching, MITRE T1078 mapping)
     │ Output: Enriched Threat Record
     ▼
[5] Threat Correlation Engine (Multi-event clustering, Attack Timeline construction)
     │
     ▼
[6] Risk Scoring Engine (Calculates Composite Risk Score 0–100)
     │
     ▼
[7] AI Decision Engine (Evaluates 5-tier Risk Matrix)
     │
     ├─── Score 0–20   (Ignore)    → Suppress event
     ├─── Score 21–40  (Log)       → Write to TimescaleDB event store
     ├─── Score 41–60  (Alert)     → Push real-time WS notification to Dashboard
     ├─── Score 61–80  (Recommend) → Push to Human Approval Queue in Response Center
     └─── Score 81–100 (Auto)      → Dispatch to Response Orchestrator
                                           │
                                           ▼
[8] Response Orchestrator (Executes specific state-machine Playbook)
     ├── Firewall Adapter   → Block IP via iptables / Host Firewall
     ├── Endpoint Adapter   → Terminate PID / Quarantine File
     └── Notification Svc   → Dispatch Email, Telegram, In-App WebSockets
                                           │
                                           ▼
[9] Threat Contained & Verification
     │
     ▼
[10] AI Incident Report Generator (Copilot summarizes timeline and action taken)
     │
     ▼
[11] Threat Hunting Database Indexing (Persists structured incident graph to DB)
     │
     ▼
[12] Analytics & Model Feedback Loop (Outcome logged for ML retraining pipeline)
```

---

## 3. Microservice Specifications

### 3.1 API Gateway (`api-gateway/`)
- Entry point for all HTTP requests and WebSocket connections.
- Validates JWT tokens against `identity-service`.
- Multiplexes internal WebSocket channels (`threat_feed`, `system_health`, `playbook_status`) to frontend clients.

### 3.2 Detection Engine (`services/detection-engine/`)
- Ingests raw network traffic or synthetic packets from `simulation-engine`.
- Runs 5 parallel classification sub-modules:
  1. **Network IDS Detector**: Scikit-Learn Random Forest trained on intrusion flow metrics.
  2. **Malware Detector**: File hash classifier & heuristic rule evaluator.
  3. **Phishing Detector**: NLP classifier for URL structure and email body text.
  4. **DDoS Detector**: Sliding-window packet rate and volume anomaly detector.
  5. **Anomaly Detector**: Isolation Forest for zero-day behavioral deviations.

### 3.3 Intelligence Engine (`services/intelligence-engine/`)
- Aggregates Threat Feeds (AbuseIPDB, AlienVault OTX, Abuse.ch) into a local Redis cache.
- Maps detected attack signatures to MITRE ATT&CK techniques (e.g. `T1078 - Valid Accounts`, `T1110 - Brute Force`, `T1498 - Network Denial of Service`).
- Resolves IP addresses to GeoIP country codes, ISP, and ASN metadata.

### 3.4 Decision Engine (`services/decision-engine/`)
- Implements the core 5-tier Risk Matrix:
  | Risk Score Range | Decision Action | Target Destination |
  |---|---|---|
  | 0 – 20 | Ignore | Log suppressed |
  | 21 – 40 | Log | TimescaleDB Event Store |
  | 41 – 60 | Alert | Live Threat Monitor WS |
  | 61 – 80 | Recommend Response | Response Center Approval Queue |
  | 81 – 100 | Auto Response | Response Orchestrator |

### 3.5 Response Orchestrator (`services/response-orchestrator/`)
- Manages state machines for 5 automated playbooks:
  1. **Brute Force Playbook**: `Detect` → `Block IP` → `Lock User Account` → `Generate Report` → `Notify Admin`.
  2. **Malware Playbook**: `Detect` → `Kill Process PID` → `Quarantine Hash` → `Disconnect Endpoint` → `Report`.
  3. **Phishing Playbook**: `Detect` → `Block Domain` → `Warn User` → `Save Evidence`.
  4. **DDoS Playbook**: `Detect` → `Apply Rate Limit` → `Add Firewall Rule` → `Monitor Traffic`.
  5. **Insider Threat Playbook**: `Detect` → `Disable User Account` → `Notify Admin` → `Preserve Logs`.

### 3.6 AI Security Copilot Engine (`services/ai-copilot/`)
- LLM service (Ollama Llama3 / Mistral or Groq/OpenAI REST client).
- Performs RAG over the structured SQL database and MITRE knowledge base.
- Provides interactive natural-language answers and generates executive PDF summaries.

### 3.7 Threat Hunting Engine (`services/threat-hunting/`)
- Provides fast time-series queries across historical events.
- Supports visual filter creation and natural-language query translation ("Show all devices communicating with malicious IPs in the past 30 days").

### 3.8 Simulation Engine (`services/simulation-engine/`)
- Generates synthetic attack payloads (Port Scan, SQLi, DDoS, Malware, Phishing, Insider Attack).
- Fires events into `detection-engine` to trigger the complete pipeline live.
