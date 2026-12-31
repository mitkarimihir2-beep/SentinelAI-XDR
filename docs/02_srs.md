# Software Requirements Specification (SRS) — SentinelAI XDR

**Standard**: IEEE 830 / ISO/IEC/IEEE 29148:2018 Compliant  
**Project**: SentinelAI XDR — AI-Powered Autonomous Cyber Defense Platform  
**Version**: 1.0.0-M1  

---

## 1. Introduction

### 1.1 Purpose
This document specifies the software requirements for **SentinelAI XDR**, an Extended Detection and Response platform designed to operate as an autonomous AI Security Operations Center (AI-SOC).

### 1.2 Document Conventions
- **REQ-F-XX**: Functional Requirement identifier.
- **REQ-NF-XX**: Non-Functional Requirement identifier.
- **Priority**: High (H), Medium (M), Low (L).

---

## 2. Overall Description

### 2.1 Product Perspective
SentinelAI XDR is a distributed, microservice-architected security platform consisting of a React UI, FastAPI Gateway, Redis Streams Event Bus, PostgreSQL/TimescaleDB databases, and 10 specialized microservices.

### 2.2 User Classes and Characteristics
1. **SOC Administrator (Admin)**: Full administrative rights, user management, system settings, playbook configuration.
2. **Tier-2 Security Analyst (Analyst)**: Threat hunting, incident review, approval queue processing, manual response execution.
3. **Auditor / Management**: Executive dashboard access, report generation, audit log inspection.
4. **Automated System Agent**: Non-human identity executing autonomous playbooks and detection models.

---

## 3. Specific Requirements

### 3.1 Functional Requirements

#### 3.1.1 Authentication & User Management (Identity Service)
- **REQ-F-01 [H]**: The system shall authenticate users via JWT access tokens (15-min lifespan) and refresh tokens (7-day lifespan).
- **REQ-F-02 [H]**: The system shall enforce Role-Based Access Control (RBAC) across all API endpoints (Admin, Analyst, Auditor).
- **REQ-F-03 [M]**: The system shall log all user authentication attempts, role modifications, and policy changes to an immutable audit table.

#### 3.1.2 Packet Capture & AI Detection Engine
- **REQ-F-04 [H]**: The engine shall ingest network traffic, parse PCAP streams, and extract 78 statistical flow features (compatible with CICIDS2017 feature standards).
- **REQ-F-05 [H]**: The engine shall classify threats into 5 vectors: Intrusion Detection, Malware, Phishing, DDoS, and Anomaly Detection.
- **REQ-F-06 [H]**: The engine shall emit standard detection events containing `{ threat_detected, attack_type, confidence, severity }` within < 100ms of packet arrival.

#### 3.1.3 Intelligence & Context Enrichment
- **REQ-F-07 [H]**: The Intelligence Engine shall enrich detections with GeoIP location, ASN, Threat Feed IOC records, and MITRE ATT&CK technique IDs (e.g., T1078, T1110).
- **REQ-F-08 [M]**: The system shall correlate multiple events from identical IP addresses or endpoints into a unified Attack Timeline.

#### 3.1.4 Risk Scoring & Decision Engine
- **REQ-F-09 [H]**: The Decision Engine shall compute a composite Risk Score (0–100) using threat severity, confidence, asset criticality, and historical incident frequency.
- **REQ-F-10 [H]**: The engine shall evaluate actions against the Risk Matrix:
  - 0–20: Ignore
  - 21–40: Log
  - 41–60: Alert
  - 61–80: Recommend Response (Human Approval Queue)
  - 81–100: Auto Response (Triggers Response Orchestrator)

#### 3.1.5 Response Orchestration
- **REQ-F-11 [H]**: The Response Orchestrator shall execute explicit state-machine playbooks for:
  - **Brute Force**: Block IP → Lock User → Generate Report → Notify Admin.
  - **Malware**: Kill Process → Quarantine File → Disconnect Endpoint → Report.
  - **Phishing**: Block Domain → Warn User → Save Evidence.
  - **DDoS**: Rate Limit → Firewall Rule → Continue Monitoring.
  - **Insider Threat**: Disable Account → Notify Admin → Preserve Logs.
- **REQ-F-12 [H]**: Adapters shall interface with simulated/system firewalls and process managers to execute blocks/kills.

#### 3.1.6 AI Copilot Engine
- **REQ-F-13 [H]**: The AI Copilot shall accept natural language queries and provide explanations grounded in real DB incident data (e.g., "Why was IP 192.168.1.50 blocked?").
- **REQ-F-14 [M]**: The Copilot shall generate executive-level daily/weekly attack summaries on demand.

#### 3.1.7 Threat Hunting & Analytics
- **REQ-F-15 [H]**: The Threat Hunting module shall allow analysts to run structured and NL queries across historical event telemetry (e.g., searching by SHA-256 or malicious IP over 30 days).

#### 3.1.8 Attack Simulation Lab
- **REQ-F-16 [H]**: The Simulation Engine shall generate synthetic attack traffic (Port Scan, SQLi, DDoS, Malware, Phishing, Insider Attack) to validate the end-to-end detection-to-response pipeline live.

---

### 3.2 Non-Functional Requirements

#### 3.2.1 Performance Requirements
- **REQ-NF-01 [H]**: End-to-end pipeline latency from packet detection to automated firewall execution shall not exceed **2.0 seconds** for Auto-Response incidents.
- **REQ-NF-02 [H]**: API Gateway response times shall be < 50ms for standard REST endpoints.
- **REQ-NF-03 [H]**: The real-time WebSocket connection shall support up to 500 concurrent threat feed messages per second to the React Dashboard.

#### 3.2.2 Security Requirements
- **REQ-NF-04 [H]**: All passwords shall be hashed using Bcrypt (cost factor 12).
- **REQ-NF-05 [H]**: API communication across services shall use TLS 1.3 / HTTPS.
- **REQ-NF-06 [H]**: Secrets and API keys must be injected via environment variables (`.env`), never hardcoded.

#### 3.2.3 Reliability & Availability
- **REQ-NF-07 [M]**: Microservices shall recover automatically via Docker Compose healthchecks and restart policies.
