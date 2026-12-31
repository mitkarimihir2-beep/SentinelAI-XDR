# SentinelAI XDR — AI-Powered Autonomous Cyber Defense Platform

> **Extended Detection and Response (XDR) & AI Security Operations Center (AI-SOC)**
> 
> *Designed for Smart India Hackathon (SIH), IEEE-paper standards, and Production Enterprise Security Architecture.*

---

## 🛡️ Executive Summary

**SentinelAI XDR** is a comprehensive, enterprise-grade AI Security Operations Center (AI-SOC) platform engineered to replace fragmented legacy Intrusion Detection Systems (IDS). By integrating continuous packet capture, machine-learning-driven multi-vector detection, real-time threat intelligence enrichment, dynamic risk scoring, state-machine response playbooks, an interactive AI Copilot, threat hunting, and automated attack simulation, SentinelAI XDR achieves end-to-end threat lifecycle containment within seconds.

---

## 🏗️ High-Level Platform Architecture

```
                                SentinelAI XDR Platform

                                  ┌──────────────────┐
                                  │ React Dashboard  │
                                  └────────┬─────────┘
                                           │
                                 HTTPS / WebSocket
                                           │
                                           ▼
                           ┌──────────────────────────────┐
                           │   FastAPI API Gateway        │
                           └──────────────┬───────────────┘
                                          │
 ┌──────────────┬───────────────┼─────────┴────────────┬──────────────┐
 ▼              ▼               ▼                      ▼              ▼
Identity    Detection       Decision              Intelligence    AI Copilot
Service     Engine          Engine                Engine          Engine
                                │
                                ▼
                       Response Orchestrator
                                │
         ┌──────────────────────┼──────────────────────┐
         ▼                      ▼                      ▼
   Firewall Adapter       Endpoint Adapter       Notification Svc
         │                      │                      │
         ▼                      ▼                      ▼
     Block IP              Kill Process           Email / Telegram / Web
```

### Full Runtime Pipeline

```
Internet Traffic
  → Packet Capture Engine
  → Packet Parser
  → Feature Extraction
  → AI Detection Engine
  → Threat Intelligence Engine
  → Threat Correlation Engine
  → Risk Scoring Engine
  → AI Decision Engine
  → [Branches based on Risk Score:]
       ├── Monitor (0-40)       → Dashboard Logging
       ├── Recommend (41-80)    → Approval Queue (Human-in-the-Loop)
       └── Auto Response (81+) → Response Orchestrator
                                   ├── Firewall Adapter   → Block IP
                                   ├── Endpoint Adapter   → Kill Process / Quarantine
                                   ├── Notification Svc   → Email / Telegram / Web Push
                                   ├── Threat Contained
                                   ├── AI Incident Report
                                   ├── Dashboard + Security Copilot
                                   ├── Threat Hunting Database
                                   └── Analytics & Feedback Loop (Model Retraining Input)
```

---

## 🧩 Microservices Architecture

| Service / Directory | Technology | Purpose |
|---|---|---|
| `frontend/` | React, Vite, CSS, WebSocket | Real-time AI-SOC Dashboard with 16 integrated modules |
| `api-gateway/` | FastAPI, Python 3.11 | Central API Gateway, Router, WebSocket Proxy, Auth Middleware |
| `services/identity-service/` | FastAPI, PyJWT, SQLAlchemy | User authentication, RBAC, session tokens, audit logging |
| `services/detection-engine/` | Python, Scikit-Learn, PyTorch | Multi-vector ML detectors (IDS, Malware, Phishing, DDoS, Anomaly) |
| `services/intelligence-engine/` | FastAPI, Redis Streams | Threat feeds, GeoIP, MITRE ATT&CK mapping, threat correlation |
| `services/decision-engine/` | FastAPI, Rule Engine | 5-tier Risk Matrix (Ignore, Log, Alert, Recommend, Auto-Response) |
| `services/response-orchestrator/` | Python, Async State Machine | 5 Automated Playbooks (Brute Force, Malware, Phishing, DDoS, Insider) |
| `services/ai-copilot/` | Python, LangChain/Ollama | LLM-powered NL Q&A, incident explanations, executive reporting |
| `services/notification-service/` | Python, Jinja2, Webhooks | Real-time alerts via Email, Telegram, WebSockets, Web Push |
| `services/reporting-service/` | Python, ReportLab | Exportable PDF / CSV incident reports and executive summaries |
| `services/threat-hunting/` | Python, SQL / Time-Series | Structured & Natural Language query engine over historical logs |
| `services/simulation-engine/` | Python, Scapy / Async HTTP | Synthetic attack lab (Port Scan, SQLi, DDoS, Malware, Phishing, Insider) |

---

## 📂 Repository Structure

```
SentinelAI-XDR/
├── frontend/                     # React UI (16 views/modules)
├── api-gateway/                  # FastAPI API Gateway & WebSocket Router
├── services/                     # Microservice Directory
│   ├── identity-service/         # Authentication & RBAC
│   ├── detection-engine/         # AI/ML Packet & Log Detectors
│   ├── intelligence-engine/      # Threat Intel & MITRE ATT&CK Mapping
│   ├── decision-engine/          # Risk Scoring & Matrix Engine
│   ├── response-orchestrator/   # Playbook Execution Engine & Adapters
│   ├── ai-copilot/              # Security Copilot LLM Service
│   ├── notification-service/     # Multichannel Alert Dispatcher
│   ├── reporting-service/        # PDF/CSV Report Generation Service
│   ├── threat-hunting/           # Query Builder & Log Search Engine
│   └── simulation-engine/        # Attack Generator for Live Demos
├── shared/                       # Shared Data Models & Schemas
├── database/                     # PostgreSQL Migrations & Timescale Schemas
├── datasets/                     # Training Datasets & PCAP samples
├── docker/                       # Docker Compose configs & Dockerfiles
├── docs/                         # Milestone Documentation Suite
├── tests/                        # Unit, Integration, & E2E Tests
└── scripts/                      # Build, Setup, & Seed Scripts
```

---

## 📚 Documentation Index (`/docs`)

All planning and engineering specifications are located in `/docs`:
- [`01_problem_statement_and_sih_mapping.md`](docs/01_problem_statement_and_sih_mapping.md): Problem Statement & SIH Mapping
- [`02_srs.md`](docs/02_srs.md): IEEE 830 Software Requirements Specification
- [`03_literature_review.md`](docs/03_literature_review.md): Academic & Industry Literature Review
- [`04_architecture.md`](docs/04_architecture.md): Microservices Architecture & Data Pipelines
- [`05_tech_stack.md`](docs/05_tech_stack.md): Technology Stack & Architectural Decision Records (ADRs)
- [`06_database_schema.md`](docs/06_database_schema.md): Relational DDL & Time-Series Schemas
- [`07_api_design.md`](docs/07_api_design.md): OpenAPI / REST Contracts & WebSocket Specs
- [`08_ui_ux_design.md`](docs/08_ui_ux_design.md): Frontend Module Specifications & Wireframes

---

## 🗺️ 8-Milestone Roadmap

- [x] **Milestone 1: Foundation & Planning** — Documentation, Architecture, API/DB Schemas, Repository Skeleton
- [ ] **Milestone 2: Core Platform** — Auth, Gateway, Database, WebSockets, React UI Shell
- [ ] **Milestone 3: Detection Engine** — Multi-vector ML Detectors & Event Emitter
- [ ] **Milestone 4: Intelligence Engine** — Threat Intel, GeoIP, MITRE Mapping & Correlation
- [ ] **Milestone 5: Decision Engine** — Risk Matrix & Action Evaluation
- [ ] **Milestone 6: Response Orchestrator** — Playbooks (Brute Force, Malware, Phishing, DDoS, Insider) & Adapters
- [ ] **Milestone 7: AI Copilot** — LLM-backed Security Assistant & Report Generator
- [ ] **Milestone 8: Simulation Lab & Demo** — Synthetic Attack Generator & Live Demo Pipeline Validation

---

## 🚀 Quick Start (Milestone 1)

View architecture and system design specs:
```bash
# Explore docs
ls docs/
```

---

## 📜 License & Copyright

Designed for **Smart India Hackathon** and IEEE Publication. All Rights Reserved.
