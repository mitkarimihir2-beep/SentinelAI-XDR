# Technology Stack & Architectural Decision Records (ADRs)

---

## 1. Core Technology Selection

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Technology Stack Summary                        │
├─────────────────┬──────────────────────────────────────────────────────┤
│ Tier            │ Technologies                                         │
├─────────────────┼──────────────────────────────────────────────────────┤
│ Frontend        │ React 18, Vite, Vanilla CSS Tokens, Native WebSockets│
│ API Gateway     │ FastAPI (Python 3.11), Uvicorn, PyJWT                │
│ Microservices   │ Python 3.11 (FastAPI, Asyncio, Scikit-Learn, PyTorch)│
│ Event Bus       │ Redis 7 (Streams + Pub/Sub)                          │
│ Relational DB   │ PostgreSQL 16 (Users, Incidents, Playbooks, Audits)  │
│ Time-Series DB  │ TimescaleDB / PostgreSQL Hypertables (Packets/Logs)  │
│ LLM Engine      │ Ollama (Llama 3 / Mistral) / Async OpenAI/Groq REST  │
│ Orchestrator    │ Docker & Docker Compose                              │
└─────────────────┴──────────────────────────────────────────────────────┘
```

---

## 2. Architectural Decision Records (ADRs)

### ADR-01: Message Bus Choice — Redis Streams vs. Apache Kafka
- **Status**: Accepted
- **Context**: The platform requires high-throughput, low-latency event processing between the Detection Engine, Intelligence Engine, Decision Engine, and Response Orchestrator.
- **Decision**: Select **Redis 7 Streams + Pub/Sub**.
- **Rationale**:
  - Redis Streams delivers sub-millisecond event publishing and consumer group semantics.
  - Zero heavy Java/JVM dependency compared to Kafka, keeping single-command `docker-compose` resource consumption low (< 2 GB RAM total footprint for local demos).
  - Native support for real-time WebSocket fan-out via Pub/Sub channels.

### ADR-02: FastAPI for Microservices and API Gateway
- **Status**: Accepted
- **Context**: Need high-performance async HTTP endpoints, automatic OpenAPI documentation, and seamless Python ML model inference integration.
- **Decision**: Standardize all backend microservices on **FastAPI**.
- **Rationale**:
  - Native Python async (`async/await`) yields high concurrency.
  - Direct compatibility with PyTorch, Scikit-Learn, and Scapy without inter-process IPC overhead.
  - Automatic Pydantic schema validation for strict API data contracts.

### ADR-03: Relational + Time-Series Hybrid Database (PostgreSQL + TimescaleDB)
- **Status**: Accepted
- **Context**: The platform manages structured transactional data (users, playbooks, incidents) alongside high-frequency time-series telemetry (packet flows, log telemetry).
- **Decision**: Use **PostgreSQL 16** with **TimescaleDB hypertables**.
- **Rationale**:
  - Single database engine simplifies operations while supplying specialized time-series indexing and retention policies for threat hunting queries.
  - Full ACID compliance for incident resolution states and user access controls.

### ADR-04: Vanilla CSS Tokens vs. Utility CSS Frameworks
- **Status**: Accepted
- **Context**: The user interface must present a dark glassmorphism design with responsive micro-animations.
- **Decision**: Use **Vanilla CSS with CSS custom properties (variables)**.
- **Rationale**:
  - Provides total control over glassmorphism filters (`backdrop-filter`), cyber-theme color palettes, and custom dashboard animations without third-party utility bloat.
