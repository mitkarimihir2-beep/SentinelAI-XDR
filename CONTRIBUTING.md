# Contributing to SentinelAI XDR

Thank you for contributing to **SentinelAI XDR**! To maintain production quality, academic integrity (IEEE standard), and hackathon excellence (SIH format), please follow these guidelines.

---

## 🏗️ Development Workflow

We follow an **8-Milestone Incremental Engineering Workflow**. Code submitted must align with the active milestone.

1. **Milestone Order**:
   - Milestone 1: Foundation & Planning (Docs, Schemas, Architecture)
   - Milestone 2: Core Platform (Gateway, Auth, UI Shell, Database, WebSockets)
   - Milestone 3: Detection Engine (ML Detectors, Feature Extraction)
   - Milestone 4: Intelligence Engine (Feeds, GeoIP, MITRE Mapping)
   - Milestone 5: Decision Engine (Risk Matrix)
   - Milestone 6: Response Orchestrator (Playbooks & Adapters)
   - Milestone 7: AI Copilot (LLM Q&A & Executive Summaries)
   - Milestone 8: Attack Simulation Lab (Synthetic Attack Generators)

2. **Branching & Commits**:
   - Format: `feature/m<milestone_number>-<feature-name>` (e.g. `feature/m3-detection-pipeline`)
   - Commit messages: `[M<number>] <Type>: <Description>` (e.g. `[M3] Feat: Add Scikit-Learn IDS classifier pipeline`)

---

## 🎨 Code Style & Quality Standards

- **Python (Backend & Microservices)**:
  - PEP 8 compliant formatting.
  - Type hints mandatory on all public function signatures (`typing.Dict`, `typing.List`, Pydantic models).
  - Asynchronous handlers (`async def`) preferred for FastAPI gateway and microservice handlers.

- **React (Frontend)**:
  - Clean component design with modern CSS tokens and glassmorphism styling.
  - React Query for async state; Native WebSocket client for real-time threat streaming.
  - Semantic HTML tags with unique IDs for automated testing.

- **Microservices Data Contract**:
  - Every event emitted by `detection-engine` MUST follow the schema:
    ```json
    {
      "event_id": "uuid",
      "timestamp": "ISO-8601",
      "threat_detected": true,
      "attack_type": "DDoS",
      "confidence": 0.95,
      "severity": "CRITICAL"
    }
    ```

---

## 🧪 Testing Requirements

- Unit tests must be placed in `tests/unit/` corresponding to the service modified.
- Every playbook modification in `services/response-orchestrator` must pass state machine transition tests in `tests/integration/test_playbooks.py`.
