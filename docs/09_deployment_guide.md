# SentinelAI XDR — Deployment & API Reference Guide

This guide provides instructions for deploying, launching, and integrating the **SentinelAI XDR Platform**.

---

## 🚀 Quick Launch Guide

### Prerequisites
- Python 3.10+
- Node.js 18+ and npm
- Windows PowerShell or Bash Terminal

### 1. Install Backend Dependencies
In the root project directory (`d:\Major_Project`):
```bash
pip install -r requirements.txt
pip install -r services/ai-copilot/requirements.txt
pip install -r services/threat-hunting/requirements.txt
pip install -r services/simulation-engine/requirements.txt
pip install -r services/reporting-service/requirements.txt
```

### 2. Install Frontend Dependencies
```bash
cd frontend
npm install
```

### 3. Start the Microservices Stack
In Terminal 1 (Root folder):
```bash
python scripts/run_local.py
```
*Starts 10 microservices on Ports 8000–8009.*

### 4. Start the React Dashboard
In Terminal 2 (`frontend` folder):
```bash
cd frontend
npm run dev
```
*Access the dashboard at **`http://localhost:3000`**.*

---

## 🌐 API Gateway Proxy Routes Reference

All microservices are accessible via the central API Gateway running on `http://localhost:8000`:

| Microservice | Gateway Proxy Route | Target Microservice Endpoint | Method |
|---|---|---|---|
| **Identity Service** | `/api/v1/auth/login` | `http://localhost:8001/login` | POST |
| **Identity Service** | `/api/v1/auth/register` | `http://localhost:8001/register` | POST |
| **Detection Engine** | `/api/v1/detect` | `http://localhost:8002/detect` | POST |
| **Intelligence Engine** | `/api/v1/intel/enrich` | `http://localhost:8003/enrich` | POST |
| **Decision Engine** | `/api/v1/decision/evaluate` | `http://localhost:8004/evaluate` | POST |
| **Response Orchestrator** | `/api/v1/response/execute` | `http://localhost:8005/execute` | POST |
| **AI Copilot** | `/api/v1/copilot/query` | `http://localhost:8006/query` | POST |
| **AI Copilot** | `/api/v1/copilot/explain` | `http://localhost:8006/explain` | POST |
| **Threat Hunting** | `/api/v1/hunting/query` | `http://localhost:8007/query` | POST |
| **Threat Hunting** | `/api/v1/hunting/sweep` | `http://localhost:8007/sweep` | POST |
| **Simulation Engine** | `/api/v1/simulation/scenarios` | `http://localhost:8008/scenarios` | GET |
| **Simulation Engine** | `/api/v1/simulation/trigger` | `http://localhost:8008/inject` | POST |
| **Reporting Service** | `/api/v1/reports/generate` | `http://localhost:8009/generate-report` | POST |
| **Reporting Service** | `/api/v1/reports/compliance` | `http://localhost:8009/compliance` | GET |
| **Reporting Service** | `/api/v1/reports/audit-logs` | `http://localhost:8009/audit-logs` | GET |

---

## ⚡ WebSocket Live Feed Contract

Connect to the live threat stream via WebSocket:
```ws
ws://localhost:8000/ws/threats
```
**Sample Broadcast Frame:**
```json
{
  "event_type": "THREAT_DETECTED",
  "timestamp": "2026-08-12T10:45:00Z",
  "data": {
    "event_id": "evt-sim-ddos",
    "attack_type": "DDoS",
    "source_ip": "45.33.32.156",
    "destination_ip": "10.0.0.5",
    "severity": "CRITICAL",
    "risk_score": 88,
    "confidence": 0.95,
    "status": "AUTO_RESPONDED"
  }
}
```
