# REST & WebSocket API Specification — SentinelAI XDR

---

## 1. Authentication & Identity API (`/api/v1/auth`)

### `POST /api/v1/auth/login`
- **Description**: Authenticate user credentials and return JWT bearer token.
- **Request Body**:
  ```json
  {
    "username": "analyst@sentinel.ai",
    "password": "SecurePassword123!"
  }
  ```
- **Response `200 OK`**:
  ```json
  {
    "access_token": "eyJhbGciOiJIUzI1NiIsIn...",
    "refresh_token": "d7a89b...",
    "token_type": "bearer",
    "expires_in": 900,
    "user": {
      "id": "uuid-str",
      "username": "analyst",
      "role": "ANALYST"
    }
  }
  ```

---

## 2. Detection & Incidents API (`/api/v1/incidents`)

### `GET /api/v1/incidents`
- **Description**: Retrieve paginated list of security incidents.
- **Query Params**: `status`, `severity`, `limit`, `offset`
- **Response `200 OK`**:
  ```json
  {
    "total": 42,
    "items": [
      {
        "incident_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        "title": "Brute Force Attack Detected on Auth Endpoint",
        "attack_type": "Brute Force",
        "source_ip": "192.168.1.105",
        "severity": "CRITICAL",
        "confidence_score": 0.96,
        "risk_score": 88,
        "mitre_technique_id": "T1110",
        "status": "AUTO_RESPONDED",
        "created_at": "2026-07-28T22:00:00Z"
      }
    ]
  }
  ```

### `POST /api/v1/incidents/{incident_id}/approve-action`
- **Description**: Manual approval for recommended response (Risk Score 61–80).
- **Response `200 OK`**:
  ```json
  {
    "incident_id": "uuid-str",
    "status": "AUTO_RESPONDED",
    "action_executed": "BLOCK_IP",
    "playbook_status": "SUCCESS"
  }
  ```

---

## 3. Response Center API (`/api/v1/response`)

### `GET /api/v1/response/playbooks`
- **Description**: List available automated playbooks and execution metrics.
- **Response `200 OK`**:
  ```json
  [
    {
      "playbook_id": "pb-brute-force",
      "name": "Brute Force Containment",
      "vector": "Brute Force",
      "steps": ["Detect", "Block IP", "Lock Account", "Generate Report", "Notify Admin"],
      "enabled": true
    }
  ]
  ```

---

## 4. AI Security Copilot API (`/api/v1/copilot`)

### `POST /api/v1/copilot/chat`
- **Description**: Send natural language question to AI Security Copilot.
- **Request Body**:
  ```json
  {
    "query": "Why was IP 192.168.1.105 blocked?",
    "conversation_id": "conv-102"
  }
  ```
- **Response `200 OK`**:
  ```json
  {
    "answer": "IP 192.168.1.105 was blocked because it triggered 120 failed SSH authentication attempts within 30 seconds. This matched MITRE ATT&CK technique T1110 (Brute Force). The Decision Engine assigned a Risk Score of 88 (Critical), triggering the automated Brute Force Playbook which added a host firewall block rule at 22:00:05 UTC.",
    "sources": [
      { "type": "incident", "id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d" },
      { "type": "mitre", "id": "T1110" }
    ]
  }
  ```

---

## 5. Threat Hunting API (`/api/v1/hunting`)

### `POST /api/v1/hunting/query`
- **Description**: Search historical telemetry by IoC or natural language.
- **Request Body**:
  ```json
  {
    "time_range": "30d",
    "target_ip": "192.168.1.105",
    "nl_query": "Find all machines communicating with malicious IP 192.168.1.105"
  }
  ```
- **Response `200 OK`**:
  ```json
  {
    "matches": 3,
    "affected_devices": [
      { "ip": "10.0.0.12", "hostname": "workstation-01", "bytes_transferred": 45020 },
      { "ip": "10.0.0.15", "hostname": "db-server-02", "bytes_transferred": 1200 }
    ]
  }
  ```

---

## 6. Attack Simulation API (`/api/v1/simulation`)

### `POST /api/v1/simulation/trigger`
- **Description**: Inject synthetic attack into live detection pipeline.
- **Request Body**:
  ```json
  {
    "attack_type": "DDoS", -- Port Scan, SQLi, DDoS, Malware, Phishing, Insider Attack
    "intensity": "HIGH",
    "target_ip": "10.0.0.50"
  }
  ```
- **Response `202 Accepted`**:
  ```json
  {
    "simulation_id": "sim-8812",
    "status": "RUNNING",
    "injected_events": 500
  }
  ```

---

## 7. Real-Time WebSocket API (`ws://localhost:8000/ws/threats`)

- **Description**: Streaming real-time channel for live threats, system metrics, and playbook execution steps.
- **Frame Schema (Server → Client)**:
  ```json
  {
    "event_type": "NEW_THREAT_DETECTED",
    "timestamp": "2026-07-28T22:05:00Z",
    "data": {
      "incident_id": "uuid-str",
      "attack_type": "SQL Injection",
      "severity": "HIGH",
      "risk_score": 75,
      "source_ip": "45.33.32.156"
    }
  }
  ```
