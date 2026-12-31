# Database Schema & Entity Design — SentinelAI XDR

---

## 1. Entity Relationship Overview

```
 ┌───────────────┐           ┌──────────────────┐           ┌──────────────────┐
 │     Users     │1         *│  User_Sessions   │           │ Threat_Intel_IOCs│
 ├───────────────┤───────────┼──────────────────┤           ├──────────────────┤
 │ user_id (PK)  │           │ session_id (PK)  │           │ ioc_id (PK)      │
 │ email         │           │ user_id (FK)     │           │ indicator        │
 │ password_hash │           │ token_hash       │           │ ioc_type         │
 │ role          │           │ ip_address       │           │ threat_score     │
 └───────┬───────┘           └──────────────────┘           └──────────────────┘
         │1                                                          
         │                                                           
         │*                                                          
 ┌───────┴───────┐           ┌──────────────────┐           ┌──────────────────┐
 │  Audit_Logs   │           │    Incidents     │1         *│ Incident_Timeline│
 ├───────────────┤           ├──────────────────┤───────────┼──────────────────┤
 │ log_id (PK)   │           │ incident_id (PK) │           │ timeline_id (PK) │
 │ user_id (FK)  │           │ attack_type      │           │ incident_id (FK) │
 │ action        │           │ severity         │           │ step_name        │
 │ timestamp     │           │ risk_score       │           │ status           │
 └───────────────┘           │ status           │           └──────────────────┘
                             └────────┬─────────┘
                                      │1
                                      │
                                      │*
                             ┌────────┴─────────┐
                             │ Playbook_Execs   │
                             ├──────────────────┤
                             │ exec_id (PK)     │
                             │ incident_id (FK) │
                             │ playbook_name    │
                             │ action_taken     │
                             └──────────────────┘
```

---

## 2. Relational Database DDL (PostgreSQL 16)

```sql
-- 1. Users Table
CREATE TABLE users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('ADMIN', 'ANALYST', 'AUDITOR', 'OPERATOR')),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 2. Incidents Table
CREATE TABLE incidents (
    incident_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title VARCHAR(150) NOT NULL,
    attack_type VARCHAR(50) NOT NULL, -- DDoS, Malware, Phishing, Brute Force, Insider
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence_score FLOAT NOT NULL,
    risk_score INT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    mitre_technique_id VARCHAR(20),
    status VARCHAR(30) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RECOMMENDED', 'AUTO_RESPONDED', 'RESOLVED', 'CLOSED')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE
);

-- 3. Incident Timeline Table
CREATE TABLE incident_timeline (
    timeline_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    step_name VARCHAR(100) NOT NULL,
    description TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'COMPLETED',
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 4. Playbook Executions Table
CREATE TABLE playbook_executions (
    exec_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    playbook_name VARCHAR(50) NOT NULL,
    action_type VARCHAR(50) NOT NULL,
    target_identifier VARCHAR(100) NOT NULL, -- IP, PID, Email, Hash
    status VARCHAR(20) NOT NULL DEFAULT 'SUCCESS',
    details JSONB,
    executed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 5. Threat Intelligence IoC Table
CREATE TABLE threat_intel_iocs (
    ioc_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    indicator VARCHAR(255) NOT NULL UNIQUE, -- IP, Domain, Hash
    ioc_type VARCHAR(20) NOT NULL CHECK (ioc_type IN ('IP', 'DOMAIN', 'HASH', 'URL')),
    threat_actor VARCHAR(100),
    confidence_score INT DEFAULT 80,
    source_feed VARCHAR(100) NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 6. Audit Logs Table
CREATE TABLE audit_logs (
    log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
    username VARCHAR(50),
    action VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45),
    details JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
```

---

## 3. Time-Series Hypertable Schemas (TimescaleDB)

```sql
-- 7. Network Flow Telemetry (Time-Series Event Log)
CREATE TABLE network_telemetry (
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    flow_id UUID DEFAULT gen_random_uuid(),
    src_ip VARCHAR(45) NOT NULL,
    src_port INT NOT NULL,
    dst_ip VARCHAR(45) NOT NULL,
    dst_port INT NOT NULL,
    protocol VARCHAR(10) NOT NULL,
    packet_count INT NOT NULL,
    byte_count BIGINT NOT NULL,
    flow_duration_ms FLOAT NOT NULL,
    flags VARCHAR(20),
    threat_detected BOOLEAN DEFAULT FALSE,
    attack_vector VARCHAR(50)
);

-- Convert to Hypertable (TimescaleDB)
SELECT create_hypertable('network_telemetry', 'timestamp');

-- Hypertable Indexing for Fast Threat Hunting Queries
CREATE INDEX idx_telemetry_src_ip ON network_telemetry (src_ip, timestamp DESC);
CREATE INDEX idx_telemetry_dst_ip ON network_telemetry (dst_ip, timestamp DESC);
CREATE INDEX idx_telemetry_threat ON network_telemetry (threat_detected, timestamp DESC);
```
