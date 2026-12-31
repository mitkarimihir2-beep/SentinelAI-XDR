# SentinelAI XDR — SIH Major Project Demo & Presentation Script

This guide outlines the recommended live demonstration flow for presenting **SentinelAI XDR** to hackathon judges and evaluators.

---

## 🎬 Live Demonstration Flow (5-Minute Script)

### Step 1: Opening & Master Dashboard (0:00 - 1:00)
1. Navigate to `http://localhost:3000`.
2. Show the **Executive Dashboard Overview**:
   - Highlight the **Live Microservice Health Bar** displaying green indicators across all 9 microservices.
   - Point out the **MTTD (1.45s)** and **MTTR (4.20s)** live SLA metrics fetched from the Reporting Service.
   - Show the real-time WebSocket ticker streaming threat events.

---

### Step 2: Attack Simulation Lab — Trigger Live Attack (1:00 - 2:15)
1. Click **"Attack Simulation Lab"** in the sidebar.
2. Highlight the 6 attack scenarios: **DDoS**, **Brute Force**, **Port Scan**, **Malware**, **Phishing**, and **Insider Threat**.
3. Click **"Inject Synthetic Attack"** on **DDoS SYN Flood**.
4. Observe the live execution log update:
   - *Detection Engine (Port 8002)* detects volumetric SYN flood (Confidence: 95%).
   - *Intelligence Engine (Port 8003)* maps MITRE Technique `T1498`.
   - *Decision Engine (Port 8004)* calculates Risk Score `88/100` (Tier: `AUTO_RESPONSE`).
   - *Response Orchestrator (Port 8005)* executes Firewall Drop Playbook.
5. *(Optional Power Move)*: Click **"Run Full Kill-Chain"** to execute all 6 scenarios in sequence!

---

### Step 3: AI Security Copilot — Plain English Investigation (2:15 - 3:15)
1. Navigate to **"AI Copilot"**.
2. Type query: *"Why was IP 192.168.1.105 blocked?"*
3. Show the instant response:
   - Copilot translates raw alert JSON into executive narrative.
   - Recommends actionable security hardening steps (SSH lockout policies, TOTP MFA enforcement).

---

### Step 4: Threat Hunting & IoC Sweeper (3:15 - 4:00)
1. Navigate to **"Threat Hunting"**.
2. Enter IP `192.168.1.105` into the IoC search bar and click **"IoC Sweep"**.
3. Demonstrate retroactive log matching across the 50+ event database.

---

### Step 5: Reports & SLA Compliance Export (4:00 - 5:00)
1. Navigate to **"Reports & Compliance"**.
2. Show the live **ISO 27001**, **SOC 2**, and **NIST CSF** compliance scores (`96.0% Overall`).
3. Click **"Generate Live Report"** to produce executive summary with MTTD/MTTR metrics.
4. Click **"Export CSV"** to demonstrate downloadable telemetry log exports.
