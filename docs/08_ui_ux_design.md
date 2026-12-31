# UI/UX Specifications & Module Blueprints — SentinelAI XDR

---

## 1. Design System & Aesthetic Principles

### 1.1 Visual Language
- **Theme**: Enterprise Cyber Glassmorphism (Dark Mode First).
- **Background**: Deep obsidian/space grey (`#090d16`, `#0e1726`).
- **Accent Palette**:
  - Critical / Auto-Response: `#ff4d4f` (Vibrant Neon Red)
  - High / Warning: `#fa8c16` (Amber Orange)
  - Medium / Informational: `#1890ff` (Electric Blue)
  - Low / Safe / Success: `#52c41a` (Cyber Green)
  - AI Copilot / Intelligence: `#722ed1` (Neon Purple)
- **Typography**: Google Fonts Inter / Outfit for modern scannability.
- **Components**: Dynamic glowing cards, micro-animated state badges, real-time line charts, glass containers (`backdrop-filter: blur(12px)`).

---

## 2. 16 Website Modules Specification

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Module Directory Blueprint                      │
├────┬──────────────────────────┬────────────────────────────────────────┤
│ #  │ Module View              │ Route Path                             │
├────┼──────────────────────────┼────────────────────────────────────────┤
│ 1  │ Landing Page             │ `/`                                    │
│ 2  │ Login                    │ `/login`                               │
│ 3  │ Dashboard                │ `/dashboard`                           │
│ 4  │ Live Threat Monitor      │ `/threat-monitor`                      │
│ 5  │ Packet Viewer            │ `/packet-viewer`                       │
│ 6  │ Threat Intelligence      │ `/threat-intel`                        │
│ 7  │ AI Security Copilot      │ `/copilot`                             │
│ 8  │ Response Center          │ `/response-center`                     │
│ 9  │ Threat Hunting           │ `/threat-hunting`                      │
│ 10 │ Attack Simulation Lab    │ `/simulation-lab`                      │
│ 11 │ Reports                  │ `/reports`                             │
│ 12 │ Analytics                │ `/analytics`                           │
│ 13 │ User Management          │ `/user-management`                     │
│ 14 │ System Settings          │ `/settings`                            │
│ 15 │ Audit Logs               │ `/audit-logs`                          │
│ 16 │ Profile                  │ `/profile`                             │
└────┴──────────────────────────┴────────────────────────────────────────┘
```

---

## 3. Detailed Wireframe Descriptions

### 1. Landing Page (`/`)
- Hero section showcasing SentinelAI XDR tagline: *"AI-Powered Autonomous Cyber Defense Platform"*.
- Live interactive feature comparison matrix (Legacy IDS vs. SentinelAI XDR).
- Quick demo launcher button redirecting to `/login` or `/simulation-lab`.

### 2. Login (`/login`)
- Sleek glassmorphism authentication form.
- Inputs for Username/Email, Password, Role Selector (Admin, Analyst, Auditor).
- Fast demo auto-fill preset buttons for SIH presentation testing.

### 3. Dashboard (`/dashboard`)
- Executive Command Center.
- Top KPI counters: Total Attacks Ingested, MTTD (1.2s), MTTR (3.4s), Auto-Contained Threats (98.4%).
- Live Real-Time Risk Gauge, Recent High-Severity Alerts feed, Threat Matrix breakdown.

### 4. Live Threat Monitor (`/threat-monitor`)
- WebSocket-connected real-time threat feed.
- Interactive threat stream table with filtering by severity (Critical, High, Medium, Low) and vector (DDoS, Malware, Phishing, Brute Force).
- Clickable row opening threat detail modal with GeoIP map widget and MITRE ATT&CK badge.

### 5. Packet Viewer (`/packet-viewer`)
- Deep packet inspection view displaying hex payload dumps, extracted 78 flow features, and Wireshark-style protocol breakdown.

### 6. Threat Intelligence (`/threat-intel`)
- Global Threat Map (interactive SVG/Canvas map showing origin IPs).
- Threat Feed Status (AbuseIPDB, AlienVault OTX sync state).
- Known Botnet IoC table search.

### 7. AI Security Copilot (`/copilot`)
- Chat interface with prompt presets ("Why was IP X blocked?", "Summarize today's attacks", "How do I mitigate DDoS?").
- Streaming markdown response box with citation links to incidents and MITRE ATT&CK techniques.

### 8. Response Center (`/response-center`)
- Playbook Execution Hub.
- Visual state-machine execution graph for active playbooks.
- Human-in-the-loop approval queue for recommended actions (Risk Score 61–80).

### 9. Threat Hunting (`/threat-hunting`)
- Query builder interface (Filter by IP, Hash, Domain, Port over time).
- Natural language query box translated via Copilot bridge.
- Node communication graph depicting affected machine connections.

### 10. Attack Simulation Lab (`/simulation-lab`)
- Attack Trigger Panel (Port Scan, SQLi, DDoS, Malware, Phishing, Insider Attack).
- Live execution status showing progress bar across the 12-stage pipeline.

### 11. Reports (`/reports`)
- Exportable PDF / CSV incident report generator.
- Executive Risk Summary builder.

### 12. Analytics (`/analytics`)
- Historical attack trends line graph, model confusion matrix metrics, and feedback loop accuracy improvements over time.

### 13. User Management (`/user-management`)
- RBAC user administration table (Create user, assign role, revoke access).

### 14. System Settings (`/settings`)
- Microservice health checks, database connections, Redis stream stats, and threshold controls for the 5-tier Risk Matrix.

### 15. Audit Logs (`/audit-logs`)
- Read-only immutable event log tracking analyst actions, approvals, and system configuration modifications.

### 16. Profile (`/profile`)
- User details, active sessions, API keys, and notification preference toggles.
