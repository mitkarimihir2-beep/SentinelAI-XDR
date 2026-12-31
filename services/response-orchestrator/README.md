# Response Orchestrator

Microservice responsible for:
- State-machine playbook execution for automated incident response:
  - Brute Force Playbook (Detect → Block IP → Lock User → Generate Report → Notify Admin)
  - Malware Playbook (Detect → Kill Process → Quarantine File → Disconnect Endpoint → Report)
  - Phishing Playbook (Detect → Block Domain → Warn User → Save Evidence)
  - DDoS Playbook (Detect → Rate Limit → Firewall Rule → Continue Monitoring)
  - Insider Threat Playbook (Detect → Disable Account → Notify Admin → Preserve Logs)
- Adapters:
  - Firewall Adapter (IP Table / Host Firewall blocking)
  - Endpoint Adapter (Process termination / file isolation simulation)
  - Notification Service Dispatcher
