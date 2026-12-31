# Decision Engine

Microservice responsible for:
- Evaluating enriched threat records against the 5-tier Risk Matrix:
  - 0–20: Ignore
  - 21–40: Log
  - 41–60: Alert
  - 61–80: Recommend Response (Human-in-the-loop approval queue)
  - 81–100: Auto Response (Triggers Response Orchestrator)
- Dynamic score adjustments based on asset criticalities, historical alerts, and multi-device correlation
