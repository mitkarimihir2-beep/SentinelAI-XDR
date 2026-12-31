"""
SentinelAI XDR - Base Response Playbook
Defines state-machine steps and telemetry logging for playbooks.
"""

import time
import uuid
from typing import Dict, Any, List

class BasePlaybook:
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.steps = []
        self.execution_log = []
        self.status = "PENDING"
        self.execution_id = None

    def add_step(self, step_name: str, step_fn):
        """Register a playbook step execution function."""
        self.steps.append((step_name, step_fn))

    def run(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Execute registered steps in sequence."""
        self.execution_id = f"exec-{uuid.uuid4().hex[:8]}"
        self.status = "RUNNING"
        self.execution_log = []
        
        self._log_step("INGESTION", "Ingested threat intelligence record.", "SUCCESS")

        for idx, (name, fn) in enumerate(self.steps, 1):
            try:
                self._log_step(name, f"Executing sequence step {idx}...", "RUNNING")
                res = fn(event)
                if res.get("status") == "FAILED":
                    self._log_step(name, f"Step execution failed: {res.get('error')}", "FAILED")
                    self.status = "FAILED"
                    break
                self._log_step(name, res.get("details", f"Step {idx} completed successfully."), "SUCCESS")
            except Exception as e:
                self._log_step(name, f"Step execution error: {str(e)}", "FAILED")
                self.status = "FAILED"
                break
        else:
            self.status = "SUCCESS"

        self._log_step("CONTAINMENT", "Mitigation sequence finished.", self.status)
        return {
            "execution_id": self.execution_id,
            "playbook_name": self.name,
            "status": self.status,
            "timeline": self.execution_log
        }

    def _log_step(self, step_name: str, details: str, status: str):
        """Append step result status and details to playbook log."""
        self.execution_log.append({
            "step_name": step_name,
            "details": details,
            "status": status,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        })
