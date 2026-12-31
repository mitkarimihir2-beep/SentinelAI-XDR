"""
SentinelAI XDR - Endpoint Response Adapter
Simulates process termination, file quarantine, and endpoint isolation.
"""

from typing import Dict, Any

class EndpointAdapter:
    def __init__(self):
        self.terminated_pids = set()
        self.quarantined_hashes = set()
        self.isolated_endpoints = set()

    def kill_process(self, pid: int, hostname: str = "host-01") -> Dict[str, Any]:
        """Terminate a process PID on a target endpoint."""
        if not pid:
            return {"status": "FAILED", "error": "No PID specified"}

        self.terminated_pids.add(pid)
        print(f"[EndpointAdapter] TERMINATED PID {pid} on {hostname}")
        return {
            "status": "SUCCESS",
            "action": "KILL_PROCESS",
            "target": f"PID {pid}",
            "hostname": hostname,
            "details": f"Malicious process thread (PID {pid}) terminated successfully on {hostname}."
        }

    def quarantine_file(self, file_hash: str, filename: str = "malware.exe", hostname: str = "host-01") -> Dict[str, Any]:
        """Quarantine a file hash on a target endpoint."""
        if not file_hash:
            return {"status": "FAILED", "error": "No file hash specified"}

        self.quarantined_hashes.add(file_hash)
        print(f"[EndpointAdapter] QUARANTINED HASH {file_hash} ({filename}) on {hostname}")
        return {
            "status": "SUCCESS",
            "action": "QUARANTINE_FILE",
            "target": file_hash,
            "hostname": hostname,
            "details": f"File hash {file_hash} ({filename}) relocated to local secure quarantine vault on {hostname}."
        }

    def disconnect_endpoint(self, hostname: str) -> Dict[str, Any]:
        """Isolate endpoint network adapter from the local active network domain."""
        if not hostname:
            return {"status": "FAILED", "error": "No hostname specified"}

        self.isolated_endpoints.add(hostname)
        print(f"[EndpointAdapter] ISOLATED ENDPOINT: {hostname}")
        return {
            "status": "SUCCESS",
            "action": "ISOLATE_ENDPOINT",
            "target": hostname,
            "details": f"Endpoint host {hostname} isolated from corporate domain network via network adapter block."
        }
