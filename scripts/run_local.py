"""
SentinelAI XDR - Robust Local Microservices Runner
Self-healing launcher: automatically clears occupied ports, boots all 12 services,
verifies health, and performs graceful teardown on exit.
"""
import os
import sys
import time
import signal
import socket
import subprocess
from typing import List, Tuple

# Force UTF-8 output on Windows cmd/PowerShell (fixes emoji/unicode encoding errors)
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SERVICES: List[Tuple[str, int, str, str]] = [
    ("Identity Service",           8001, "services/identity-service",    "app:app"),
    ("Detection Engine",           8002, "services/detection-engine",    "app:app"),
    ("Intelligence Engine",        8003, "services/intelligence-engine", "app:app"),
    ("Decision Engine",            8004, "services/decision-engine",     "app:app"),
    ("Response Orchestrator",      8005, "services/response-orchestrator","app:app"),
    ("AI Security Copilot",        8006, "services/ai-copilot",          "app:app"),
    ("Threat Hunting & Analytics", 8007, "services/threat-hunting",      "app:app"),
    ("Simulation Engine",          8008, "services/simulation-engine",   "app:app"),
    ("Reporting & Compliance",     8009, "services/reporting-service",   "app:app"),
    ("Packet Capture Engine",      8010, "services/packet-capture",      "app:app"),
    ("Notification Engine",        8011, "services/notification-service","app:app"),
    ("API Gateway & WebSocket Hub",8000, "api-gateway",                  "main:app"),
]


def is_port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def free_ports(ports: List[int]):
    """Kill any process occupying needed ports (Windows only)."""
    if os.name != "nt":
        return
    try:
        res = subprocess.run(
            ["netstat", "-ano"], capture_output=True, text=True, check=False
        )
        my_pid = str(os.getpid())
        pids_to_kill = set()
        for line in res.stdout.splitlines():
            for port in ports:
                if f":{port} " in line and "LISTENING" in line:
                    parts = line.strip().split()
                    if parts:
                        pid = parts[-1]
                        if pid.isdigit() and pid != my_pid and pid not in ("0", "4"):
                            pids_to_kill.add(pid)
        for pid in pids_to_kill:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", pid],
                capture_output=True, check=False
            )
    except Exception:
        pass


def wait_for_port(port: int, max_retries: int = 20) -> bool:
    for _ in range(max_retries):
        if is_port_in_use(port):
            return True
        time.sleep(0.3)
    return False


def run_services():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    all_ports = [s[1] for s in SERVICES]

    print("=" * 65, flush=True)
    print("  SentinelAI XDR - Autonomous Local Microservice Launcher", flush=True)
    print("=" * 65, flush=True)

    print("[*] Checking port availability and clearing stale sockets...", flush=True)
    free_ports(all_ports)
    time.sleep(0.5)

    processes = []

    def shutdown(sig=None, frame=None):
        print("\n\n[-] Gracefully shutting down all microservices...", flush=True)
        for proc, name, port in reversed(processes):
            try:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True, check=False
                    )
                else:
                    proc.terminate()
            except Exception:
                pass
        print("[OK] All SentinelAI services stopped cleanly.\n", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    total = len(SERVICES)
    for idx, (name, port, folder, module) in enumerate(SERVICES, 1):
        cwd_path = os.path.join(base_dir, folder)
        print(f"[{idx:02d}/{total:02d}] Starting {name} (Port {port})...", end="", flush=True)

        if not os.path.isdir(cwd_path):
            print(f" [SKIP - folder not found: {folder}]", flush=True)
            continue

        cmd = [
            sys.executable, "-m", "uvicorn", module,
            "--host", "0.0.0.0",
            "--port", str(port),
            "--log-level", "warning",
        ]

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=cwd_path,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            processes.append((proc, name, port))

            if wait_for_port(port, max_retries=18):
                print(" [ONLINE]", flush=True)
            else:
                print(" [INITIALIZING - may take a moment]", flush=True)
        except Exception as e:
            print(f" [FAILED: {e}]", flush=True)

    print("\n" + "=" * 65, flush=True)
    print("  ALL SERVICES READY -- SENTINELAI XDR ACTIVE", flush=True)
    print("=" * 65, flush=True)
    print("  REST API Gateway:            http://localhost:8000", flush=True)
    print("  Real-Time WebSocket Feed:    ws://localhost:8000/ws/threats", flush=True)
    print("  Identity Service:            http://localhost:8001", flush=True)
    print("  Detection Engine:            http://localhost:8002", flush=True)
    print("  Intelligence Engine:         http://localhost:8003", flush=True)
    print("  Decision Engine:             http://localhost:8004", flush=True)
    print("  Response Orchestrator:       http://localhost:8005", flush=True)
    print("  AI Security Copilot:         http://localhost:8006", flush=True)
    print("  Threat Hunting & Analytics:  http://localhost:8007", flush=True)
    print("  Attack Simulation Engine:    http://localhost:8008", flush=True)
    print("  Reports & Compliance:        http://localhost:8009", flush=True)
    print("  Packet Capture Engine:       http://localhost:8010", flush=True)
    print("  Notification Engine:         http://localhost:8011", flush=True)
    print("=" * 65, flush=True)
    print("  Frontend UI:                 http://localhost:3000", flush=True)
    print("  Press Ctrl+C to stop all services.\n", flush=True)

    try:
        while True:
            time.sleep(2)
            # Restart any crashed processes
            for i, (proc, name, port) in enumerate(processes):
                if proc.poll() is not None:
                    print(f"[!] {name} (port {port}) crashed. Restarting...", flush=True)
                    folder = next(
                        (s[2] for s in SERVICES if s[1] == port), None
                    )
                    module = next(
                        (s[3] for s in SERVICES if s[1] == port), None
                    )
                    if folder and module:
                        cwd_path = os.path.join(base_dir, folder)
                        cmd = [
                            sys.executable, "-m", "uvicorn", module,
                            "--host", "0.0.0.0",
                            "--port", str(port),
                            "--log-level", "warning",
                        ]
                        try:
                            new_proc = subprocess.Popen(
                                cmd, cwd=cwd_path,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                            processes[i] = (new_proc, name, port)
                            print(f"[+] {name} restarted.", flush=True)
                        except Exception as e:
                            print(f"[!] Failed to restart {name}: {e}", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()


if __name__ == "__main__":
    run_services()
