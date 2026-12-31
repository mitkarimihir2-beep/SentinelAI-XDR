"""
SentinelAI XDR - Event Emitter
Publishes detection events to Redis Streams and in-memory queue for downstream services.
Falls back gracefully to in-memory queue when Redis is unavailable.
"""

import json
import time
from collections import deque
from typing import Dict, Any, Optional
import threading

# In-memory fallback queue (thread-safe)
_event_queue: deque = deque(maxlen=10000)
_queue_lock = threading.Lock()

# Redis client (optional — gracefully skipped if not available)
_redis_client = None


def _get_redis():
    """Lazily initialize Redis client."""
    global _redis_client
    if _redis_client is not None:
        return _redis_client
    try:
        import redis
        client = redis.Redis(host="localhost", port=6379, db=0, socket_connect_timeout=2)
        client.ping()
        _redis_client = client
        print("[EventEmitter] Connected to Redis Streams")
        return _redis_client
    except Exception:
        return None


def emit_event(event: Dict[str, Any]) -> bool:
    """
    Emit a detection event to:
    1. Redis Streams (`sentinelai:threat-events`) — for downstream service consumption
    2. Redis Pub/Sub (`sentinelai:live-feed`) — for real-time WebSocket broadcasting
    3. In-memory queue — local fallback for testing / no-Redis environments

    Args:
        event: Normalized detection event dictionary from pipeline.py

    Returns:
        True if emitted successfully, False if fell back to in-memory queue.
    """
    # Always add to in-memory queue (provides local buffer regardless of Redis state)
    with _queue_lock:
        _event_queue.appendleft(event)

    redis = _get_redis()
    if redis:
        try:
            event_str = json.dumps(event)
            # Redis Streams — persistent, ordered, consumer-group ready
            redis.xadd(
                "sentinelai:threat-events",
                {"data": event_str},
                maxlen=50000,
            )
            # Redis Pub/Sub — ephemeral broadcast to WebSocket gateway subscriber
            if event.get("threat_detected"):
                redis.publish("sentinelai:live-feed", event_str)
            return True
        except Exception as e:
            print(f"[EventEmitter] Redis publish error: {e}")

    return False


def get_recent_events(limit: int = 50) -> list:
    """Retrieve most recent events from in-memory queue (used by REST API)."""
    with _queue_lock:
        return list(_event_queue)[:limit]


def get_queue_size() -> int:
    """Return current number of events in the in-memory buffer."""
    with _queue_lock:
        return len(_event_queue)
