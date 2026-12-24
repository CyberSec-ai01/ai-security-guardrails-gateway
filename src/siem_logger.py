"""Only predefined event types and generated identifiers enter the stream."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

STREAM = Path("security_events.ndjson")
EVENTS = {
    "BLOCKED_INPUT": ("LLM01/LLM06", "HIGH"),
    "BLOCKED_AT_TOOL_LEVEL": ("LLM06", "CRITICAL"),
    "MASKED_OUTPUT": ("LLM02", "HIGH"),
    "CHECK_FAILED": ("UNKNOWN", "HIGH"),
}


def record(action, path=STREAM):
    category, severity = EVENTS[action]
    event = dict(timestamp_utc=datetime.now(timezone.utc).isoformat(),
                 event_id=str(uuid4()), source_system="AI-Security-Gateway-PoC",
                 owasp_llm_id=category, severity=severity, action_taken=action)
    fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(event) + "\n")
