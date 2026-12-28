"""Shared, bounded telemetry contract for KRYPTONIX collectors."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import json, uuid

MAX_EVENT_BYTES = 256 * 1024

@dataclass
class Event:
    source: str
    host: str
    category: str
    action: str
    timestamp: str = ""
    event_id: str = ""
    attributes: dict = None

    def normalise(self):
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()
        if not self.event_id:
            self.event_id = str(uuid.uuid4())
        if self.attributes is None:
            self.attributes = {}
        for key in ("source", "host", "category", "action"):
            value = getattr(self, key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{key} must be a non-empty string")
            setattr(self, key, value[:200])
        if not isinstance(self.attributes, dict):
            raise ValueError("attributes must be an object")
        if len(json.dumps(asdict(self), ensure_ascii=False).encode()) > MAX_EVENT_BYTES:
            raise ValueError("event exceeds size limit")
        return asdict(self)
