import json
import logging
from datetime import UTC, datetime
from typing import Any

_REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "authorization",
        "body",
        "content",
        "password",
        "secret",
        "token",
    }
)


def sanitize_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Strip secrets and raw document/message bodies before emitting structured logs."""
    cleaned: dict[str, Any] = {}
    for key, value in fields.items():
        if key.lower() in _REDACTED_KEYS:
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, dict):
            cleaned[key] = sanitize_fields(value)
        else:
            cleaned[key] = value
    return cleaned


def format_log_record(event: str, **fields: Any) -> str:
    record = {
        "ts_utc": datetime.now(UTC).isoformat(),
        "service": "provenancegate",
        "event": event,
        **sanitize_fields(fields),
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def get_logger(name: str = "provenancegate") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


def log_event(event: str, *, level: int = logging.INFO, **fields: Any) -> str:
    """Emit a single-line JSON observability event with automatic secret/body redaction."""
    serialized = format_log_record(event, **fields)
    get_logger().log(level, serialized)
    return serialized