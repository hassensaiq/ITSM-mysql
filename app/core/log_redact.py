"""Logging filter that redacts sensitive query parameters (e.g. WebSocket agent tokens)."""

import logging
import re
from typing import Any

_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:token|api_key|access_token|secret|password|x-zabbix-token)=)[^&\s\"'\]\)]+",
    re.IGNORECASE,
)

_TARGET_LOGGERS = (
    "uvicorn",
    "uvicorn.access",
    "uvicorn.error",
    "websockets",
    "websockets.server",
    "websockets.protocol",
)


def redact_sensitive_text(value: str) -> str:
    return _SENSITIVE_QUERY_RE.sub(r"\1***REDACTED***", value)


def _redact_arg(arg: Any) -> Any:
    if isinstance(arg, str):
        return redact_sensitive_text(arg)
    return arg


class SensitiveQueryLogFilter(logging.Filter):
    """Mask sensitive query-string values inside LogRecord messages and format arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str) and "=" in record.msg:
                record.msg = redact_sensitive_text(record.msg)
            if record.args:
                if isinstance(record.args, tuple):
                    record.args = tuple(_redact_arg(a) for a in record.args)
                elif isinstance(record.args, dict):
                    record.args = {k: _redact_arg(v) for k, v in record.args.items()}
        except Exception:
            pass
        return True


def install_log_redaction_filters() -> None:
    """Attach SensitiveQueryLogFilter idempotently to uvicorn and websockets loggers."""
    for name in _TARGET_LOGGERS:
        target = logging.getLogger(name)
        if not any(isinstance(f, SensitiveQueryLogFilter) for f in target.filters):
            target.addFilter(SensitiveQueryLogFilter())
        for handler in target.handlers:
            if not any(isinstance(f, SensitiveQueryLogFilter) for f in handler.filters):
                handler.addFilter(SensitiveQueryLogFilter())
