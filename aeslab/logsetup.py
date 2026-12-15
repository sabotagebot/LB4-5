"""JSON-журнал подій (один запис на рядок). Ключі та паролі сюди ніколи не пишуться."""
import json
import logging
import os
from datetime import datetime, timezone

from . import config


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        data = getattr(record, "data", None)
        if isinstance(data, dict):
            entry.update(data)
        return json.dumps(entry, ensure_ascii=False)


def get_logger(path: str = None) -> logging.Logger:
    path = path or config.LOG_PATH
    logger = logging.getLogger("aeslab")
    if not logger.handlers:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_event(event: str, ok: bool = True, level: int = None, **data):
    data["ok"] = ok
    lvl = level if level is not None else (logging.INFO if ok else logging.WARNING)
    get_logger().log(lvl, event, extra={"data": data})
