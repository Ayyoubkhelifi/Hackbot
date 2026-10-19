"""Structured logging with secret redaction."""
import logging
import sys

from backend.app.evidence.redaction import redact_text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            redacted, _ = redact_text(msg)
            record.msg = redacted
            record.args = ()
        except Exception:
            pass
        return True


def get_logger(name: str = "aegisai") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        logger.addHandler(handler)
        logger.addFilter(RedactingFilter())
        logger.setLevel(logging.INFO)
    return logger
