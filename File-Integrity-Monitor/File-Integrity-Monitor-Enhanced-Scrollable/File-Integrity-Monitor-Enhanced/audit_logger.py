"""
audit_logger.py
---------------
Writes file-change events to logs/audit.log using Python's logging module.

The log file is kept between application restarts.
We never write email passwords or other secrets to this file.
"""

import logging
from pathlib import Path

from config import AUDIT_LOG_FILE, LOG_DIR

LOGGER_NAME = "file_integrity_audit"


def setup_audit_logger():
    """
    Create the logs folder if needed and attach a file handler.

    Calling this more than once is safe: we only add a handler if the
    logger does not already have one.
    """
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    # Do not pass records up to the root logger (avoids extra console output).
    logger.propagate = False

    if not logger.handlers:
        handler = logging.FileHandler(AUDIT_LOG_FILE, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def log_event(event_type, file_name, file_path):
    """
    Append one audit line.

    Example:
        2026-08-14 22:15:31 | FILE_CREATED | test.txt | /tmp/monitor/test.txt
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.info("%s | %s | %s", event_type, file_name, file_path)


def log_message(message):
    """Write a general note (for example an email failure) to the audit log."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.info("%s", message)


def read_recent_logs(max_lines=200):
    """
    Return the last max_lines from the audit log as a list of strings.

    Does not delete or modify the log file.
    """
    log_path = Path(AUDIT_LOG_FILE)
    if not log_path.exists():
        return []

    try:
        with log_path.open("r", encoding="utf-8") as log_file:
            lines = log_file.readlines()
    except OSError:
        return []

    return [line.rstrip("\n") for line in lines[-max_lines:]]


def clear_audit_log_file():
    """
    Erase the contents of audit.log (the file itself is kept).

    This is only called when the user clicks an explicit button.
    """
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG_FILE.open("w", encoding="utf-8"):
        pass
