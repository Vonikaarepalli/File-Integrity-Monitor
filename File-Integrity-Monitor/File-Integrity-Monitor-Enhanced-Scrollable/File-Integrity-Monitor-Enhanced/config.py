"""
config.py
---------
Safe application settings.

Email passwords are NEVER stored in this file.
They come from environment variables, a local .env file, or
the GUI (kept in memory only while the app is running).
"""

import os
from pathlib import Path

# Project root = the folder that contains this file
PROJECT_ROOT = Path(__file__).resolve().parent

# Optional: load a local .env file so beginners can configure email
# without putting secrets in source code. python-dotenv is listed in
# requirements.txt for this reason.
try:
    from dotenv import load_dotenv

    load_dotenv(PROJECT_ROOT / ".env")
except ImportError:
    pass

# ---------------------------------------------------------------------------
# Monitoring
# ---------------------------------------------------------------------------
DEFAULT_INTERVAL_SECONDS = 5
MIN_INTERVAL_SECONDS = 1
MAX_INTERVAL_SECONDS = 3600

# ---------------------------------------------------------------------------
# Audit log location
# ---------------------------------------------------------------------------
LOG_DIR = PROJECT_ROOT / "logs"
AUDIT_LOG_FILE = LOG_DIR / "audit.log"

# ---------------------------------------------------------------------------
# Email environment variable names (values are NOT stored here)
# ---------------------------------------------------------------------------
ENV_EMAIL_SENDER = "EMAIL_SENDER"
ENV_EMAIL_PASSWORD = "EMAIL_PASSWORD"
ENV_EMAIL_RECEIVER = "EMAIL_RECEIVER"
ENV_SMTP_SERVER = "SMTP_SERVER"
ENV_SMTP_PORT = "SMTP_PORT"

DEFAULT_SMTP_SERVER = "smtp.gmail.com"
DEFAULT_SMTP_PORT = 587

# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
APP_TITLE = "File Integrity Monitor"
WINDOW_WIDTH = 940
WINDOW_HEIGHT = 860

# Colors used in the GUI
COLOR_SAFE = "#2ecc71"       # green  - monitoring / normal
COLOR_WARNING = "#f39c12"    # orange - modified files
COLOR_CRITICAL = "#e74c3c"   # red    - deleted files / errors
COLOR_INFO = "#3498db"       # blue   - created files / information
COLOR_STOPPED = "#95a5a6"    # gray   - stopped status


def get_env(name, default=""):
    """Read an environment variable. Returns default if it is not set."""
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip()
