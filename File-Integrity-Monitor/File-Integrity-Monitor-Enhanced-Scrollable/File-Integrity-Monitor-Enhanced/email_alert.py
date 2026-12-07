"""
email_alert.py
--------------
Optional Gmail SMTP alerts when a file change is detected.

Gmail will reject a normal account password. You must use a
16-character App Password from the SENDER Gmail account.

Security rules:
- Passwords are never hardcoded, printed, or written to the audit log.
- Emails contain metadata only (event type, file name, path, time).
"""

import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from config import (
    DEFAULT_SMTP_PORT,
    DEFAULT_SMTP_SERVER,
    ENV_EMAIL_PASSWORD,
    ENV_EMAIL_RECEIVER,
    ENV_EMAIL_SENDER,
    ENV_SMTP_PORT,
    ENV_SMTP_SERVER,
    get_env,
)

# Example value in .env / GUI. It is not a real mailbox and cannot log in.
PLACEHOLDER_SENDER = "replacehere@gmail.com"


class EmailAlertError(Exception):
    """Raised when an email cannot be sent. The message must not include secrets."""


def clean_app_password(password):
    """Gmail App Passwords are often copied with spaces. Spaces are removed."""
    if password is None:
        return ""
    return str(password).replace(" ", "").strip()


def load_email_settings_from_env():
    """Read email settings from environment variables / .env."""
    port_text = get_env(ENV_SMTP_PORT, str(DEFAULT_SMTP_PORT))
    try:
        port = int(port_text)
    except ValueError:
        port = DEFAULT_SMTP_PORT

    return {
        "sender": get_env(ENV_EMAIL_SENDER),
        "password": clean_app_password(get_env(ENV_EMAIL_PASSWORD)),
        "receiver": get_env(ENV_EMAIL_RECEIVER),
        "smtp_server": get_env(ENV_SMTP_SERVER, DEFAULT_SMTP_SERVER),
        "smtp_port": port,
    }


def validate_email_settings(settings):
    """
    Check that SMTP fields are ready.

    Returns:
        (True, "") if ready to send
        (False, "error message") if something is missing or invalid
    """
    sender = (settings.get("sender") or "").strip()
    receiver = (settings.get("receiver") or "").strip()
    password = clean_app_password(settings.get("password", ""))
    server = (settings.get("smtp_server") or "").strip()

    if not sender:
        return False, "Sender email is missing."
    if sender.lower() == PLACEHOLDER_SENDER:
        return (
            False,
            "Replace replacehere@gmail.com with the real Gmail that owns the App Password.",
        )
    if "@" not in sender or "." not in sender:
        return False, "Sender must be a valid email address."
    if not receiver:
        return False, "Receiver email is missing."
    if "@" not in receiver or "." not in receiver:
        return False, "Receiver must be a valid email address."
    if not password:
        return (
            False,
            "App Password is missing. Gmail will not accept your normal Gmail password.",
        )
    if sender.lower().endswith("@gmail.com") and (
        len(password) != 16 or not password.isalnum()
    ):
        return (
            False,
            "Gmail needs a 16-character App Password, not your normal Gmail password. "
            "Enable 2-Step Verification, then create one at https://myaccount.google.com/apppasswords",
        )
    if not server:
        return False, "SMTP server is missing."

    try:
        port = int(settings.get("smtp_port", DEFAULT_SMTP_PORT))
    except (TypeError, ValueError):
        return False, "SMTP port must be a number (for Gmail use 587)."

    if port <= 0 or port > 65535:
        return False, "SMTP port must be between 1 and 65535."

    return True, ""


def _build_message(subject, body, sender, receiver):
    """Create a plain-text email message."""
    message = MIMEMultipart()
    message["From"] = sender
    message["To"] = receiver
    message["Subject"] = subject
    message.attach(MIMEText(body, "plain"))
    return message


def _gmail_login_help():
    return (
        "Gmail SMTP login failed. Use the SENDER Gmail plus a 16-character App Password "
        "(not the normal Gmail password). Enable 2-Step Verification, then create an "
        "App Password at https://myaccount.google.com/apppasswords"
    )


def _send_smtp(settings, subject, body):
    """
    Send one email using Gmail SMTP.

    Port 587 uses STARTTLS. Port 465 uses SSL.
    """
    ok, error_text = validate_email_settings(settings)
    if not ok:
        raise EmailAlertError(error_text)

    sender = settings["sender"].strip()
    receiver = settings["receiver"].strip()
    password = clean_app_password(settings["password"])
    server = settings["smtp_server"].strip()
    port = int(settings["smtp_port"])

    message = _build_message(subject, body, sender, receiver)
    context = ssl.create_default_context()

    try:
        if port == 465:
            with smtplib.SMTP_SSL(server, port, timeout=30, context=context) as smtp:
                smtp.login(sender, password)
                smtp.send_message(message)
        else:
            with smtplib.SMTP(server, port, timeout=30) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(sender, password)
                smtp.send_message(message)
    except smtplib.SMTPAuthenticationError as error:
        raise EmailAlertError(_gmail_login_help()) from error
    except smtplib.SMTPConnectError as error:
        raise EmailAlertError(
            "Could not connect to the SMTP server. Check the server name, port, and internet."
        ) from error
    except smtplib.SMTPException as error:
        raise EmailAlertError(
            "Could not send email over SMTP. Check SMTP settings and network connection."
        ) from error
    except OSError as error:
        raise EmailAlertError(
            "Network error while sending email. Check your internet connection."
        ) from error


def send_change_alert(event_type, file_name, file_path, timestamp, settings):
    """
    Send an alert for a file integrity event.

    The body includes metadata only — never file contents.
    """
    subject = f"[File Integrity Alert] {event_type}"
    body = (
        "A file integrity event was detected.\n\n"
        f"Event Type: {event_type}\n"
        f"File Name: {file_name}\n"
        f"File Path: {file_path}\n"
        f"Time: {timestamp}\n\n"
        "Please investigate this change if it was not expected.\n"
    )
    _send_smtp(settings, subject, body)


def send_test_email(settings):
    """Send a short test email so the user can verify SMTP settings."""
    subject = "[File Integrity Alert] TEST EMAIL"
    body = (
        "This is a test email from the File Integrity Monitor.\n\n"
        "If you received this message, Gmail SMTP alerts are configured correctly.\n"
    )
    _send_smtp(settings, subject, body)
