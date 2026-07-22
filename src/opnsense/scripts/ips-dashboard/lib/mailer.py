"""
IPS Dashboard — Shared email sender.
Single SMTP helper used by isolation alerts, reports, and legacy email.
"""

import base64
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from lib.config import load_report_config


def send_html_email(subject, html_body, to=None):
    config = load_report_config()
    smtp = config.get("smtp", {})
    if not smtp.get("server") or not smtp.get("password_b64"):
        raise RuntimeError("SMTP not configured")

    password = base64.b64decode(smtp.get("password_b64", "")).decode().strip()
    from_addr = smtp.get("from_address", smtp.get("username", ""))

    if to is None:
        to = from_addr
    recipients = [to] if isinstance(to, str) else list(to)

    port = smtp.get("port", 465)
    context = ssl.create_default_context()
    errors = []

    try:
        if port == 587:
            server = smtplib.SMTP(smtp["server"], port, timeout=30)
            server.starttls(context=context)
        else:
            server = smtplib.SMTP_SSL(smtp["server"], port, context=context, timeout=30)
        server.login(smtp.get("username", ""), password)

        for recipient in recipients:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = from_addr
            msg["To"] = recipient
            msg.attach(MIMEText(html_body, "html"))
            try:
                server.send_message(msg)
            except Exception as e:
                errors.append(f"{recipient}: {e}")
        try:
            server.quit()
        except Exception:
            pass
    except Exception as e:
        errors = [f"{r}: {e}" for r in recipients]

    return {"sent": len(recipients) - len(errors), "failed": len(errors), "errors": errors}
