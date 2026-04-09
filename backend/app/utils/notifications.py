"""
TwinGuard Notifications
=======================
Desktop and email notification support for alerts.
"""

from __future__ import annotations

import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

logger = logging.getLogger("twinguard")


def send_desktop_notification(
    title: str,
    message: str,
    timeout: int = 10,
) -> bool:
    """
    Send a desktop notification using plyer (cross-platform).

    Args:
        title: Notification title
        message: Notification body
        timeout: Display duration in seconds

    Returns:
        True if notification was sent successfully
    """
    try:
        from plyer import notification
        notification.notify(
            title=title,
            message=message,
            app_name="TwinGuard",
            timeout=timeout,
        )
        logger.info(f"Desktop notification sent: {title}")
        return True
    except ImportError:
        logger.warning("plyer not installed — desktop notifications disabled")
        return False
    except Exception as e:
        logger.error(f"Desktop notification failed: {e}")
        return False


def send_email_alert(
    subject: str,
    body: str,
    smtp_host: str,
    smtp_port: int,
    smtp_user: str,
    smtp_password: str,
    from_address: str,
    to_addresses: list[str],
    html_body: Optional[str] = None,
) -> bool:
    """
    Send an email alert via SMTP.

    Args:
        subject: Email subject
        body: Plain text body
        smtp_host: SMTP server
        smtp_port: SMTP port
        smtp_user: SMTP username
        smtp_password: SMTP password
        from_address: Sender email
        to_addresses: Recipient emails
        html_body: Optional HTML body

    Returns:
        True if email was sent successfully
    """
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[TwinGuard Alert] {subject}"
        msg["From"] = from_address
        msg["To"] = ", ".join(to_addresses)

        msg.attach(MIMEText(body, "plain"))
        if html_body:
            msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.ehlo()
            server.starttls()
            server.login(smtp_user, smtp_password)
            server.sendmail(from_address, to_addresses, msg.as_string())

        logger.info(f"Email alert sent: {subject} → {to_addresses}")
        return True
    except Exception as e:
        logger.error(f"Email alert failed: {e}")
        return False


class NotificationManager:
    """Manages alert notifications based on configuration."""

    def __init__(self, config: dict):
        self.desktop_enabled = config.get("desktop", {}).get("enabled", False)
        self.desktop_min_severity = config.get("desktop", {}).get("min_severity", "WARN")
        self.email_enabled = config.get("email", {}).get("enabled", False)
        self.email_config = config.get("email", {})
        self.email_min_severity = self.email_config.get("min_severity", "BLOCK")

        self._severity_order = {"ALLOW": 0, "INFO": 0, "WARN": 1, "WARNING": 1, "BLOCK": 2, "CRITICAL": 2}

    def _meets_severity(self, severity: str, minimum: str) -> bool:
        """Check if a severity level meets the minimum threshold."""
        return self._severity_order.get(severity, 0) >= self._severity_order.get(minimum, 0)

    def notify(self, title: str, message: str, severity: str = "WARN") -> None:
        """
        Send notifications based on severity and configuration.

        Args:
            title: Alert title
            message: Alert message
            severity: Severity level (ALLOW, WARN, BLOCK)
        """
        # Desktop notification
        if self.desktop_enabled and self._meets_severity(severity, self.desktop_min_severity):
            send_desktop_notification(
                title=f"⚠️ {title}",
                message=message,
            )

        # Email notification
        if self.email_enabled and self._meets_severity(severity, self.email_min_severity):
            send_email_alert(
                subject=title,
                body=message,
                smtp_host=self.email_config.get("smtp_host", ""),
                smtp_port=self.email_config.get("smtp_port", 587),
                smtp_user=self.email_config.get("smtp_user", ""),
                smtp_password=self.email_config.get("smtp_password", ""),
                from_address=self.email_config.get("from_address", ""),
                to_addresses=self.email_config.get("to_addresses", []),
            )
