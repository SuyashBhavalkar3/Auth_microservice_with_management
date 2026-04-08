"""
email_utils.py - Async email sending via SMTP.
Swap out the transport for any transactional provider (SendGrid, Resend, etc.)
by replacing the _send_smtp function below.
"""

import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from core.config import settings

logger = logging.getLogger(__name__)


def _build_reset_email(to_email: str, otp: str) -> MIMEMultipart:
    """Build a plain-text + HTML multipart HireMintora password reset OTP email."""
    msg = MIMEMultipart("alternative")
    msg["Subject"] = "HireMintora password reset OTP"
    msg["From"] = settings.FROM_EMAIL
    msg["To"] = to_email

    plain = f"""\
Hi,

This email is from HireMintora.

You requested a HireMintora password reset. Use the OTP below to reset your password. It expires in 10 minutes.

{otp}

If you did not request this, you can safely ignore this email.
"""

    html = f"""\
<html>
  <body style="font-family: sans-serif; max-width: 480px; margin: auto;">
    <h2>HireMintora Password Reset OTP</h2>
    <p>This email is from <strong>HireMintora</strong>.</p>
    <p>Use the code below to reset your HireMintora password. It expires in <strong>10 minutes</strong>.</p>
    <div style="display:inline-block;padding:16px 24px;background:#f3f4f6;color:#111827;
                font-size:24px;font-weight:700;border-radius:8px;letter-spacing:0.2em;">
      {otp}
    </div>
    <p style="color:#6b7280;font-size:12px;margin-top:24px;">
      If you did not request this, you can safely ignore this email.
    </p>
  </body>
</html>
"""

    msg.attach(MIMEText(plain, "plain"))
    msg.attach(MIMEText(html, "html"))
    return msg


def _send_smtp(to_email: str, msg: MIMEMultipart) -> None:
    """Send via SMTP with STARTTLS. Runs in a thread-pool executor."""
    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as server:
        server.ehlo()
        server.starttls()
        server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        server.sendmail(settings.FROM_EMAIL, to_email, msg.as_string())


async def send_password_reset_email(to_email: str, otp: str) -> None:
    """
    Build and dispatch the password-reset OTP email.
    The raw OTP is sent via email; only its hash lives in the DB.
    """
    import asyncio

    msg = _build_reset_email(to_email, otp)

    loop = asyncio.get_event_loop()
    try:
        # Run blocking SMTP call off the event loop
        await loop.run_in_executor(None, _send_smtp, to_email, msg)
        logger.info("Password reset OTP has been sent to email %s", to_email)
    except Exception as exc:  # noqa: BLE001
        # Log but do NOT expose SMTP errors to the client (security + UX)
        logger.error("Failed to send password reset OTP email to %s: %s", to_email, exc)