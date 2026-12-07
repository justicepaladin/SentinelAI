"""SMTP delivery for quarantine alerts using only the Python standard library."""

from __future__ import annotations

import logging
import math
import os
import smtplib
import ssl
from collections.abc import Sequence
from datetime import datetime, timezone
from email.message import EmailMessage


logger = logging.getLogger("sentinelai")

DEFAULT_ALERT_EMAIL_RECIPIENTS = (
    "aufredes@uade.edu.ar",
    "fmayordomo@uade.edu.ar",
)


def _boolean_setting(name: str, default: str) -> bool:
    value = os.getenv(name, default).strip().lower()
    if value not in {"true", "false", "1", "0", "yes", "no", "on", "off"}:
        raise ValueError(f"{name} must be a boolean")
    return value in {"true", "1", "yes", "on"}


def _send_email_alert(
    source_ip: str,
    mse_score: float,
    is_blocked: bool,
    *,
    recipients: Sequence[str] | None = None,
) -> None:
    """Send a plain-text alert; recipient overrides take precedence over the env.

    Read settings per delivery so a future site configuration can supply its own
    recipients without changing SMTP delivery. An explicit empty list opts out.
    Configuration and transport failures are logged without SMTP credentials.
    """

    host = os.getenv("SMTP_HOST", "").strip()
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    if not host or not username or not password:
        logger.warning(
            "No se envió la alerta de correo: faltan SMTP_HOST, SMTP_USERNAME "
            "o SMTP_PASSWORD en la configuración"
        )
        return

    try:
        if recipients is None:
            configured = tuple(
                address.strip()
                for address in os.getenv("ALERT_EMAIL_RECIPIENTS", "").split(",")
                if address.strip()
            )
            recipients = configured or DEFAULT_ALERT_EMAIL_RECIPIENTS
        addresses = [address.strip() for address in recipients if address.strip()]
        if not addresses:
            logger.info("No se envió la alerta de correo: no hay destinatarios")
            return

        port = int(os.getenv("SMTP_PORT", "587"))
        timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
        if not 1 <= port <= 65535 or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Invalid SMTP port or timeout")
        use_tls = _boolean_setting("SMTP_USE_TLS", "true")
        use_ssl = _boolean_setting("SMTP_USE_SSL", "false") or port == 465
        sender = os.getenv("SMTP_FROM", "").strip() or username

        state = "Cuarentena activada" if is_blocked else "Cuarentena liberada"
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        message = EmailMessage()
        message["Subject"] = f"SentinelAI - {state}: {source_ip}"
        message["From"] = sender
        message["To"] = ", ".join(addresses)
        message.set_content(
            f"Alerta SentinelAI\n\n"
            f"Estado: {state}\n"
            f"IP de origen: {source_ip}\n"
            f"Puntaje MSE: {mse_score:.6f}\n"
            f"Fecha y hora (UTC): {timestamp}\n"
        )

        context = ssl.create_default_context() if use_ssl or use_tls else None
        if use_ssl:
            connection = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
        else:
            connection = smtplib.SMTP(host, port, timeout=timeout)
        with connection as smtp:
            if use_tls and not use_ssl:
                smtp.starttls(context=context)
            smtp.login(username, password)
            refused = smtp.send_message(message, from_addr=sender, to_addrs=addresses)
        if refused:
            logger.warning("El servidor SMTP rechazó %d destinatarios", len(refused))
        else:
            logger.info("Alerta de correo enviada para %s (%s)", source_ip, state)
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        # SMTP responses may echo sensitive data. Log only the exception type.
        logger.error("No se pudo enviar la alerta de correo (%s)", type(exc).__name__)
