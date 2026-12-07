"""SMTP delivery for quarantine alerts using only the Python standard library."""

from __future__ import annotations

import logging
import math
import os
import smtplib
import ssl
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr
from html import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


logger = logging.getLogger("sentinelai")

DEFAULT_ALERT_EMAIL_RECIPIENTS = (
    "aufredes@uade.edu.ar",
    "fmayordomo@uade.edu.ar",
)
DEFAULT_DASHBOARD_URL = "https://demo.sentinelai.ar"


def _alert_content(
    source_ip: str,
    mse_score: float,
    is_blocked: bool,
    *,
    site_name: str | None,
    quarantine_seconds: int | None,
    dashboard_url: str,
    manual_release: bool = False,
) -> tuple[str, str, str]:
    """Build matching plain-text and Outlook-friendly HTML alternatives."""

    if is_blocked:
        subject = f"[SentinelAI] Alerta crítica — IP bloqueada en cuarentena ({source_ip})"
        state = "Cuarentena activada (iptables DROP)"
        badge = "ALERTA CRÍTICA · CUARENTENA ACTIVA"
        color, background, border = "#dc2626", "#fef2f2", "#fecaca"
        summary = (
            "El motor de detección por autoencoder identificó tráfico anómalo que "
            "superó el umbral crítico y aplicó un bloqueo preventivo en el firewall "
            "(iptables DROP)."
        )
    else:
        subject = f"[SentinelAI] Cuarentena liberada — IP rehabilitada ({source_ip})"
        state = (
            "Cuarentena revertida manualmente (regla removida)"
            if manual_release else "Cuarentena liberada (regla removida)"
        )
        badge = "CUARENTENA LIBERADA · IP HABILITADA"
        color, background, border = "#15803d", "#f0fdf4", "#bbf7d0"
        summary = (
            "Un operador revirtió manualmente la cuarentena desde la consola y "
            "la regla de bloqueo fue removida del firewall."
            if manual_release else
            "Expiró el tiempo de cuarentena configurado y la regla de bloqueo "
            "fue removida automáticamente del firewall."
        )

    now = datetime.now(timezone.utc)
    try:
        buenos_aires = ZoneInfo("America/Argentina/Buenos_Aires")
    except ZoneInfoNotFoundError:
        buenos_aires = timezone(timedelta(hours=-3))
    local_timestamp = now.astimezone(buenos_aires).strftime("%d/%m/%Y %H:%M:%S ART")
    utc_timestamp = now.isoformat(timespec="seconds")

    fields = [("Estado", state), ("IP de origen", source_ip)]
    if site_name:
        fields.append(("Sitio monitoreado", site_name))
    fields.append(("Puntaje MSE", f"{mse_score:.6f}"))
    if is_blocked and quarantine_seconds is not None:
        fields.append(("Duración de bloqueo", f"{quarantine_seconds} segundos"))
    fields.append(("Fecha y hora (Buenos Aires)", local_timestamp))
    footer = (
        "Notificación automática generada por SentinelAI. Este mensaje es "
        "informativo; no responda a esta dirección."
    )
    plain_body = "\n".join([
        "SentinelAI · IDPS Distribuido", "", subject, badge,
        "", "Resumen", summary, "", "Ficha técnica",
        *(f"{label}: {value}" for label, value in fields),
        f"Fecha y hora (UTC): {utc_timestamp}",
        "", "Ver consola en vivo · demo.sentinelai.ar", dashboard_url, "", footer, "",
    ])

    html_rows = []
    for label, value in fields:
        value_style = "color:#0f172a;font-size:14px;line-height:22px;"
        if label in {"IP de origen", "Puntaje MSE"}:
            value_style += "font-family:Consolas,'Courier New',monospace;"
        if label == "IP de origen":
            value_style += "font-weight:700;"
        html_value = escape(value)
        if label == "Fecha y hora (Buenos Aires)":
            html_value += (
                '<br><span style="color:#64748b;font-size:12px;">'
                f"UTC: {escape(utc_timestamp)}</span>"
            )
        html_rows.append(
            '<tr><th scope="row" align="left" valign="top" width="42%" '
            'style="padding:12px;border:1px solid #e2e8f0;color:#475569;'
            'font-size:13px;font-weight:600;line-height:22px;">'
            f'{escape(label)}</th><td valign="top" '
            f'style="padding:12px;border:1px solid #e2e8f0;{value_style}">'
            f"{html_value}</td></tr>"
        )
    html_body = f"""<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
       style="background-color:#f1f5f9;">
<tr><td align="center" style="padding:28px 12px;">
<!--[if mso]><table role="presentation" width="600" align="center"><tr><td><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
       style="max-width:600px;background-color:#ffffff;border:1px solid #e2e8f0;border-radius:10px;">
<tr><td style="padding:28px 24px 20px;border-bottom:1px solid #e2e8f0;">
  <p style="margin:0 0 18px;color:#0f172a;font-size:20px;font-weight:700;line-height:28px;">
    SentinelAI · IDPS Distribuido
  </p>
  <table role="presentation" cellpadding="0" cellspacing="0" border="0">
    <tr><td style="padding:8px 12px;border:1px solid {border};border-radius:6px;
                   background-color:{background};color:{color};font-size:12px;font-weight:700;line-height:18px;">
      {badge}
    </td></tr>
  </table>
</td></tr>
<tr><td style="padding:24px;">
  <h1 style="margin:0 0 14px;color:#0f172a;font-size:22px;line-height:30px;">{escape(state)}</h1>
  <p style="margin:0 0 24px;color:#475569;font-size:15px;line-height:24px;">{escape(summary)}</p>
  <table width="100%" cellpadding="0" cellspacing="0" border="0"
         aria-label="Ficha técnica" style="border-collapse:collapse;font-family:Arial,Helvetica,sans-serif;">
    {''.join(html_rows)}
  </table>
</td></tr>
<tr><td align="center" style="padding:0 24px 28px;">
  <table role="presentation" align="center" cellpadding="0" cellspacing="0" border="0">
    <tr><td align="center" bgcolor="#0284c7" style="background-color:#0284c7;border-radius:6px;mso-padding-alt:12px 22px;">
      <a href="{escape(dashboard_url, quote=True)}" target="_blank"
         style="display:inline-block;background-color:#0284c7;color:#ffffff;text-decoration:none;
                padding:12px 22px;border-radius:6px;font-weight:600;font-size:14px;line-height:22px;">
        Ver consola en vivo · demo.sentinelai.ar
      </a>
    </td></tr>
  </table>
</td></tr>
<tr><td style="padding:20px 24px;border-top:1px solid #e2e8f0;color:#64748b;font-size:12px;line-height:19px;">
  {escape(footer)}
</td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr></table>
</body></html>
"""
    return subject, plain_body, html_body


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
    site_name: str | None = None,
    quarantine_seconds: int | None = None,
    dashboard_url: str | None = None,
    manual_release: bool = False,
) -> None:
    """Send a text/HTML alert; recipient overrides take precedence over the env.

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
        from_name = os.getenv("SMTP_FROM_NAME", "").strip() or "SentinelAI Alertas"
        dashboard = (
            dashboard_url if dashboard_url is not None
            else os.getenv("SENTINEL_DASHBOARD_URL", "")
        ).strip() or DEFAULT_DASHBOARD_URL

        state = "Cuarentena activada" if is_blocked else "Cuarentena liberada"
        subject, plain_body, html_body = _alert_content(
            source_ip, mse_score, is_blocked, site_name=site_name,
            quarantine_seconds=quarantine_seconds, dashboard_url=dashboard,
            manual_release=manual_release,
        )
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = formataddr((from_name, sender))
        message["To"] = ", ".join(addresses)
        message.set_content(plain_body)
        message.add_alternative(html_body, subtype="html")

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
