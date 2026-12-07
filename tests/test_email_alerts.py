"""SMTP configuration and concurrent quarantine notifications, without network I/O."""

from __future__ import annotations

import asyncio
import os
import smtplib
import ssl
import subprocess
import sys
import threading
import unittest
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch
from zoneinfo import ZoneInfoNotFoundError

from sqlalchemy.exc import SQLAlchemyError


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "SentinelAI-Backend"))
import email_alerts  # noqa: E402
import main  # noqa: E402


SMTP_ENV = {
    "SMTP_HOST": "smtp.example.test",
    "SMTP_USERNAME": "sender@example.test",
    "SMTP_PASSWORD": "smtp-test-secret",
}
SOURCE_IP = "192.0.2.25"
MSE = 0.012345
DEFAULT_RECIPIENTS = ["aufredes@uade.edu.ar", "fmayordomo@uade.edu.ar"]
SITE_RECIPIENTS = ["site-security@example.org", "site-operator@example.org"]


class EmailAlertTests(unittest.TestCase):
    def setUp(self) -> None:
        self.environment = patch.dict(os.environ, SMTP_ENV, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.smtp_factory = self.enterContext(patch.object(email_alerts.smtplib, "SMTP"))
        self.ssl_factory = self.enterContext(patch.object(email_alerts.smtplib, "SMTP_SSL"))
        self.smtp = self.smtp_factory.return_value.__enter__.return_value
        self.ssl_smtp = self.ssl_factory.return_value.__enter__.return_value
        self.smtp.send_message.return_value = {}
        self.ssl_smtp.send_message.return_value = {}

    def test_defaults_use_starttls_before_login_and_default_recipients(self) -> None:
        email_alerts._send_email_alert(SOURCE_IP, MSE, True)

        self.smtp_factory.assert_called_once_with("smtp.example.test", 587, timeout=10)
        self.ssl_factory.assert_not_called()
        self.assertEqual(
            [entry[0] for entry in self.smtp.method_calls],
            ["starttls", "login", "send_message"],
        )
        context = self.smtp.starttls.call_args.kwargs["context"]
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.smtp.login.assert_called_once_with("sender@example.test", "smtp-test-secret")
        delivery = self.smtp.send_message.call_args
        self.assertEqual(delivery.kwargs["to_addrs"], DEFAULT_RECIPIENTS)
        self.assertEqual(delivery.kwargs["from_addr"], "sender@example.test")
        self.assertEqual(str(delivery.args[0]["To"]), ", ".join(DEFAULT_RECIPIENTS))
        self.assertEqual(
            str(delivery.args[0]["From"]), "SentinelAI Alertas <sender@example.test>",
        )

    def test_empty_recipient_environment_uses_defaults(self) -> None:
        for value in ("", " \t ", " , , "):
            with self.subTest(value=value), patch.dict(os.environ, {"ALERT_EMAIL_RECIPIENTS": value}):
                email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                self.assertEqual(self.smtp.send_message.call_args.kwargs["to_addrs"], DEFAULT_RECIPIENTS)

    def test_recipient_environment_override_trims_whitespace(self) -> None:
        os.environ["ALERT_EMAIL_RECIPIENTS"] = " first@example.test, , second@example.test "
        email_alerts._send_email_alert(SOURCE_IP, MSE, True)
        self.assertEqual(
            self.smtp.send_message.call_args.kwargs["to_addrs"],
            ["first@example.test", "second@example.test"],
        )

    def test_parameter_recipients_override_environment_or_defaults(self) -> None:
        for configured in ("", "env@example.test"):
            with self.subTest(configured=configured), patch.dict(
                os.environ, {"ALERT_EMAIL_RECIPIENTS": configured},
            ):
                email_alerts._send_email_alert(SOURCE_IP, MSE, True, recipients=(" site@example.test ",))
                self.assertEqual(self.smtp.send_message.call_args.kwargs["to_addrs"], ["site@example.test"])

    def test_explicit_empty_recipients_skip_smtp(self) -> None:
        email_alerts._send_email_alert(SOURCE_IP, MSE, True, recipients=[])
        self.smtp_factory.assert_not_called()
        self.ssl_factory.assert_not_called()

    def test_sender_override_and_empty_sender_fallback(self) -> None:
        for value, expected in (("alerts@example.test", "alerts@example.test"), (" ", SMTP_ENV["SMTP_USERNAME"])):
            with self.subTest(value=value), patch.dict(os.environ, {"SMTP_FROM": value}):
                email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                delivery = self.smtp.send_message.call_args
                self.assertEqual(delivery.kwargs["from_addr"], expected)
                self.assertEqual(parseaddr(str(delivery.args[0]["From"])), ("SentinelAI Alertas", expected))

    def test_sender_display_name_override_roundtrips_with_mime_alternatives(self) -> None:
        for name in ("Seguridad · Depósito Central", "", " "):
            with self.subTest(name=name), patch.dict(os.environ, {"SMTP_FROM_NAME": name}):
                email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                message = self.smtp.send_message.call_args.args[0]
                parsed = BytesParser(policy=policy.default).parsebytes(message.as_bytes())
                self.assertEqual(
                    parseaddr(str(parsed["From"])),
                    (name.strip() or "SentinelAI Alertas", SMTP_ENV["SMTP_USERNAME"]),
                )
                self.assertEqual(parsed.get_content_type(), "multipart/alternative")
                self.assertIn("Alerta crítica", str(parsed["Subject"]))
                self.assertIn("ALERTA CRÍTICA", parsed.get_body(("plain",)).get_content())
                self.assertIn("ALERTA CRÍTICA", parsed.get_body(("html",)).get_content())

    def test_multipart_spanish_message_includes_subject_state_ip_mse_art_utc_and_link(self) -> None:
        now = datetime(2026, 12, 7, 18, 30, tzinfo=timezone.utc)
        with patch.object(email_alerts, "datetime") as clock:
            clock.now.return_value = now
            cases = (
                (True, "Cuarentena activada (iptables DROP)",
                 "ALERTA CRÍTICA · CUARENTENA ACTIVA", "#dc2626", "#fef2f2", "#fecaca",
                 f"[SentinelAI] Alerta crítica — IP bloqueada en cuarentena ({SOURCE_IP})"),
                (False, "Cuarentena liberada (regla removida)",
                 "CUARENTENA LIBERADA · IP HABILITADA", "#15803d", "#f0fdf4", "#bbf7d0",
                 f"[SentinelAI] Cuarentena liberada — IP rehabilitada ({SOURCE_IP})"),
            )
            for blocked, state, badge, color, background, border, subject in cases:
                with self.subTest(blocked=blocked):
                    email_alerts._send_email_alert(SOURCE_IP, MSE, blocked)
                    message = self.smtp.send_message.call_args.args[0]
                    self.assertEqual(str(message["Subject"]), subject)
                    self.assertEqual(message.get_content_type(), "multipart/alternative")
                    self.assertEqual(
                        [part.get_content_type() for part in message.iter_parts()],
                        ["text/plain", "text/html"],
                    )
                    plain = message.get_body(("plain",)).get_content()
                    html = message.get_body(("html",)).get_content()
                    for body in (plain, html):
                        for text in (
                            "SentinelAI · IDPS Distribuido", state, badge, SOURCE_IP, "0.012345",
                            "07/12/2026 15:30:00 ART", "2026-12-07T18:30:00+00:00",
                            "UTC", "https://demo.sentinelai.ar", "no responda a esta dirección",
                        ):
                            self.assertIn(text, body)
                        self.assertNotIn("Sitio monitoreado", body)
                        self.assertNotIn("Duración de bloqueo", body)
                    for expected_color in (color, background, border):
                        self.assertIn(expected_color, html)
                    self.assertIn("Ficha técnica", plain)
                    self.assertNotIn("<html", plain)
            clock.now.assert_called_with(timezone.utc)

    def test_manual_release_has_distinct_plain_and_html_text_with_same_green_badge(self) -> None:
        email_alerts._send_email_alert(SOURCE_IP, MSE, False, manual_release=True)
        message = self.smtp.send_message.call_args.args[0]
        for subtype in ("plain", "html"):
            body = message.get_body((subtype,)).get_content()
            self.assertIn("Cuarentena revertida manualmente (regla removida)", body)
            self.assertIn(
                "Un operador revirtió manualmente la cuarentena desde la consola y "
                "la regla de bloqueo fue removida del firewall.", body,
            )
            self.assertIn("CUARENTENA LIBERADA · IP HABILITADA", body)
            self.assertNotIn("Expiró el tiempo de cuarentena", body)
        html = message.get_body(("html",)).get_content()
        for color in ("#15803d", "#f0fdf4", "#bbf7d0"):
            self.assertIn(color, html)

    def test_default_and_explicit_false_keep_automatic_release_text(self) -> None:
        for options in ({}, {"manual_release": False}):
            with self.subTest(options=options):
                email_alerts._send_email_alert(SOURCE_IP, MSE, False, **options)
                message = self.smtp.send_message.call_args.args[0]
                for subtype in ("plain", "html"):
                    body = message.get_body((subtype,)).get_content()
                    self.assertIn("Cuarentena liberada (regla removida)", body)
                    self.assertIn(
                        "Expiró el tiempo de cuarentena configurado y la regla de bloqueo "
                        "fue removida automáticamente del firewall.", body,
                    )
                    self.assertNotIn("Un operador revirtió manualmente", body)

    def test_telegram_manual_release_text_and_automatic_backward_compatibility(self) -> None:
        with (
            patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "test-token", "TELEGRAM_CHAT_ID": "test-chat"}),
            patch.object(main.requests, "post") as post,
        ):
            post.return_value.status_code = 200
            main._send_telegram_alert(SOURCE_IP, MSE, False)
            self.assertEqual(
                post.call_args.kwargs["json"]["text"],
                "🚨 *ALERTA SentinelAI* 🚨\n\n"
                "Se ha quitado la siguiente IP de cuarentena.\n\n"
                f"✅ *IP de origen:* `{SOURCE_IP}`\n",
            )
            main._send_telegram_alert(SOURCE_IP, MSE, False, manual_release=True)
            text = post.call_args.kwargs["json"]["text"]
            self.assertIn("Un operador revirtió manualmente la cuarentena desde la consola", text)
            self.assertIn(SOURCE_IP, text)
            self.assertEqual(post.call_count, 2)

    def test_optional_site_and_block_duration_in_both_alternatives(self) -> None:
        for blocked in (True, False):
            with self.subTest(blocked=blocked):
                email_alerts._send_email_alert(
                    SOURCE_IP, MSE, blocked, site_name="Depósito Central", quarantine_seconds=60,
                )
                message = self.smtp.send_message.call_args.args[0]
                for subtype in ("plain", "html"):
                    body = message.get_body((subtype,)).get_content()
                    self.assertIn("Sitio monitoreado", body)
                    self.assertIn("Depósito Central", body)
                    if blocked:
                        self.assertIn("Duración de bloqueo", body)
                        self.assertIn("60 segundos", body)
                    else:
                        self.assertNotIn("Duración de bloqueo", body)
                        self.assertNotIn("60 segundos", body)

    def test_dashboard_url_default_environment_and_parameter_priority(self) -> None:
        cases = (
            ("", None, "https://demo.sentinelai.ar"),
            ("https://console.example.test/env", None, "https://console.example.test/env"),
            ("https://console.example.test/env", "https://console.example.test/site", "https://console.example.test/site"),
        )
        for env_url, override, expected in cases:
            with self.subTest(env_url=env_url, override=override), patch.dict(
                os.environ, {"SENTINEL_DASHBOARD_URL": env_url},
            ):
                email_alerts._send_email_alert(SOURCE_IP, MSE, True, dashboard_url=override)
                message = self.smtp.send_message.call_args.args[0]
                self.assertIn(expected, message.get_body(("plain",)).get_content())
                self.assertIn(f'href="{expected}"', message.get_body(("html",)).get_content())

    def test_html_escapes_optional_site_and_dashboard_attributes(self) -> None:
        site = 'Depósito <script>alert("site")</script> & oficinas'
        url = 'https://console.example.test/?site="central"&mode=live'
        email_alerts._send_email_alert(SOURCE_IP, MSE, True, site_name=site, dashboard_url=url)
        message = self.smtp.send_message.call_args.args[0]
        plain = message.get_body(("plain",)).get_content()
        html = message.get_body(("html",)).get_content()
        self.assertIn(site, plain)
        self.assertIn(url, plain)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn(
            'href="https://console.example.test/?site=&quot;central&quot;&amp;mode=live"', html,
        )

    def test_timezone_fallback_preserves_art_offset_and_previous_calendar_day(self) -> None:
        now = datetime(2026, 12, 7, 1, 2, 3, tzinfo=timezone.utc)
        with (
            patch.object(email_alerts, "datetime") as clock,
            patch.object(email_alerts, "ZoneInfo", side_effect=ZoneInfoNotFoundError),
        ):
            clock.now.return_value = now
            email_alerts._send_email_alert(SOURCE_IP, MSE, False)
        message = self.smtp.send_message.call_args.args[0]
        for subtype in ("plain", "html"):
            body = message.get_body((subtype,)).get_content()
            self.assertIn("06/12/2026 22:02:03 ART", body)
            self.assertIn("2026-12-07T01:02:03+00:00", body)

    def test_direct_ssl_by_port_or_flag_uses_verified_context(self) -> None:
        for settings, port in (({"SMTP_PORT": "465"}, 465), ({"SMTP_PORT": "2465", "SMTP_USE_SSL": "true"}, 2465)):
            with self.subTest(settings=settings), patch.dict(os.environ, settings):
                self.ssl_factory.reset_mock()
                email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                self.assertEqual(self.ssl_factory.call_args.args, ("smtp.example.test", port))
                context = self.ssl_factory.call_args.kwargs["context"]
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.ssl_smtp.starttls.assert_not_called()
                self.ssl_smtp.login.assert_called_once_with(SMTP_ENV["SMTP_USERNAME"], SMTP_ENV["SMTP_PASSWORD"])
                self.ssl_smtp.send_message.assert_called_once()
        self.smtp_factory.assert_not_called()

    def test_explicit_tls_disable_and_custom_port_timeout(self) -> None:
        os.environ.update({"SMTP_USE_TLS": "false", "SMTP_PORT": "2525", "SMTP_TIMEOUT_SECONDS": "3.5"})
        email_alerts._send_email_alert(SOURCE_IP, MSE, True)
        self.smtp_factory.assert_called_once_with("smtp.example.test", 2525, timeout=3.5)
        self.smtp.starttls.assert_not_called()
        self.smtp.send_message.assert_called_once()

    def test_missing_credentials_skip_smtp_without_logging_password(self) -> None:
        for name in SMTP_ENV:
            for value in (None, ""):
                with self.subTest(name=name, value=value), patch.dict(os.environ):
                    if value is None:
                        os.environ.pop(name)
                    else:
                        os.environ[name] = value
                    with self.assertLogs("sentinelai", level="WARNING") as logs:
                        email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                    self.assertIn("faltan SMTP_HOST, SMTP_USERNAME o SMTP_PASSWORD", " ".join(logs.output))
                    self.assertNotIn(SMTP_ENV["SMTP_PASSWORD"], " ".join(logs.output))
        self.smtp_factory.assert_not_called()
        self.ssl_factory.assert_not_called()

    def test_invalid_settings_or_headers_fail_without_network_or_secret_logging(self) -> None:
        settings = [
            {"SMTP_PORT": value} for value in ("invalid", "0", "65536")
        ] + [
            {"SMTP_TIMEOUT_SECONDS": value} for value in ("invalid", "0", "-1", "nan", "inf")
        ] + [
            {"SMTP_USE_TLS": "invalid"}, {"SMTP_USE_SSL": "invalid"},
            {"SMTP_FROM": "sender@example.test\nBcc: hidden@example.test"},
            {"SMTP_FROM_NAME": "SentinelAI\nBcc: hidden@example.test"},
            {"ALERT_EMAIL_RECIPIENTS": "user@example.test\nBcc: hidden@example.test"},
        ]
        for configuration in settings:
            with self.subTest(configuration=configuration), patch.dict(os.environ, configuration):
                with self.assertLogs("sentinelai", level="ERROR") as logs:
                    email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                self.assertNotIn(SMTP_ENV["SMTP_PASSWORD"], " ".join(logs.output))
        self.smtp_factory.assert_not_called()
        self.ssl_factory.assert_not_called()

    def test_smtp_errors_and_timeouts_do_not_escape_or_log_response_secrets(self) -> None:
        secret = SMTP_ENV["SMTP_PASSWORD"]
        cases = (
            (self.smtp_factory, TimeoutError(secret)),
            (self.smtp.starttls, smtplib.SMTPNotSupportedError(secret)),
            (self.smtp.starttls, ssl.SSLError(secret)),
            (self.smtp.login, smtplib.SMTPAuthenticationError(535, secret.encode())),
            (self.smtp.send_message, smtplib.SMTPException(secret)),
        )
        for operation, error in cases:
            with self.subTest(error=type(error).__name__):
                operation.side_effect = error
                with self.assertLogs("sentinelai", level="ERROR") as logs:
                    email_alerts._send_email_alert(SOURCE_IP, MSE, True)
                self.assertIn(type(error).__name__, " ".join(logs.output))
                self.assertNotIn(secret, " ".join(logs.output))
                operation.side_effect = None

    def test_partial_recipient_refusal_is_logged(self) -> None:
        self.smtp.send_message.return_value = {DEFAULT_RECIPIENTS[0]: (550, b"rejected")}
        with self.assertLogs("sentinelai", level="WARNING") as logs:
            email_alerts._send_email_alert(SOURCE_IP, MSE, True)
        self.assertIn("rechazó 1 destinatarios", " ".join(logs.output))


class QuarantineNotificationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.site = SimpleNamespace(name="Depósito Central")
        self.config = SimpleNamespace(email_alerts_enabled=True, alert_email_recipients=list(SITE_RECIPIENTS))
        self.lookup = self.enterContext(patch.object(main, "get_site_config", return_value=(self.site, self.config)))

    async def test_block_and_release_send_both_channels_and_remove_firewall(self) -> None:
        await self._exercise_quarantine()

    async def test_smtp_error_or_timeout_does_not_interrupt_telegram_or_release(self) -> None:
        for error in (smtplib.SMTPException("smtp-test-secret"), TimeoutError("smtp-test-secret")):
            with self.subTest(error=type(error).__name__):
                await self._exercise_quarantine(error)

    async def _exercise_quarantine(self, error: Exception | None = None) -> None:
        firewall_ok = subprocess.CompletedProcess(["iptables"], 0, stdout="", stderr="")
        with (
            patch.dict(os.environ, SMTP_ENV, clear=True),
            patch.object(email_alerts.smtplib, "SMTP") as smtp,
            patch.object(email_alerts.smtplib, "SMTP_SSL") as smtp_ssl,
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "QUARANTINE_SECONDS", 0),
            patch.object(main.subprocess, "run", return_value=firewall_ok) as firewall,
            patch.object(main, "release_quarantine_state", return_value=True) as release,
            patch.object(main.app.state, "audit_log", MagicMock(), create=True),
            self.assertLogs("sentinelai", level="INFO") as logs,
        ):
            connection = smtp.return_value.__enter__.return_value
            connection.send_message.return_value = {}
            connection.send_message.side_effect = error
            await main._notify_and_release_quarantine(3, SOURCE_IP, MSE, site_name="Depósito Central")
            telegram.assert_has_calls([call(SOURCE_IP, MSE, True), call(SOURCE_IP, MSE, False)], any_order=True)
            self.assertEqual(telegram.call_count, 2)
            self.assertEqual(connection.send_message.call_count, 2)
            subjects = [str(entry.args[0]["Subject"]) for entry in connection.send_message.call_args_list]
            self.assertTrue(any("Alerta crítica" in subject for subject in subjects))
            self.assertTrue(any("Cuarentena liberada" in subject for subject in subjects))
            for delivery in connection.send_message.call_args_list:
                message = delivery.args[0]
                self.assertEqual(delivery.kwargs["to_addrs"], SITE_RECIPIENTS)
                for subtype in ("plain", "html"):
                    self.assertIn("Depósito Central", message.get_body((subtype,)).get_content())
                if "Alerta crítica" in str(message["Subject"]):
                    self.assertIn("0 segundos", message.get_body(("plain",)).get_content())
            release.assert_called_once_with(3, SOURCE_IP, expected_event_id=None)
            self.assertEqual([entry.args[0][5] for entry in firewall.call_args_list], ["-C", "-D"])
            smtp_ssl.assert_not_called()
            self.assertNotIn(SMTP_ENV["SMTP_PASSWORD"], " ".join(logs.output))

    async def test_unexpected_failure_in_either_channel_is_isolated(self) -> None:
        for failing in ("_send_email_alert", "_send_telegram_alert"):
            with (
                self.subTest(failing=failing),
                patch.object(main, "_send_email_alert") as email,
                patch.object(main, "_send_telegram_alert") as telegram,
                patch.object(main, "_remove_quarantine", new_callable=AsyncMock) as release,
                self.assertLogs("sentinelai", level="ERROR") as logs,
            ):
                (email if failing == "_send_email_alert" else telegram).side_effect = RuntimeError("smtp-test-secret")
                await main._notify_and_release_quarantine(3, SOURCE_IP, MSE)
                email.assert_called_once_with(
                    SOURCE_IP, MSE, True, recipients=SITE_RECIPIENTS,
                    site_name="Depósito Central", quarantine_seconds=main.QUARANTINE_SECONDS,
                )
                telegram.assert_called_once_with(SOURCE_IP, MSE, True)
                release.assert_awaited_once_with(
                    3, SOURCE_IP, main.QUARANTINE_SECONDS, MSE, None, None, site_name=None,
                )
                self.assertNotIn(SMTP_ENV["SMTP_PASSWORD"], " ".join(logs.output))

    async def test_slow_email_leaves_telegram_timer_and_event_loop_running(self) -> None:
        email_started = threading.Event()
        finish_email = threading.Event()
        release_started = asyncio.Event()

        def slow_email(*args: object, **kwargs: object) -> None:
            email_started.set()
            if not finish_email.wait(timeout=3):
                raise TimeoutError("Test did not unblock SMTP")

        async def release(*args: object, **kwargs: object) -> None:
            release_started.set()

        with (
            patch.object(main, "_send_email_alert", side_effect=slow_email) as email,
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "_remove_quarantine", side_effect=release),
        ):
            task = asyncio.create_task(main._notify_and_release_quarantine(3, SOURCE_IP, MSE))
            try:
                self.assertTrue(await asyncio.to_thread(email_started.wait, 2))
                await asyncio.wait_for(release_started.wait(), timeout=1)
                self.assertFalse(task.done())
                telegram.assert_called_once_with(SOURCE_IP, MSE, True)
                email.assert_called_once_with(
                    SOURCE_IP, MSE, True, recipients=SITE_RECIPIENTS,
                    site_name="Depósito Central", quarantine_seconds=main.QUARANTINE_SECONDS,
                )
            finally:
                finish_email.set()
                await asyncio.wait_for(task, timeout=2)

    async def test_site_lookup_failure_does_not_interrupt_telegram_or_release(self) -> None:
        self.lookup.side_effect = SQLAlchemyError("database unavailable")
        with (
            patch.object(main, "_send_email_alert") as email,
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "_remove_quarantine", new_callable=AsyncMock) as release,
            self.assertLogs("sentinelai", level="ERROR"),
        ):
            await main._notify_and_release_quarantine(3, SOURCE_IP, MSE)
            email.assert_not_called()
            telegram.assert_called_once_with(SOURCE_IP, MSE, True)
            release.assert_awaited_once()

    async def test_missing_site_or_config_skips_email_for_both_events(self) -> None:
        for result in (None, (self.site, None)):
            with self.subTest(result=result), patch.object(main, "_send_email_alert") as email, patch.object(
                main, "_send_telegram_alert",
            ) as telegram:
                self.lookup.return_value = result
                for blocked in (True, False):
                    await main._send_alert_notifications(3, SOURCE_IP, MSE, blocked)
                email.assert_not_called()
                self.assertEqual(telegram.call_count, 2)

    async def test_release_reloads_preferences_changed_during_quarantine(self) -> None:
        for change in ("disabled", "empty", "new_recipients", "unavailable"):
            with self.subTest(change=change):
                self.lookup.side_effect = None
                self.config.email_alerts_enabled = True
                self.config.alert_email_recipients = list(SITE_RECIPIENTS)
                blocked_email_sent = threading.Event()

                def delivered(*args: object, **kwargs: object) -> None:
                    blocked_email_sent.set()

                async def expire(_delay: int) -> None:
                    self.assertTrue(await asyncio.to_thread(blocked_email_sent.wait, 2))
                    if change == "disabled":
                        self.config.email_alerts_enabled = False
                    elif change == "empty":
                        self.config.alert_email_recipients = []
                    elif change == "new_recipients":
                        self.config.alert_email_recipients = ["updated@example.org"]
                    else:
                        self.lookup.side_effect = SQLAlchemyError("database unavailable at release")

                with (
                    patch.object(main, "_send_email_alert", side_effect=delivered) as email,
                    patch.object(main, "_send_telegram_alert") as telegram,
                    patch.object(main.asyncio, "sleep", side_effect=expire),
                    patch.object(main.subprocess, "run", return_value=subprocess.CompletedProcess(["iptables"], 0)) as firewall,
                    patch.object(main, "release_quarantine_state", return_value=True) as release,
                    patch.object(main.app.state, "audit_log", MagicMock(), create=True),
                ):
                    await main._notify_and_release_quarantine(3, SOURCE_IP, MSE)
                    self.assertEqual(telegram.call_count, 2)
                    release.assert_called_once()
                    self.assertEqual([item.args[0][5] for item in firewall.call_args_list], ["-C", "-D"])
                    self.assertEqual(email.call_args_list[0].kwargs["recipients"], SITE_RECIPIENTS)
                    if change == "new_recipients":
                        self.assertEqual(email.call_count, 2)
                        self.assertEqual(email.call_args_list[1].args[2], False)
                        self.assertEqual(email.call_args_list[1].kwargs["recipients"], ["updated@example.org"])
                    else:
                        self.assertEqual(email.call_count, 1)

    async def test_slow_config_lookup_does_not_block_telegram_or_timer(self) -> None:
        lookup_started = threading.Event()
        finish_lookup = threading.Event()
        timer_started = asyncio.Event()

        def lookup(_site_id: int) -> object:
            lookup_started.set()
            if not finish_lookup.wait(3):
                raise TimeoutError("Test did not unblock lookup")
            return self.site, self.config

        async def timer(*args: object, **kwargs: object) -> None:
            timer_started.set()

        self.lookup.side_effect = lookup
        with (
            patch.object(main, "_send_email_alert"),
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "_remove_quarantine", side_effect=timer),
        ):
            task = asyncio.create_task(main._notify_and_release_quarantine(3, SOURCE_IP, MSE))
            try:
                self.assertTrue(await asyncio.to_thread(lookup_started.wait, 2))
                await asyncio.wait_for(timer_started.wait(), timeout=1)
                telegram.assert_called_once_with(SOURCE_IP, MSE, True)
                self.assertFalse(task.done())
            finally:
                finish_lookup.set()
                await asyncio.wait_for(task, timeout=2)

    async def test_site_recipients_are_isolated_between_sites(self) -> None:
        other_config = SimpleNamespace(email_alerts_enabled=True, alert_email_recipients=["other-site@example.org"])
        self.lookup.side_effect = lambda site_id: (self.site, self.config if site_id == 3 else other_config)
        with patch.object(main, "_send_email_alert") as email, patch.object(main, "_send_telegram_alert"):
            for site_id in (3, 4):
                for blocked in (True, False):
                    await main._send_alert_notifications(site_id, SOURCE_IP, MSE, blocked)
            self.assertEqual(
                [item.kwargs["recipients"] for item in email.call_args_list],
                [SITE_RECIPIENTS, SITE_RECIPIENTS, ["other-site@example.org"], ["other-site@example.org"]],
            )

    async def test_uncommitted_release_does_not_emit_notifications_even_if_rule_was_removed(self) -> None:
        with (
            patch.object(main.subprocess, "run", return_value=subprocess.CompletedProcess(["iptables"], 0)),
            patch.object(main, "release_quarantine_state", return_value=False),
            patch.object(main, "find_active_quarantines", return_value=[]),
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "_send_email_alert") as email,
            patch.object(main.app.state, "audit_log", MagicMock(), create=True),
        ):
            await main._remove_quarantine(3, SOURCE_IP, delay=0, mse_score=MSE)
            telegram.assert_not_called()
            email.assert_not_called()

    async def test_absent_rule_does_not_emit_release_notifications(self) -> None:
        absent = subprocess.CompletedProcess(["iptables"], 1, stdout="", stderr="Bad rule (matching rule missing)")
        with (
            patch.object(main.subprocess, "run", return_value=absent),
            patch.object(main, "release_quarantine_state", return_value=True),
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "_send_email_alert") as email,
            patch.object(main.app.state, "audit_log", MagicMock(), create=True),
        ):
            await main._remove_quarantine(3, SOURCE_IP, delay=0, mse_score=MSE)
            telegram.assert_not_called()
            email.assert_not_called()


if __name__ == "__main__":
    unittest.main()
