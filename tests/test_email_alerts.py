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
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, call, patch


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
                self.assertEqual(str(delivery.args[0]["From"]), expected)

    def test_plain_text_spanish_message_includes_state_ip_mse_and_utc(self) -> None:
        now = datetime(2026, 12, 7, 18, 30, tzinfo=timezone.utc)
        with patch.object(email_alerts, "datetime") as clock:
            clock.now.return_value = now
            for blocked, state in ((True, "Cuarentena activada"), (False, "Cuarentena liberada")):
                with self.subTest(blocked=blocked):
                    email_alerts._send_email_alert(SOURCE_IP, MSE, blocked)
                    message = self.smtp.send_message.call_args.args[0]
                    self.assertEqual(message.get_content_type(), "text/plain")
                    self.assertFalse(message.is_multipart())
                    self.assertIn(state, str(message["Subject"]))
                    self.assertIn(SOURCE_IP, str(message["Subject"]))
                    for text in (state, SOURCE_IP, "0.012345", "UTC", "2026-12-07T18:30:00+00:00"):
                        self.assertIn(text, message.get_content())
                    self.assertNotIn("<html", message.get_content())
            clock.now.assert_called_with(timezone.utc)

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
            await main._notify_and_release_quarantine(3, SOURCE_IP, MSE)
            telegram.assert_has_calls([call(SOURCE_IP, MSE, True), call(SOURCE_IP, MSE, False)], any_order=True)
            self.assertEqual(telegram.call_count, 2)
            self.assertEqual(connection.send_message.call_count, 2)
            subjects = [str(entry.args[0]["Subject"]) for entry in connection.send_message.call_args_list]
            self.assertTrue(any("Cuarentena activada" in subject for subject in subjects))
            self.assertTrue(any("Cuarentena liberada" in subject for subject in subjects))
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
                email.assert_called_once_with(SOURCE_IP, MSE, True)
                telegram.assert_called_once_with(SOURCE_IP, MSE, True)
                release.assert_awaited_once_with(3, SOURCE_IP, main.QUARANTINE_SECONDS, MSE, None, None)
                self.assertNotIn(SMTP_ENV["SMTP_PASSWORD"], " ".join(logs.output))

    async def test_slow_email_leaves_telegram_timer_and_event_loop_running(self) -> None:
        email_started = threading.Event()
        finish_email = threading.Event()
        release_started = asyncio.Event()

        def slow_email(*args: object) -> None:
            email_started.set()
            if not finish_email.wait(timeout=3):
                raise TimeoutError("Test did not unblock SMTP")

        async def release(*args: object) -> None:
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
                email.assert_called_once_with(SOURCE_IP, MSE, True)
            finally:
                finish_email.set()
                await asyncio.wait_for(task, timeout=2)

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
