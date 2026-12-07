"""Behavioral checks for the 75% API requirements using an in-memory database.

Starlette's TestClient is unavailable in the bundled environment (it requires
the optional ``httpx2`` package), so ``request_json`` drives the ASGI app
directly. This still exercises routing, request validation, and dependencies.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import smtplib
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlencode

import fastapi.dependencies.utils
import fastapi.routing
from fastapi import BackgroundTasks, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import create_engine, delete, event, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "SentinelAI-Backend"))
import auth  # noqa: E402
import main  # noqa: E402
import email_alerts  # noqa: E402
import state_store  # noqa: E402
from models import (  # noqa: E402
    ActiveQuarantine,
    Base,
    CriticalAlert,
    DetectionAlert,
    MitigationEvent,
    Sensor,
    Site,
    SiteConfig,
)

P90 = 4.122895188629627e-05
P99_9 = 0.0014348300639540836
SMTP_TEST_ENV = {
    "SMTP_HOST": "smtp.example.test", "SMTP_PORT": "587",
    "SMTP_USERNAME": "sender@example.org", "SMTP_PASSWORD": "smtp-test-secret",
    "SMTP_FROM": "sender@example.org", "SMTP_FROM_NAME": "SentinelAI Alertas",
    "SMTP_USE_TLS": "true", "SMTP_USE_SSL": "false", "SMTP_TIMEOUT_SECONDS": "10",
    "ALERT_EMAIL_RECIPIENTS": "global@example.org",
}


async def _asgi_request(
    method: str,
    path: str,
    *,
    token: str | None = None,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    payload = json.dumps(body).encode() if body is not None else b""
    headers = [(b"content-type", b"application/json")]
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    messages: list[dict[str, Any]] = []
    request_consumed = False

    async def receive() -> dict[str, Any]:
        nonlocal request_consumed
        if not request_consumed:
            request_consumed = True
            return {"type": "http.request", "body": payload, "more_body": False}
        # The app can poll for disconnect while it streams the response.
        await asyncio.sleep(3600)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": urlencode(query or {}).encode(),
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    await asyncio.wait_for(main.app(scope, receive, send), timeout=5)
    status = next(message["status"] for message in messages if message["type"] == "http.response.start")
    response = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
    return status, json.loads(response) if response else None


def request_json(
    method: str,
    path: str,
    *,
    token: str | None = None,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    async def run_inline(func: Any, *args: Any, **kwargs: Any) -> Any:
        # This sandbox cannot start AnyIO worker threads. Test the ASGI path
        # with synchronous handlers running on the current event loop instead.
        return func(*args, **kwargs)

    with patch.object(fastapi.routing, "run_in_threadpool", run_inline), patch.object(
        fastapi.dependencies.utils, "run_in_threadpool", run_inline
    ):
        return asyncio.run(_asgi_request(method, path, token=token, query=query, body=body))


class Api75Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite+pysqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        event.listen(
            self.engine,
            "connect",
            lambda connection, _record: connection.execute("PRAGMA foreign_keys=ON"),
        )
        Base.metadata.create_all(self.engine)
        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.sensor_token_a = "sensor-a-" + "a" * 48
        self.sensor_token_b = "sensor-b-" + "b" * 48
        self.admin_token = "admin-" + "c" * 48
        with self.session_factory.begin() as db:
            site_a = Site(slug="site-a", name="Site A")
            site_b = Site(slug="site-b", name="Site B")
            db.add_all([site_a, site_b])
            db.flush()
            self.site_a_id, self.site_b_id = site_a.id, site_b.id
            sensor_a = Sensor(
                site_id=site_a.id,
                name="edge-a",
                token_hash=hashlib.sha256(self.sensor_token_a.encode()).hexdigest(),
            )
            sensor_b = Sensor(
                site_id=site_b.id,
                name="edge-b",
                token_hash=hashlib.sha256(self.sensor_token_b.encode()).hexdigest(),
            )
            db.add_all([sensor_a, sensor_b])
            db.flush()
            self.sensor_a_id, self.sensor_b_id = sensor_a.id, sensor_b.id
            db.add_all(
                [
                    SiteConfig(site_id=site_a.id, active_response_enabled=True),
                    SiteConfig(site_id=site_b.id, active_response_enabled=True),
                ]
            )
        self.patches = [
            patch.object(auth, "SessionLocal", self.session_factory),
            patch.object(state_store, "SessionLocal", self.session_factory),
            patch.object(main, "CRITICAL_FLOOR", main.DEFAULT_CRITICAL_FLOOR),
            patch.object(main, "_send_telegram_alert"),
            patch.dict(
                os.environ,
                {"SENTINEL_ADMIN_TOKEN_SHA256": hashlib.sha256(self.admin_token.encode()).hexdigest()},
            ),
        ]
        for item in self.patches:
            item.start()
        self.addCleanup(self._cleanup)
        self.audit_log = MemoryAuditLog()
        main.app.state.model = object()
        main.app.state.scaler = object()
        main.app.state.audit_log = self.audit_log
        main.app.state.database_ready = True
        main._CRITICAL_WRITE_CACHE.clear()
        main._QUARANTINE_GENERATIONS.clear()

    def _cleanup(self) -> None:
        for item in reversed(self.patches):
            item.stop()
        self.engine.dispose()

    def test_asgi_harness_exercises_route(self) -> None:
        status, body = request_json("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ml_ready"])

    def _flow(self, source_ip: str = "8.8.8.8", *, link_degraded: bool = False) -> dict[str, Any]:
        return {
            "source_ip": source_ip,
            "destination_ip": "198.51.100.8",
            "destination_port": 443,
            "features": [0.0] * 78,
            "link_degraded": link_degraded,
        }

    def _seed_alert(
        self, site_id: int, sensor_id: int, source_ip: str, severity: str,
        *, occurred_at: datetime | None = None,
    ) -> None:
        with self.session_factory.begin() as db:
            db.add(DetectionAlert(
                site_id=site_id, sensor_id=sensor_id, source_ip=source_ip,
                destination_ip="198.51.100.8", destination_port=443,
                mse_score=0.01, severity=severity, anomaly=severity != "warning",
                unrecognized_device=False, link_degraded=False,
                informative_only_mode=False, mitigation_applied=False,
                occurred_at=occurred_at or datetime.now(timezone.utc),
            ))

    def _seed_quarantine(self, site_id: int, source_ip: str) -> int:
        now = datetime.now(timezone.utc)
        with self.session_factory.begin() as db:
            applied = MitigationEvent(
                site_id=site_id, event_type="APPLY", source_ip=source_ip,
                destination_ip="198.51.100.8", destination_port=443,
                mse_score=0.01, occurred_at=now,
            )
            db.add(applied)
            db.flush()
            db.add(ActiveQuarantine(
                site_id=site_id, source_ip=source_ip, applied_event_id=applied.id,
                destination_ip="198.51.100.8", destination_port=443,
                mse_score=0.01, quarantined_at=now,
                expires_at=now + timedelta(minutes=10),
            ))
            return applied.id

    def _seed_event(
        self, site_id: int, source_ip: str, occurred_at: datetime, *,
        event_type: str = "APPLY", original_event_id: int | None = None,
        sensor_id: int | None = None, nullable_fields: bool = False,
        reason: str | None = None,
    ) -> int:
        with self.session_factory.begin() as db:
            row = MitigationEvent(
                site_id=site_id, sensor_id=sensor_id, event_type=event_type,
                original_event_id=original_event_id, source_ip=source_ip,
                destination_ip=None if nullable_fields else "198.51.100.8",
                destination_port=None if nullable_fields else 443,
                mse_score=None if nullable_fields else 0.01,
                reason=reason, occurred_at=occurred_at,
            )
            db.add(row)
            db.flush()
            return row.id

    def test_alert_filters_and_site_scoped_reader_permissions(self) -> None:
        self._seed_alert(self.site_a_id, self.sensor_a_id, "10.0.0.5", "warning")
        self._seed_alert(self.site_a_id, self.sensor_a_id, "10.0.0.6", "high")
        self._seed_alert(self.site_b_id, self.sensor_b_id, "10.0.0.5", "critical")

        status, rows = request_json("GET", "/alerts", token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(len(rows), 3)

        status, rows = request_json(
            "GET", "/alerts", token=self.admin_token,
            query={"site_id": self.site_a_id, "severity": "high"},
        )
        self.assertEqual(status, 200)
        self.assertEqual([(row["site_id"], row["source_ip"]) for row in rows],
                         [(self.site_a_id, "10.0.0.6")])

        status, rows = request_json(
            "GET", "/alerts", token=self.admin_token,
            query={"sensor_id": self.sensor_b_id, "source_ip": "10.0.0.5"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "critical")

        status, rows = request_json("GET", "/alerts", token=self.sensor_token_a)
        self.assertEqual(status, 200)
        self.assertEqual({row["site_id"] for row in rows}, {self.site_a_id})
        self.assertEqual(len(rows), 2)
        self.assertEqual(request_json(
            "GET", "/alerts", token=self.sensor_token_a,
            query={"site_id": self.site_b_id},
        )[0], 403)
        self.assertEqual(request_json(
            "GET", "/alerts", token=self.admin_token,
            query={"severity": "emergency"},
        )[0], 422)
        self.assertEqual(request_json("GET", "/alerts")[0], 401)

    def test_alert_time_device_and_cursor_filters(self) -> None:
        base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        for minute, source_ip, unknown in ((0, "10.0.0.1", False), (10, "10.0.0.2", True),
                                           (20, "10.0.0.3", False), (30, "10.0.0.4", True)):
            self._seed_alert(self.site_a_id, self.sensor_a_id, source_ip, "high",
                             occurred_at=base + timedelta(minutes=minute))
            if unknown:
                with self.session_factory.begin() as db:
                    db.execute(update(DetectionAlert)
                               .where(DetectionAlert.source_ip == source_ip)
                               .values(unrecognized_device=True))
        self._seed_alert(self.site_b_id, self.sensor_b_id, "10.0.0.9", "high",
                         occurred_at=base + timedelta(minutes=15))

        def sources(**query: Any) -> list[str]:
            status, rows = request_json("GET", "/alerts", token=self.admin_token, query=query)
            self.assertEqual(status, 200, query)
            return [row["source_ip"] for row in rows]

        self.assertEqual(sources(), ["10.0.0.4", "10.0.0.3", "10.0.0.9", "10.0.0.2", "10.0.0.1"])
        # since is inclusive, until exclusive.
        self.assertEqual(sources(since=(base + timedelta(minutes=10)).isoformat(),
                                 until=(base + timedelta(minutes=30)).isoformat(),
                                 site_id=self.site_a_id), ["10.0.0.3", "10.0.0.2"])
        # Naive timestamps are UTC; offsets are honored (12:10Z == 09:10-03:00).
        self.assertEqual(sources(since="2026-01-01T12:20:00", site_id=self.site_a_id),
                         ["10.0.0.4", "10.0.0.3"])
        self.assertEqual(sources(since="2026-01-01T09:20:00-03:00", site_id=self.site_a_id),
                         ["10.0.0.4", "10.0.0.3"])
        self.assertEqual(sources(until="2026-01-01T09:10:00-03:00"), ["10.0.0.1"])
        self.assertEqual(sources(unrecognized_device="true"), ["10.0.0.4", "10.0.0.2"])
        self.assertEqual(sources(unrecognized_device="false", site_id=self.site_a_id),
                         ["10.0.0.3", "10.0.0.1"])

        # Cursor paging walks back through the newest-first list without gaps.
        status, page = request_json("GET", "/alerts", token=self.admin_token,
                                    query={"site_id": self.site_a_id, "limit": 3})
        self.assertEqual([row["source_ip"] for row in page], ["10.0.0.4", "10.0.0.3", "10.0.0.2"])
        status, page = request_json("GET", "/alerts", token=self.admin_token,
                                    query={"site_id": self.site_a_id, "limit": 3,
                                           "before_id": page[-1]["id"]})
        self.assertEqual([row["source_ip"] for row in page], ["10.0.0.1"])
        self.assertIsInstance(page, list)

        status, own = request_json("GET", "/alerts", token=self.sensor_token_b,
                                   query={"since": base.isoformat(), "unrecognized_device": "false"})
        self.assertEqual((status, [row["source_ip"] for row in own]), (200, ["10.0.0.9"]))
        for bad in ({"before_id": 0}, {"since": "ayer"}, {"unrecognized_device": "quizas"},
                    {"since": "2026-01-02T00:00:00Z", "until": "2026-01-01T00:00:00Z"},
                    {"since": "2026-01-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"}):
            self.assertEqual(request_json("GET", "/alerts", token=self.admin_token,
                                          query=bad)[0], 422, bad)

    def test_alert_detail_hides_other_sites_from_sensors(self) -> None:
        self._seed_alert(self.site_a_id, self.sensor_a_id, "10.0.0.5", "critical")
        self._seed_alert(self.site_b_id, self.sensor_b_id, "10.0.0.6", "warning")
        status, listed = request_json("GET", "/alerts", token=self.admin_token)
        by_site = {row["site_id"]: row for row in listed}
        alert_a, alert_b = by_site[self.site_a_id], by_site[self.site_b_id]

        status, detail = request_json("GET", f"/alerts/{alert_a['id']}", token=self.admin_token)
        self.assertEqual((status, detail), (200, alert_a))
        self.assertEqual(request_json("GET", f"/alerts/{alert_b['id']}", token=self.admin_token)[1], alert_b)
        self.assertEqual(request_json("GET", f"/alerts/{alert_a['id']}",
                                      token=self.sensor_token_a), (200, alert_a))
        # Another site's alert is indistinguishable from a missing one.
        status, hidden = request_json("GET", f"/alerts/{alert_b['id']}", token=self.sensor_token_a)
        status_missing, missing = request_json("GET", "/alerts/99999", token=self.sensor_token_a)
        self.assertEqual((status, status_missing), (404, 404))
        self.assertEqual(hidden, missing)
        self.assertEqual(request_json("GET", "/alerts/99999", token=self.admin_token)[0], 404)
        self.assertEqual(request_json("GET", f"/alerts/{alert_a['id']}")[0], 401)
        self.assertEqual(request_json("GET", "/alerts/abc", token=self.admin_token)[0], 422)
        with patch.object(main, "get_alert", side_effect=SQLAlchemyError("down")):
            self.assertEqual(request_json("GET", f"/alerts/{alert_a['id']}",
                                          token=self.admin_token)[0], 503)

    def test_site_config_is_admin_mutable_and_site_scoped_for_sensors(self) -> None:
        path = f"/sites/{self.site_a_id}/config"
        status, initial = request_json("GET", path, token=self.sensor_token_a)
        self.assertEqual(status, 200)
        self.assertTrue(initial["informative_only_mode"])
        self.assertEqual(initial["known_devices"], [])
        self.assertTrue(initial["email_alerts_enabled"])
        self.assertEqual(initial["alert_email_recipients"], [])
        self.assertEqual(request_json("GET", path, token=self.sensor_token_b)[0], 403)

        change = {
            "custom_mse_threshold": 0.0005,
            "active_response_enabled": True,
            "informative_only_mode": False,
            "known_devices": ["10.20.0.8/24", "192.168.1.7"],
        }
        self.assertEqual(request_json("PUT", path, token=self.sensor_token_a, body=change)[0], 401)
        status, updated = request_json("PUT", path, token=self.admin_token, body=change)
        self.assertEqual(status, 200)
        self.assertEqual(updated["custom_mse_threshold"], 0.0005)
        self.assertTrue(updated["active_response_enabled"])
        self.assertFalse(updated["informative_only_mode"])
        self.assertEqual(updated["known_devices"], ["10.20.0.0/24", "192.168.1.7/32"])
        self.assertEqual(request_json("GET", path, token=self.sensor_token_a)[1], updated)
        self.assertEqual(request_json(
            "PUT", path, token=self.admin_token,
            body={"custom_mse_threshold": -1},
        )[0], 422)
        self.assertEqual(request_json(
            "PUT", path, token=self.admin_token,
            body={"known_devices": ["not-an-address"]},
        )[0], 422)
        self.assertEqual(request_json("PUT", path, token=self.admin_token, body={})[0], 422)
        self.assertEqual(request_json(
            "GET", "/sites/99999/config", token=self.admin_token,
        )[0], 404)
        self.assertEqual(request_json("GET", path, token=self.admin_token)[1], updated)

    def test_email_config_partial_updates_normalize_and_preserve_omitted_values(self) -> None:
        path = f"/sites/{self.site_a_id}/config"
        status, configured = request_json("PUT", path, token=self.admin_token, body={
            "email_alerts_enabled": False,
            "alert_email_recipients": [" Aufredes@UADE.edu.ar ", "aufredes@uade.edu.ar", "OTHER@example.org"],
        })
        self.assertEqual(status, 200)
        expected = ["aufredes@uade.edu.ar", "other@example.org"]
        self.assertEqual(configured["alert_email_recipients"], expected)
        for change in ({"custom_mse_threshold": 0.002}, {"known_devices": ["10.0.0.0/8"]}):
            status, updated = request_json("PUT", path, token=self.admin_token, body=change)
            self.assertEqual(status, 200)
            self.assertFalse(updated["email_alerts_enabled"])
            self.assertEqual(updated["alert_email_recipients"], expected)
        status, updated = request_json("PUT", path, token=self.admin_token, body={"email_alerts_enabled": True})
        self.assertEqual(status, 200)
        self.assertTrue(updated["email_alerts_enabled"])
        self.assertEqual(updated["alert_email_recipients"], expected)
        status, updated = request_json("PUT", path, token=self.admin_token, body={"alert_email_recipients": []})
        self.assertEqual(status, 200)
        self.assertTrue(updated["email_alerts_enabled"])
        self.assertEqual(updated["alert_email_recipients"], [])
        self.assertEqual(request_json("GET", path, token=self.sensor_token_a)[1], updated)
        with self.session_factory() as db:
            config = db.get(SiteConfig, self.site_a_id)
            self.assertTrue(config.email_alerts_enabled)
            self.assertEqual(config.alert_email_recipients, [])

    def test_email_config_nulls_are_rejected_without_changing_settings(self) -> None:
        path = f"/sites/{self.site_a_id}/config"
        before = request_json("GET", path, token=self.admin_token)[1]
        for field in ("email_alerts_enabled", "alert_email_recipients"):
            with self.subTest(field=field):
                status, error = request_json("PUT", path, token=self.admin_token, body={field: None})
                self.assertEqual(status, 422)
                self.assertIn(field, str(error["detail"]))
                self.assertEqual(request_json("GET", path, token=self.admin_token)[1], before)

    def test_email_config_recipient_limit_and_invalid_addresses(self) -> None:
        path = f"/sites/{self.site_a_id}/config"
        valid = [f"operator{i}@example.org" for i in range(20)]
        self.assertEqual(request_json("PUT", path, token=self.admin_token, body={
            "alert_email_recipients": valid,
        })[0], 200)
        self.assertEqual(request_json("PUT", path, token=self.admin_token, body={
            "alert_email_recipients": valid + ["operator20@example.org"],
        })[0], 422)
        for invalid in (
            "correo-invalido", "", "   ", "two@@example.org", "sp ace@example.org",
            "operator@localhost", "operator@example.c", "operator@example.123",
            ".operator@example.org", "operator..x@example.org", "operator.@example.org",
            "operator@-example.org", "operator@example-.org", "operator@ex_ample.org",
            "operator@example.org\nBcc: hidden@example.org", "operator@exam ple.org",
        ):
            with self.subTest(invalid=invalid):
                status, error = request_json("PUT", path, token=self.admin_token, body={
                    "alert_email_recipients": [invalid],
                })
                self.assertEqual(status, 422)
                self.assertIn(invalid, error["detail"][0]["input"])
        self.assertEqual(request_json("GET", path, token=self.admin_token)[1]["alert_email_recipients"], valid)

    def test_email_config_get_and_put_for_a_site_without_config_row(self) -> None:
        with self.session_factory.begin() as db:
            site = Site(slug="no-config", name="No config")
            db.add(site)
            db.flush()
            site_id = site.id
        path = f"/sites/{site_id}/config"
        status, defaults = request_json("GET", path, token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertTrue(defaults["email_alerts_enabled"])
        self.assertEqual(defaults["alert_email_recipients"], [])
        status, configured = request_json("PUT", path, token=self.admin_token, body={
            "alert_email_recipients": ["operator+alerts@example.org"],
        })
        self.assertEqual(status, 200)
        self.assertTrue(configured["email_alerts_enabled"])
        self.assertEqual(configured["alert_email_recipients"], ["operator+alerts@example.org"])

    def test_site_email_settings_control_block_and_release_without_global_fallback(self) -> None:
        path = f"/sites/{self.site_a_id}/config"
        recipients = ["site-operator@example.org", "site-security@example.org"]
        settings = (
            (True, [], False), (False, recipients, False), (True, recipients, True),
        )
        for enabled, addresses, should_send in settings:
            with self.subTest(enabled=enabled, addresses=addresses):
                self.assertEqual(request_json("PUT", path, token=self.admin_token, body={
                    "email_alerts_enabled": enabled, "alert_email_recipients": addresses,
                })[0], 200)
                # Global recipients must never override an explicitly empty site list.
                with (
                    patch.dict(os.environ, {
                        "SMTP_HOST": "smtp.example.test", "SMTP_USERNAME": "sender@example.org",
                        "SMTP_PASSWORD": "smtp-test-secret", "SMTP_PORT": "587",
                        "SMTP_USE_TLS": "true", "SMTP_USE_SSL": "false", "SMTP_TIMEOUT_SECONDS": "10",
                        "ALERT_EMAIL_RECIPIENTS": "global@example.org",
                    }),
                    patch.object(email_alerts.smtplib, "SMTP") as smtp,
                    patch.object(email_alerts.smtplib, "SMTP_SSL") as smtp_ssl,
                    patch.object(main, "_send_telegram_alert") as telegram,
                    patch.object(main, "QUARANTINE_SECONDS", 0),
                    patch.object(main.subprocess, "run", return_value=subprocess.CompletedProcess(["iptables"], 0)),
                    patch.object(main, "release_quarantine_state", return_value=True) as release,
                ):
                    smtp.return_value.__enter__.return_value.send_message.return_value = {}
                    asyncio.run(main._notify_and_release_quarantine(self.site_a_id, "192.0.2.25", P99_9))
                    self.assertEqual(telegram.call_count, 2)
                    self.assertEqual({item.args[2] for item in telegram.call_args_list}, {True, False})
                    release.assert_called_once_with(self.site_a_id, "192.0.2.25", expected_event_id=None)
                    smtp_ssl.assert_not_called()
                    if should_send:
                        deliveries = smtp.return_value.__enter__.return_value.send_message.call_args_list
                        self.assertEqual(len(deliveries), 2)
                        for delivery in deliveries:
                            self.assertEqual(delivery.kwargs["to_addrs"], recipients)
                            self.assertIn("Site A", delivery.args[0].get_body(("plain",)).get_content())
                    else:
                        smtp.assert_not_called()

    def test_sites_list_is_admin_global_and_sensor_scoped(self) -> None:
        with self.session_factory.begin() as db:
            db.add(Site(slug="site-c", name="Site C", is_active=False))
            db.execute(update(SiteConfig).where(SiteConfig.site_id == self.site_a_id).values(
                custom_mse_threshold=0.002, known_devices=["10.0.0.0/24"],
                informative_only_mode=False, email_alerts_enabled=False,
                alert_email_recipients=["site-a@example.org"],
            ))

        status, sites = request_json("GET", "/sites", token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertEqual([site["slug"] for site in sites], ["site-a", "site-b", "site-c"])
        first = sites[0]
        self.assertEqual(set(first), {"id", "slug", "name", "is_active", "config"})
        self.assertEqual(first["config"], {
            "site_id": self.site_a_id, "custom_mse_threshold": 0.002,
            "active_response_enabled": True, "informative_only_mode": False,
            "known_devices": ["10.0.0.0/24"],
            "email_alerts_enabled": False, "alert_email_recipients": ["site-a@example.org"],
        })
        # A site without a SiteConfig row reports the same defaults as /config.
        self.assertFalse(sites[2]["is_active"])
        self.assertEqual(sites[2]["config"], {
            "site_id": sites[2]["id"], "custom_mse_threshold": None,
            "active_response_enabled": False, "informative_only_mode": True,
            "known_devices": [],
            "email_alerts_enabled": True, "alert_email_recipients": [],
        })

        status, own = request_json("GET", "/sites", token=self.sensor_token_b)
        self.assertEqual(status, 200)
        self.assertEqual([site["id"] for site in own], [self.site_b_id])

        self.assertEqual(request_json("GET", "/sites")[0], 401)
        self.assertEqual(request_json("GET", "/sites", token="x" * 40)[0], 401)
        with patch.object(main, "list_sites", side_effect=SQLAlchemyError("down")):
            self.assertEqual(request_json("GET", "/sites", token=self.admin_token)[0], 503)

    def test_site_sensors_include_name_and_default_telemetry(self) -> None:
        with self.session_factory.begin() as db:
            db.add(Sensor(site_id=self.site_a_id, name="edge-a2", is_active=False,
                          token_hash=hashlib.sha256(b"unused-token").hexdigest()))
        path = f"/sites/{self.site_a_id}/sensors"

        status, sensors = request_json("GET", path, token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertEqual([(row["name"], row["is_active"]) for row in sensors],
                         [("edge-a", True), ("edge-a2", False)])
        self.assertEqual(sensors[0], {
            "sensor_id": self.sensor_a_id, "site_id": self.site_a_id, "name": "edge-a",
            "is_active": True, "last_heartbeat_at": None, "last_ingest_at": None,
            "flow_count": 0, "last_link_degraded": False, "last_link_report_at": None,
        })

        self.assertEqual(request_json(
            "POST", f"/sensors/{self.sensor_a_id}/heartbeat",
            token=self.sensor_token_a, body={"link_degraded": True},
        )[0], 200)
        status, own = request_json("GET", path, token=self.sensor_token_a)
        self.assertEqual(status, 200)
        self.assertIsNotNone(own[0]["last_heartbeat_at"])
        self.assertTrue(own[0]["last_link_degraded"])
        self.assertIsNone(own[1]["last_heartbeat_at"])
        self.assertEqual(request_json(
            "GET", f"/sensors/{self.sensor_a_id}/telemetry", token=self.admin_token,
        )[1]["last_heartbeat_at"], own[0]["last_heartbeat_at"])

        self.assertEqual(request_json("GET", path, token=self.sensor_token_b)[0], 403)
        self.assertEqual(request_json("GET", path)[0], 401)
        self.assertEqual(request_json("GET", "/sites/99999/sensors", token=self.admin_token)[0], 404)
        self.assertEqual(request_json("GET", "/sites/99999/sensors", token=self.sensor_token_a)[0], 403)
        self.assertEqual(request_json("GET", "/sites/abc/sensors", token=self.admin_token)[0], 422)
        with patch.object(main, "list_site_sensors", side_effect=SQLAlchemyError("down")):
            self.assertEqual(request_json("GET", path, token=self.admin_token)[0], 503)

    def test_mitigation_events_are_newest_first_filtered_and_site_scoped(self) -> None:
        base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        apply_id = self._seed_event(self.site_a_id, "203.0.113.5", base,
                                    sensor_id=self.sensor_a_id)
        tie_id = self._seed_event(self.site_a_id, "203.0.113.6", base + timedelta(minutes=5),
                                  sensor_id=self.sensor_a_id)
        revert_id = self._seed_event(
            self.site_a_id, "203.0.113.5", base + timedelta(minutes=5),
            event_type="REVERSION", original_event_id=apply_id,
            nullable_fields=True, reason="quarantine_timer_elapsed",
        )
        other_site_id = self._seed_event(self.site_b_id, "203.0.113.5",
                                         base + timedelta(minutes=1),
                                         sensor_id=self.sensor_b_id)

        status, events = request_json("GET", "/mitigation-events", token=self.admin_token)
        self.assertEqual(status, 200)
        # occurred_at desc, ties broken by id desc.
        self.assertEqual([row["id"] for row in events],
                         [revert_id, tie_id, other_site_id, apply_id])
        self.assertEqual(set(events[0]), {
            "id", "site_id", "sensor_id", "event_type", "original_event_id", "source_ip",
            "destination_ip", "destination_port", "mse_score", "reason", "occurred_at",
        })
        self.assertEqual(events[0]["event_type"], "REVERSION")
        self.assertEqual(events[0]["original_event_id"], apply_id)
        self.assertIsNone(events[0]["sensor_id"])
        self.assertIsNone(events[0]["destination_ip"])
        self.assertIsNone(events[0]["destination_port"])
        self.assertIsNone(events[0]["mse_score"])
        self.assertEqual(events[0]["reason"], "quarantine_timer_elapsed")
        self.assertEqual(events[3]["destination_port"], 443)

        status, rows = request_json("GET", "/mitigation-events", token=self.admin_token,
                                    query={"site_id": self.site_a_id, "source_ip": "203.0.113.5"})
        self.assertEqual(status, 200)
        self.assertEqual([row["id"] for row in rows], [revert_id, apply_id])
        status, rows = request_json("GET", "/mitigation-events", token=self.admin_token,
                                    query={"limit": 2})
        self.assertEqual([row["id"] for row in rows], [revert_id, tie_id])
        self.assertEqual(request_json("GET", "/mitigation-events", token=self.admin_token,
                                      query={"source_ip": "203.0.113.99"})[1], [])

        status, own = request_json("GET", "/mitigation-events", token=self.sensor_token_b)
        self.assertEqual(status, 200)
        self.assertEqual([row["id"] for row in own], [other_site_id])
        self.assertEqual(request_json("GET", "/mitigation-events", token=self.sensor_token_b,
                                      query={"site_id": self.site_b_id})[0], 200)
        self.assertEqual(request_json("GET", "/mitigation-events", token=self.sensor_token_b,
                                      query={"site_id": self.site_a_id})[0], 403)

        self.assertEqual(request_json("GET", "/mitigation-events")[0], 401)
        for bad in ({"limit": 0}, {"limit": 1001}, {"site_id": 0}, {"source_ip": "not-an-ip"}):
            self.assertEqual(request_json("GET", "/mitigation-events", token=self.admin_token,
                                          query=bad)[0], 422, bad)
        self.assertEqual(request_json("GET", "/mitigation-events", token=self.admin_token,
                                      query={"limit": 1000})[0], 200)
        with patch.object(main, "list_mitigation_events", side_effect=SQLAlchemyError("down")):
            self.assertEqual(request_json("GET", "/mitigation-events",
                                          token=self.admin_token)[0], 503)

    def test_quarantines_list_only_live_rows_across_sites(self) -> None:
        self._seed_quarantine(self.site_a_id, "203.0.113.5")
        self._seed_quarantine(self.site_b_id, "203.0.113.5")
        self._seed_quarantine(self.site_b_id, "203.0.113.6")
        now = datetime.now(timezone.utc)
        with self.session_factory.begin() as db:
            db.add(ActiveQuarantine(
                site_id=self.site_a_id, source_ip="203.0.113.7",
                destination_ip="198.51.100.8", destination_port=80, mse_score=0.02,
                quarantined_at=now - timedelta(minutes=30),
                expires_at=now - timedelta(minutes=1),
            ))
            # Newest first; equal timestamps fall back to (site_id, source_ip).
            for site_id, source_ip, offset in (
                (self.site_b_id, "203.0.113.6", 1),
                (self.site_a_id, "203.0.113.5", 0),
                (self.site_b_id, "203.0.113.5", 0),
            ):
                db.execute(update(ActiveQuarantine).where(
                    ActiveQuarantine.site_id == site_id,
                    ActiveQuarantine.source_ip == source_ip,
                ).values(quarantined_at=now + timedelta(minutes=offset)))

        status, rows = request_json("GET", "/quarantines", token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertEqual([(row["site_id"], row["source_ip"]) for row in rows], [
            (self.site_b_id, "203.0.113.6"),
            (self.site_a_id, "203.0.113.5"),
            (self.site_b_id, "203.0.113.5"),
        ])
        self.assertEqual(set(rows[0]), {
            "site_id", "source_ip", "destination_ip", "destination_port",
            "mse_score", "quarantined_at", "expires_at",
        })

        status, rows = request_json("GET", "/quarantines", token=self.admin_token,
                                    query={"site_id": self.site_a_id})
        self.assertEqual([row["source_ip"] for row in rows], ["203.0.113.5"])
        self.assertEqual(request_json("GET", "/quarantines", token=self.admin_token,
                                      query={"site_id": 99999})[1], [])

        status, own = request_json("GET", "/quarantines", token=self.sensor_token_a)
        self.assertEqual(status, 200)
        self.assertEqual({row["site_id"] for row in own}, {self.site_a_id})
        self.assertEqual(request_json("GET", "/quarantines", token=self.sensor_token_a,
                                      query={"site_id": self.site_b_id})[0], 403)
        self.assertEqual(request_json("GET", "/quarantines")[0], 401)
        self.assertEqual(request_json("GET", "/quarantines", token=self.admin_token,
                                      query={"site_id": 0})[0], 422)
        # The sensor-only dashboard endpoint keeps rejecting the admin token.
        self.assertEqual(request_json("GET", "/dashboard/state", token=self.admin_token)[0], 401)
        with patch.object(main, "list_active_quarantines", side_effect=SQLAlchemyError("down")):
            self.assertEqual(request_json("GET", "/quarantines", token=self.admin_token)[0], 503)

    def test_high_ingest_persists_alert_and_jsonl_without_firewall(self) -> None:
        self.assertEqual(request_json(
            "PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token,
            body={"active_response_enabled": True, "informative_only_mode": False},
        )[0], 200)
        with (
            tempfile.TemporaryDirectory() as directory,
            closing(main.AuditLogWriter(directory)) as log,
            patch.object(main.app.state, "audit_log", log),
            patch.object(main, "_predict_mse", return_value=0.0001),
            patch.object(main.subprocess, "run") as firewall,
            patch.object(main, "_notify_and_release_quarantine") as release,
        ):
            status, result = request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )
            self.assertEqual(status, 200)
            self.assertTrue(result["anomaly"])
            self.assertFalse(result["response_suspended"])
            self.assertFalse(result["mitigation_applied"])
            self.assertNotIn("failed", result["message"].lower())
            firewall.assert_not_called()
            release.assert_not_called()
            (detection_file,) = Path(directory).glob("detection-*.log")
            detection = json.loads(detection_file.read_text(encoding="utf-8"))
            self.assertTrue(detection["active_response_enabled"])
            self.assertEqual(detection["threshold"], P90)
            self.assertEqual(detection["critical_threshold"], P99_9)
            self.assertEqual(detection["severity"], "high")
            self.assertFalse(detection["mitigation_applied"])

        with self.session_factory() as db:
            alert = db.scalars(select(DetectionAlert)).one()
            self.assertEqual(alert.severity, "high")
            self.assertFalse(alert.mitigation_applied)
            self.assertIsNone(db.scalar(select(ActiveQuarantine)))
            self.assertIsNone(db.scalar(select(MitigationEvent)))

    def test_ingest_at_critical_floor_applies_firewall_and_records_apply(self) -> None:
        self.assertEqual(request_json(
            "PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token,
            body={"active_response_enabled": True, "informative_only_mode": False},
        )[0], 200)
        firewall = StatefulFirewall()
        firewall.present = False
        with (
            patch.object(main, "_predict_mse", return_value=P99_9),
            patch.object(main.subprocess, "run", side_effect=firewall),
            patch.object(main, "_notify_and_release_quarantine") as release,
        ):
            status, result = request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )
        self.assertEqual(status, 200)
        self.assertTrue(result["anomaly"])
        self.assertTrue(result["mitigation_applied"])
        self.assertEqual(firewall.actions, ["-C", "-I"])
        release.assert_awaited_once()
        with self.session_factory() as db:
            alert = db.scalars(select(DetectionAlert)).one()
            self.assertEqual(alert.severity, "critical")
            self.assertTrue(alert.mitigation_applied)
            applied = db.scalars(select(MitigationEvent)).one()
            self.assertEqual(applied.event_type, "APPLY")
            self.assertEqual(applied.source_ip, alert.source_ip)
            quarantine = db.get(ActiveQuarantine, (self.site_a_id, alert.source_ip))
            self.assertEqual(quarantine.applied_event_id, applied.id)

    def test_authenticated_ingest_uses_updated_site_threshold_immediately(self) -> None:
        config_path = f"/sites/{self.site_a_id}/config"
        status, _ = request_json(
            "PUT", config_path, token=self.admin_token,
            body={"custom_mse_threshold": 0.002,
                  "active_response_enabled": True,
                  "informative_only_mode": False},
        )
        self.assertEqual(status, 200)
        with patch.object(main, "_predict_mse", return_value=0.002), patch.object(
            main, "_quarantine_source_ip",
        ) as quarantine:
            status, at_site_threshold = request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )
            self.assertEqual(status, 200)
            self.assertFalse(at_site_threshold["anomaly"])
            quarantine.assert_not_called()

        status, _ = request_json(
            "PUT", config_path, token=self.admin_token,
            body={"custom_mse_threshold": 0.001},
        )
        self.assertEqual(status, 200)
        with patch.object(main, "_predict_mse", return_value=0.002), patch.object(
            main, "_quarantine_source_ip",
        ) as quarantine:
            status, above_site_threshold = request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )
            self.assertEqual(status, 200)
            self.assertTrue(above_site_threshold["anomaly"])
            self.assertFalse(above_site_threshold["response_suspended"])
            quarantine.assert_not_called()
        self.assertEqual([entry["anomaly"] for entry in self.audit_log.traffic],
                         [False, True])
        self.assertEqual(self.audit_log.detections[-1]["threshold"], 0.001)
        self.assertEqual(self.audit_log.detections[-1]["critical_threshold"], 0.003)
        self.assertEqual(self.audit_log.detections[-1]["severity"], "high")

    def test_telemetry_counts_ingest_and_heartbeat_with_exact_sensor_access(self) -> None:
        path = f"/sensors/{self.sensor_a_id}/telemetry"
        status, initial = request_json("GET", path, token=self.sensor_token_a)
        self.assertEqual(status, 200)
        self.assertEqual(initial["flow_count"], 0)
        self.assertIsNone(initial["last_heartbeat_at"])
        self.assertEqual(request_json("GET", path, token=self.sensor_token_b)[0], 403)
        self.assertEqual(request_json(
            "POST", f"/sensors/{self.sensor_a_id}/heartbeat",
            token=self.sensor_token_b, body={"link_degraded": False},
        )[0], 403)

        status, beat = request_json(
            "POST", f"/sensors/{self.sensor_a_id}/heartbeat",
            token=self.sensor_token_a, body={"link_degraded": False},
        )
        self.assertEqual(status, 200)
        self.assertEqual(beat["flow_count"], 0)
        self.assertIsNotNone(beat["last_heartbeat_at"])
        self.assertIsNone(beat["last_ingest_at"])

        with patch.object(main, "_predict_mse", return_value=P90):
            self.assertEqual(request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=self._flow(link_degraded=False),
            )[0], 200)
            self.assertEqual(request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=self._flow(link_degraded=True),
            )[0], 200)
        status, telemetry = request_json("GET", path, token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(telemetry["flow_count"], 2)
        self.assertTrue(telemetry["last_link_degraded"])
        self.assertIsNotNone(telemetry["last_ingest_at"])
        self.assertEqual(request_json(
            "GET", "/sensors/99999/telemetry", token=self.admin_token,
        )[0], 404)

    def _use_file_audit_log(self) -> Any:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        writer = main.AuditLogWriter(directory.name)
        self.addCleanup(writer.close)
        main.app.state.audit_log = writer
        return writer

    def test_recent_flows_returns_newest_first_with_limit_and_78_features(self) -> None:
        self._use_file_audit_log()
        with patch.object(main, "_predict_mse", return_value=P90):
            for source_ip in ("8.8.1.1", "8.8.2.2", "8.8.3.3"):
                self.assertEqual(request_json(
                    "POST", "/ingest", token=self.sensor_token_a,
                    body=self._flow(source_ip),
                )[0], 200)
            self.assertEqual(request_json(
                "POST", "/ingest", token=self.sensor_token_b, body=self._flow("9.9.9.9"),
            )[0], 200)

        path = f"/sensors/{self.sensor_a_id}/recent-flows"
        for token in (self.sensor_token_a, self.admin_token):
            status, body = request_json("GET", path, token=token, query={"limit": 2})
            self.assertEqual(status, 200)
            self.assertEqual((body["sensor_id"], body["site_id"], body["count"]),
                             (self.sensor_a_id, self.site_a_id, 2))
            self.assertEqual([flow["source_ip"] for flow in body["flows"]], ["8.8.3.3", "8.8.2.2"])
        flow = body["flows"][0]
        self.assertEqual(flow["destination_ip"], "198.51.100.8")
        self.assertEqual(flow["destination_port"], 443)
        self.assertEqual(flow["mse_score"], P90)
        self.assertFalse(flow["anomaly"])
        self.assertEqual(flow["severity"], "normal")
        self.assertIsNotNone(flow["timestamp"])
        self.assertEqual(len(flow["features"]), 78)
        self.assertTrue(all(value == 0.0 for value in flow["features"].values()))
        self.assertFalse({"payload", "raw", "data"} & set(flow))

        status, body = request_json("GET", path, token=self.admin_token)
        self.assertEqual([item["source_ip"] for item in body["flows"]],
                         ["8.8.3.3", "8.8.2.2", "8.8.1.1"])
        self.assertEqual(request_json("GET", path, token=self.admin_token,
                                      query={"limit": 101})[0], 422)
        self.assertEqual(request_json("GET", path, token=self.admin_token,
                                      query={"limit": 0})[0], 422)

    def test_recent_flows_derives_severity_from_log_flags(self) -> None:
        writer = self._use_file_audit_log()
        cases = [
            ("normal", {"anomaly": False, "critical": False}),
            ("normal", {"anomaly": False, "severity": "warning"}),
            ("warning", {"anomaly": False, "unrecognized_device": True}),
            ("warning", {"anomaly": False, "link_degraded": True}),
            ("high", {"anomaly": True, "severity": "warning"}),
            ("high", {"anomaly": True, "unrecognized_device": True, "link_degraded": True}),
            ("critical", {"critical": True, "anomaly": True,
                          "unrecognized_device": True, "link_degraded": True}),
            ("critical", {"critical": True, "anomaly": False}),
            ("critical", {"critical": True}),
            ("warning", {"unrecognized_device": True}),
            ("warning", {"link_degraded": True}),
        ]
        for index, (_, flags) in enumerate(cases, start=1):
            writer.log_traffic(
                site_id=self.site_a_id, sensor_id=self.sensor_a_id,
                source_ip=f"8.8.8.{index}", **flags,
            )

        path = f"/sensors/{self.sensor_a_id}/recent-flows"
        for token in (self.sensor_token_a, self.admin_token):
            with self.subTest(token=token):
                status, body = request_json("GET", path, token=token)
                self.assertEqual(status, 200)
                self.assertEqual(body["count"], len(cases))
                self.assertEqual([flow["severity"] for flow in body["flows"]],
                                 [severity for severity, _ in reversed(cases)])

    def test_recent_flows_rejects_other_sensors_of_same_or_other_site(self) -> None:
        self._use_file_audit_log()
        with patch.object(main, "_predict_mse", return_value=P90):
            self.assertEqual(request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )[0], 200)
        sibling_token = "sensor-a2-" + "d" * 48
        with self.session_factory.begin() as db:
            db.add(Sensor(
                site_id=self.site_a_id, name="edge-a2",
                token_hash=hashlib.sha256(sibling_token.encode()).hexdigest(),
            ))
        path = f"/sensors/{self.sensor_a_id}/recent-flows"
        for token in (self.sensor_token_a, self.admin_token):
            self.assertEqual(request_json("GET", path, token=token)[0], 200)
        with patch.object(main, "read_recent_traffic") as read_log:
            for token in (self.sensor_token_b, sibling_token):
                with self.subTest(token=token):
                    self.assertEqual(request_json("GET", path, token=token)[0], 403)
            read_log.assert_not_called()
        self.assertEqual(request_json("GET", path)[0], 401)
        self.assertEqual(request_json(
            "GET", "/sensors/99999/recent-flows", token=self.admin_token,
        )[0], 404)

    def test_recent_flows_is_empty_without_previous_records(self) -> None:
        self._use_file_audit_log()
        status, body = request_json(
            "GET", f"/sensors/{self.sensor_a_id}/recent-flows", token=self.sensor_token_a,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["count"], 0)
        self.assertEqual(body["flows"], [])

        main.app.state.audit_log = None
        with tempfile.TemporaryDirectory() as missing, patch.dict(
            os.environ, {"SENTINEL_LOG_DIR": os.path.join(missing, "absent")},
        ):
            status, body = request_json(
                "GET", f"/sensors/{self.sensor_a_id}/recent-flows", token=self.admin_token,
            )
        self.assertEqual((status, body["count"], body["flows"]), (200, 0, []))

    def test_heartbeat_degradation_gates_omitted_ingest_field_until_explicit_recovery(self) -> None:
        config_path = f"/sites/{self.site_a_id}/config"
        telemetry_path = f"/sensors/{self.sensor_a_id}/telemetry"
        self.assertEqual(request_json(
            "PUT", config_path, token=self.admin_token,
            body={"active_response_enabled": True,
                  "informative_only_mode": False},
        )[0], 200)
        flow_without_report = self._flow()
        flow_without_report.pop("link_degraded")

        with patch.object(main, "_predict_mse", return_value=P90):
            status, baseline = request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=flow_without_report,
            )
        self.assertEqual(status, 200)
        self.assertFalse(baseline["anomaly"])
        status, before_heartbeat = request_json(
            "GET", telemetry_path, token=self.sensor_token_a,
        )
        self.assertEqual(status, 200)
        self.assertIsNone(before_heartbeat["last_heartbeat_at"])
        self.assertIsNotNone(before_heartbeat["last_ingest_at"])
        self.assertEqual(before_heartbeat["flow_count"], 1)

        status, degraded_heartbeat = request_json(
            "POST", f"/sensors/{self.sensor_a_id}/heartbeat",
            token=self.sensor_token_a, body={"link_degraded": True},
        )
        self.assertEqual(status, 200)
        self.assertTrue(degraded_heartbeat["last_link_degraded"])
        self.assertIsNotNone(degraded_heartbeat["last_heartbeat_at"])
        self.assertIsNotNone(degraded_heartbeat["last_link_report_at"])

        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main, "_quarantine_source_ip",
        ) as firewall:
            status, degraded_ingest = request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=flow_without_report,
            )
            self.assertEqual(status, 200)
            self.assertTrue(degraded_ingest["anomaly"])
            self.assertTrue(degraded_ingest["response_suspended"])
            firewall.assert_not_called()
        status, after_degraded_ingest = request_json(
            "GET", telemetry_path, token=self.sensor_token_a,
        )
        self.assertEqual(status, 200)
        self.assertEqual(after_degraded_ingest["last_heartbeat_at"],
                         degraded_heartbeat["last_heartbeat_at"])
        self.assertEqual(after_degraded_ingest["last_link_report_at"],
                         degraded_heartbeat["last_link_report_at"])
        self.assertTrue(after_degraded_ingest["last_link_degraded"])

        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main, "_quarantine_source_ip", return_value=(False, False),
        ) as firewall:
            status, recovered_ingest = request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=self._flow(link_degraded=False),
            )
            self.assertEqual(status, 200)
            self.assertTrue(recovered_ingest["anomaly"])
            self.assertFalse(recovered_ingest["response_suspended"])
            firewall.assert_called_once()
        status, recovered_telemetry = request_json(
            "GET", telemetry_path, token=self.sensor_token_a,
        )
        self.assertEqual(status, 200)
        self.assertEqual(recovered_telemetry["last_heartbeat_at"],
                         degraded_heartbeat["last_heartbeat_at"])
        self.assertFalse(recovered_telemetry["last_link_degraded"])
        self.assertEqual(recovered_telemetry["flow_count"], 3)

    def test_degraded_and_informative_modes_suppress_firewall_but_keep_detection(self) -> None:
        config_path = f"/sites/{self.site_a_id}/config"
        self.assertEqual(request_json(
            "PUT", config_path, token=self.admin_token,
            body={"informative_only_mode": False, "active_response_enabled": True},
        )[0], 200)
        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main, "_quarantine_source_ip", return_value=(False, False),
        ) as quarantine:
            status, normal = request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )
            self.assertEqual(status, 200)
            self.assertTrue(normal["anomaly"])
            self.assertFalse(normal["response_suspended"])
            quarantine.assert_called_once()

        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main, "_quarantine_source_ip",
        ) as quarantine:
            status, degraded = request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=self._flow(link_degraded=True),
            )
            self.assertEqual(status, 200)
            self.assertTrue(degraded["anomaly"])
            self.assertTrue(degraded["response_suspended"])
            self.assertFalse(degraded["mitigation_applied"])
            quarantine.assert_not_called()

        self.assertEqual(request_json(
            "PUT", config_path, token=self.admin_token,
            body={"informative_only_mode": True},
        )[0], 200)
        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main, "_quarantine_source_ip",
        ) as quarantine:
            status, informative = request_json(
                "POST", "/ingest", token=self.sensor_token_a, body=self._flow(),
            )
            self.assertEqual(status, 200)
            self.assertTrue(informative["anomaly"])
            self.assertTrue(informative["response_suspended"])
            self.assertFalse(informative["mitigation_applied"])
            quarantine.assert_not_called()

        status, alerts = request_json("GET", "/alerts", token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(len(alerts), 3)
        self.assertEqual(sum(alert["link_degraded"] for alert in alerts), 1)
        self.assertEqual(sum(alert["informative_only_mode"] for alert in alerts), 1)
        self.assertEqual(sum(alert["anomaly"] for alert in alerts), 3)
        self.assertEqual(len(self.audit_log.detections), 3)

    def test_unknown_private_device_is_flagged_in_response_alert_and_local_log(self) -> None:
        self.assertEqual(request_json(
            "PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token,
            body={"known_devices": ["10.10.0.0/24"]},
        )[0], 200)
        with patch.object(main, "_predict_mse", return_value=P90), patch.object(
            main, "_quarantine_source_ip",
        ) as quarantine:
            status, unknown = request_json(
                "POST", "/ingest", token=self.sensor_token_a,
                body=self._flow("10.11.0.5"),
            )
            self.assertEqual(status, 200)
            self.assertFalse(unknown["anomaly"])
            self.assertTrue(unknown["unrecognized_device"])
            self.assertFalse(unknown["mitigation_applied"])
            quarantine.assert_not_called()
            self.assertTrue(self.audit_log.detections[-1]["unrecognized_device"])

            for source in ("10.10.0.7", "8.8.8.8"):
                status, known = request_json(
                    "POST", "/ingest", token=self.sensor_token_a,
                    body=self._flow(source),
                )
                self.assertEqual(status, 200)
                self.assertFalse(known["unrecognized_device"])
        status, alerts = request_json(
            "GET", "/alerts", token=self.admin_token,
            query={"source_ip": "10.11.0.5", "severity": "warning"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0]["unrecognized_device"])
        self.assertFalse(alerts[0]["anomaly"])
        self.assertEqual(len(self.audit_log.detections), 1)

    def test_manual_revert_requires_admin_and_appends_immutable_event(self) -> None:
        source = "203.0.113.25"
        applied_id = self._seed_quarantine(self.site_a_id, source)
        path = f"/quarantines/{source}/revert"
        with patch.object(main.subprocess, "run") as firewall:
            self.assertEqual(request_json("POST", path)[0], 401)
            self.assertEqual(request_json("POST", path, token=self.sensor_token_a)[0], 401)
            firewall.assert_not_called()

        successful = subprocess.CompletedProcess(args=["iptables"], returncode=0,
                                                 stdout="", stderr="")
        with patch.object(main.subprocess, "run", return_value=successful) as firewall:
            status, reverted = request_json("POST", path, token=self.admin_token)
        self.assertEqual(status, 200)
        self.assertTrue(reverted["reverted"])
        self.assertEqual(reverted["site_id"], self.site_a_id)
        self.assertEqual(firewall.call_count, 2)
        self.assertEqual(firewall.call_args_list[0].args[0][-6:],
                         ["-C", "INPUT", "-s", source, "-j", "DROP"])
        self.assertEqual(firewall.call_args_list[1].args[0][-6:],
                         ["-D", "INPUT", "-s", source, "-j", "DROP"])

        with self.session_factory() as db:
            self.assertIsNone(db.get(ActiveQuarantine, (self.site_a_id, source)))
            events = list(db.scalars(select(MitigationEvent).order_by(MitigationEvent.id)))
        self.assertEqual([event.event_type for event in events],
                         ["APPLY", "MANUAL_REVERSION"])
        self.assertEqual(events[1].original_event_id, applied_id)
        self.assertEqual(events[1].source_ip, source)
        self.assertEqual(request_json("POST", path, token=self.admin_token)[0], 404)
        with self.session_factory.begin() as db:
            with self.assertRaises(IntegrityError), db.begin_nested():
                db.execute(update(MitigationEvent)
                           .where(MitigationEvent.id == events[1].id)
                           .values(reason="tampered"))

    def test_manual_revert_notifies_both_channels_with_site_recipients_and_real_mse(self) -> None:
        source = "203.0.113.40"
        self._seed_quarantine(self.site_b_id, source)
        recipients = ["site-b-security@example.org", "site-b-operator@example.org"]
        for site_id, addresses in ((self.site_a_id, ["wrong-site@example.org"]), (self.site_b_id, recipients)):
            self.assertEqual(request_json("PUT", f"/sites/{site_id}/config", token=self.admin_token, body={
                "email_alerts_enabled": True, "alert_email_recipients": addresses,
            })[0], 200)
        firewall = StatefulFirewall()
        with (
            patch.dict(os.environ, SMTP_TEST_ENV),
            patch.object(email_alerts.smtplib, "SMTP") as smtp,
            patch.object(email_alerts.smtplib, "SMTP_SSL") as smtp_ssl,
            patch.object(main, "_send_email_alert", wraps=email_alerts._send_email_alert) as email,
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main.subprocess, "run", side_effect=firewall),
        ):
            smtp.return_value.__enter__.return_value.send_message.return_value = {}
            path = f"/quarantines/{source}/revert"
            status, result = request_json("POST", path, token=self.admin_token, query={"site_id": self.site_b_id})
            self.assertEqual(status, 200)
            self.assertEqual(result["site_id"], self.site_b_id)
            self.assertFalse(firewall.present)
            self.assertEqual(firewall.actions, ["-C", "-D"])
            telegram.assert_called_once_with(source, 0.01, False, manual_release=True)
            email.assert_called_once_with(
                source, 0.01, False, recipients=recipients, site_name="Site B",
                quarantine_seconds=None, manual_release=True,
            )
            delivery = smtp.return_value.__enter__.return_value.send_message.call_args
            self.assertEqual(delivery.kwargs["to_addrs"], recipients)
            for subtype in ("plain", "html"):
                body = delivery.args[0].get_body((subtype,)).get_content()
                self.assertIn("Site B", body)
                self.assertIn("0.010000", body)
                self.assertIn("Cuarentena revertida manualmente", body)
            smtp_ssl.assert_not_called()
            self.assertEqual(request_json("POST", path, token=self.admin_token)[0], 404)
            self.assertEqual(email.call_count, 1)
            self.assertEqual(telegram.call_count, 1)

    def test_manual_revert_with_disabled_or_empty_email_sends_only_telegram(self) -> None:
        for index, (enabled, recipients) in enumerate(((False, ["operator@example.org"]), (True, []))):
            with self.subTest(enabled=enabled, recipients=recipients):
                source = f"203.0.113.{41 + index}"
                self._seed_quarantine(self.site_a_id, source)
                self.assertEqual(request_json("PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token, body={
                    "email_alerts_enabled": enabled, "alert_email_recipients": recipients,
                })[0], 200)
                firewall = StatefulFirewall()
                with (
                    patch.dict(os.environ, SMTP_TEST_ENV),
                    patch.object(email_alerts.smtplib, "SMTP") as smtp,
                    patch.object(email_alerts.smtplib, "SMTP_SSL") as smtp_ssl,
                    patch.object(main, "_send_email_alert") as email,
                    patch.object(main, "_send_telegram_alert") as telegram,
                    patch.object(main.subprocess, "run", side_effect=firewall),
                ):
                    self.assertEqual(request_json(
                        "POST", f"/quarantines/{source}/revert", token=self.admin_token,
                    )[0], 200)
                    self.assertFalse(firewall.present)
                    telegram.assert_called_once_with(source, 0.01, False, manual_release=True)
                    email.assert_not_called()
                    smtp.assert_not_called()
                    smtp_ssl.assert_not_called()

    def test_manual_revert_remains_successful_if_smtp_or_telegram_fails(self) -> None:
        self.assertEqual(request_json("PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token, body={
            "email_alerts_enabled": True, "alert_email_recipients": ["operator@example.org"],
        })[0], 200)
        for index, failure in enumerate(("smtp", "timeout", "telegram", "both")):
            with self.subTest(failure=failure):
                source = f"203.0.113.{44 + index}"
                self._seed_quarantine(self.site_a_id, source)
                firewall = StatefulFirewall()
                with (
                    patch.dict(os.environ, SMTP_TEST_ENV),
                    patch.object(email_alerts.smtplib, "SMTP") as smtp,
                    patch.object(email_alerts.smtplib, "SMTP_SSL"),
                    patch.object(main, "_send_telegram_alert") as telegram,
                    patch.object(main.subprocess, "run", side_effect=firewall),
                    self.assertLogs("sentinelai", level="ERROR"),
                ):
                    transport = smtp.return_value.__enter__.return_value
                    transport.send_message.return_value = {}
                    if failure in ("smtp", "both"):
                        transport.send_message.side_effect = smtplib.SMTPException("SMTP unavailable")
                    elif failure == "timeout":
                        transport.send_message.side_effect = TimeoutError("SMTP timeout")
                    if failure in ("telegram", "both"):
                        telegram.side_effect = RuntimeError("Telegram unavailable")
                    status, result = request_json("POST", f"/quarantines/{source}/revert", token=self.admin_token)
                    self.assertEqual(status, 200)
                    self.assertTrue(result["reverted"])
                    self.assertFalse(firewall.present)
                    telegram.assert_called_once_with(source, 0.01, False, manual_release=True)
                    transport.send_message.assert_called_once()
                with self.session_factory() as db:
                    self.assertIsNone(db.get(ActiveQuarantine, (self.site_a_id, source)))

    def test_manual_revert_defers_delivery_until_after_handler_returns(self) -> None:
        source = "203.0.113.48"
        self._seed_quarantine(self.site_a_id, source)
        background = BackgroundTasks()
        firewall = StatefulFirewall()
        with (
            patch.object(main.subprocess, "run", side_effect=firewall),
            patch.object(main, "_send_alert_notifications") as notify,
        ):
            result = main.manual_revert_quarantine(
                ip_address(source), main.AdminIdentity(), background, site_id=self.site_a_id,
            )
            self.assertTrue(result.reverted)
            self.assertFalse(firewall.present)
            notify.assert_not_called()
            self.assertEqual(len(background.tasks), 1)
            asyncio.run(background())
            notify.assert_awaited_once_with(self.site_a_id, source, 0.01, False, manual_release=True)

    def test_manual_revert_then_expired_timers_do_not_send_duplicate_notices(self) -> None:
        source = "203.0.113.49"
        applied_id = self._seed_quarantine(self.site_a_id, source)
        generation = main._new_quarantine_generation(self.site_a_id, source)
        self.assertEqual(request_json("PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token, body={
            "alert_email_recipients": ["operator@example.org"],
        })[0], 200)
        firewall = StatefulFirewall()
        with (
            patch.object(main.subprocess, "run", side_effect=firewall),
            patch.object(main, "_send_telegram_alert") as telegram,
            patch.object(main, "_send_email_alert") as email,
        ):
            self.assertEqual(request_json("POST", f"/quarantines/{source}/revert", token=self.admin_token)[0], 200)
            actions_after_manual = list(firewall.actions)
            for token in (generation, None):
                asyncio.run(main._remove_quarantine(
                    self.site_a_id, source, delay=0, mse_score=0.01,
                    expected_event_id=applied_id, generation=token,
                ))
            self.assertEqual(firewall.actions, actions_after_manual)
            # Also cover old timers without a generation or APPLY id.
            asyncio.run(main._remove_quarantine(self.site_a_id, source, delay=0, mse_score=0.01))
            telegram.assert_called_once_with(source, 0.01, False, manual_release=True)
            self.assertEqual(email.call_count, 1)
            self.assertTrue(email.call_args.kwargs["manual_release"])
        with self.session_factory() as db:
            events = db.scalars(select(MitigationEvent).where(MitigationEvent.source_ip == source)).all()
            self.assertEqual([row.event_type for row in events], ["APPLY", "MANUAL_REVERSION"])

    def test_manual_revert_errors_do_not_schedule_notifications(self) -> None:
        with patch.object(main, "_send_alert_notifications") as notify:
            self.assertEqual(request_json("POST", "/quarantines/203.0.113.50/revert", token=self.admin_token)[0], 404)
            source = "203.0.113.51"
            self._seed_quarantine(self.site_a_id, source)
            self._seed_quarantine(self.site_b_id, source)
            self.assertEqual(request_json("POST", f"/quarantines/{source}/revert", token=self.admin_token)[0], 409)
            source = "203.0.113.52"
            self._seed_quarantine(self.site_a_id, source)
            with patch.object(main.subprocess, "run", side_effect=OSError("iptables unavailable")):
                self.assertEqual(request_json("POST", f"/quarantines/{source}/revert", token=self.admin_token)[0], 503)
            notify.assert_not_called()

    def test_manual_reversion_event_rejects_update_and_delete_at_database_boundary(self) -> None:
        source = "203.0.113.28"
        applied_id = self._seed_quarantine(self.site_a_id, source)
        self.assertTrue(state_store.release_quarantine_state(
            self.site_a_id, source, manual=True, expected_event_id=applied_id,
        ))
        with self.session_factory() as db:
            manual = db.scalars(select(MitigationEvent).where(
                MitigationEvent.event_type == "MANUAL_REVERSION",
            )).one()
            manual_id = manual.id
        for statement in (
            update(MitigationEvent).where(MitigationEvent.id == manual_id).values(reason="changed"),
            delete(MitigationEvent).where(MitigationEvent.id == manual_id),
        ):
            with self.session_factory.begin() as db:
                with self.assertRaises(IntegrityError), db.begin_nested():
                    db.execute(statement)
        with self.session_factory() as db:
            retained = db.get(MitigationEvent, manual_id)
            self.assertIsNotNone(retained)
            self.assertEqual(retained.original_event_id, applied_id)

    def test_stale_timer_cannot_release_a_new_quarantine_after_manual_revert(self) -> None:
        source = "203.0.113.29"
        original_apply_id = self._seed_quarantine(self.site_a_id, source)
        stale_generation = main._new_quarantine_generation(self.site_a_id, source)
        firewall_ok = subprocess.CompletedProcess(
            args=["iptables"], returncode=0, stdout="", stderr="",
        )
        with patch.object(main.subprocess, "run", return_value=firewall_ok):
            status, _ = request_json(
                "POST", f"/quarantines/{source}/revert", token=self.admin_token,
            )
        self.assertEqual(status, 200)
        replacement_apply_id = self._seed_quarantine(self.site_a_id, source)
        self.assertNotEqual(replacement_apply_id, original_apply_id)
        current_generation = main._new_quarantine_generation(self.site_a_id, source)

        with patch.object(main.subprocess, "run") as firewall:
            asyncio.run(main._remove_quarantine(
                self.site_a_id, source, delay=0,
                expected_event_id=original_apply_id,
                generation=stale_generation,
            ))
            # A second worker would not share the in-memory generation map.
            # The persisted APPLY id must still prevent its old timer from
            # touching the replacement rule.
            asyncio.run(main._remove_quarantine(
                self.site_a_id, source, delay=0,
                expected_event_id=original_apply_id,
                generation=None,
            ))
            firewall.assert_not_called()
        with self.session_factory() as db:
            live = db.get(ActiveQuarantine, (self.site_a_id, source))
            self.assertIsNotNone(live)
            self.assertEqual(live.applied_event_id, replacement_apply_id)
            events = list(db.scalars(select(MitigationEvent).where(
                MitigationEvent.source_ip == source,
            )))
        self.assertEqual([event.event_type for event in events],
                         ["APPLY", "MANUAL_REVERSION", "APPLY"])
        self.assertIs(main._QUARANTINE_GENERATIONS[(self.site_a_id, source)],
                      current_generation)

    def test_manual_revert_refuses_ambiguous_source_and_firewall_failure(self) -> None:
        source = "203.0.113.26"
        self._seed_quarantine(self.site_a_id, source)
        self._seed_quarantine(self.site_b_id, source)
        path = f"/quarantines/{source}/revert"
        with patch.object(main.subprocess, "run") as firewall:
            self.assertEqual(request_json("POST", path, token=self.admin_token)[0], 409)
            firewall.assert_not_called()

        other_source = "203.0.113.27"
        self._seed_quarantine(self.site_a_id, other_source)
        valid_check = subprocess.CompletedProcess(args=["iptables"], returncode=0,
                                                  stdout="", stderr="")
        delete_failure = subprocess.CalledProcessError(1, ["iptables", "-D"], stderr="permission denied")
        with patch.object(main.subprocess, "run", side_effect=[valid_check, delete_failure]):
            self.assertEqual(request_json(
                "POST", f"/quarantines/{other_source}/revert",
                token=self.admin_token,
            )[0], 503)
        with self.session_factory() as db:
            self.assertIsNotNone(db.get(ActiveQuarantine, (self.site_a_id, other_source)))
            self.assertEqual(len(db.scalars(select(MitigationEvent).where(
                MitigationEvent.source_ip == other_source,
            )).all()), 1)

    def test_manual_revert_restores_firewall_if_audit_commit_fails(self) -> None:
        source = "203.0.113.30"
        applied_id = self._seed_quarantine(self.site_a_id, source)
        firewall = StatefulFirewall()
        with patch.object(main.subprocess, "run", side_effect=firewall), patch.object(
            main, "release_quarantine_state", side_effect=SQLAlchemyError("offline"),
        ):
            status, body = request_json(
                "POST", f"/quarantines/{source}/revert", token=self.admin_token,
            )
        self.assertEqual(status, 503)
        self.assertIn("restored", body["detail"])
        self.assertTrue(firewall.present)
        self.assertEqual(firewall.actions, ["-C", "-D", "-C", "-I"])
        with self.session_factory() as db:
            live = db.get(ActiveQuarantine, (self.site_a_id, source))
            events = list(db.scalars(select(MitigationEvent).where(
                MitigationEvent.source_ip == source,
            )))
        self.assertIsNotNone(live)
        self.assertEqual(live.applied_event_id, applied_id)
        self.assertEqual([event.event_type for event in events], ["APPLY"])

    def test_timer_restores_firewall_and_retries_after_audit_db_recovers(self) -> None:
        source = "203.0.113.31"
        applied_id = self._seed_quarantine(self.site_a_id, source)
        generation = main._new_quarantine_generation(self.site_a_id, source)
        firewall = StatefulFirewall()
        delays: list[int] = []
        release_calls = 0

        async def fake_sleep(seconds: int) -> None:
            delays.append(seconds)

        def fail_once_then_release(*args: Any, **kwargs: Any) -> bool:
            nonlocal release_calls
            release_calls += 1
            if release_calls == 1:
                raise SQLAlchemyError("temporarily offline")
            return state_store.release_quarantine_state(*args, **kwargs)

        with patch.object(main.asyncio, "sleep", fake_sleep), patch.object(
            main.subprocess, "run", side_effect=firewall,
        ), patch.object(
            main, "release_quarantine_state", side_effect=fail_once_then_release,
        ):
            asyncio.run(main._remove_quarantine(
                self.site_a_id, source, delay=0,
                expected_event_id=applied_id, generation=generation,
            ))
        self.assertEqual(delays, [0, 30])
        self.assertEqual(release_calls, 2)
        self.assertEqual(firewall.actions, ["-C", "-D", "-C", "-I", "-C", "-D"])
        self.assertFalse(firewall.present)
        with self.session_factory() as db:
            self.assertIsNone(db.get(ActiveQuarantine, (self.site_a_id, source)))
            events = list(db.scalars(select(MitigationEvent).where(
                MitigationEvent.source_ip == source,
            )))
        self.assertEqual([event.event_type for event in events], ["APPLY", "REVERSION"])
        self.assertEqual(events[1].original_event_id, applied_id)
        self.assertNotIn((self.site_a_id, source), main._QUARANTINE_GENERATIONS)

    def test_failed_apply_commit_removes_new_rule_without_projection_or_timer(self) -> None:
        source = "8.8.8.30"
        self.assertEqual(request_json(
            "PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token,
            body={"active_response_enabled": True, "informative_only_mode": False},
        )[0], 200)
        sensor = auth.get_authenticated_sensor(HTTPAuthorizationCredentials(
            scheme="Bearer", credentials=self.sensor_token_a,
        ))
        flow = main.NetworkFlow(**self._flow(source))
        request = Request({"type": "http", "app": main.app})
        background = BackgroundTasks()
        firewall = StatefulFirewall()
        firewall.present = False
        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main.subprocess, "run", side_effect=firewall,
        ), patch.object(
            main, "record_detection_state", side_effect=SQLAlchemyError("commit failed"),
        ):
            result = main.ingest(flow, request, background, sensor)
        self.assertTrue(result.anomaly)
        self.assertFalse(result.mitigation_applied)
        self.assertFalse(result.dashboard_state_persisted)
        self.assertFalse(firewall.present)
        self.assertEqual(firewall.actions, ["-C", "-I", "-D"])
        self.assertEqual(background.tasks, [])
        self.assertNotIn((self.site_a_id, source), main._QUARANTINE_GENERATIONS)
        with self.session_factory() as db:
            self.assertIsNone(db.get(ActiveQuarantine, (self.site_a_id, source)))
            self.assertEqual(db.scalars(select(MitigationEvent).where(
                MitigationEvent.source_ip == source,
            )).all(), [])

    def test_old_request_cannot_overwrite_new_generation_after_helper_returns(self) -> None:
        source = "8.8.8.31"
        self.assertEqual(request_json(
            "PUT", f"/sites/{self.site_a_id}/config", token=self.admin_token,
            body={"active_response_enabled": True, "informative_only_mode": False},
        )[0], 200)
        sensor = auth.get_authenticated_sensor(HTTPAuthorizationCredentials(
            scheme="Bearer", credentials=self.sensor_token_a,
        ))
        flow = main.NetworkFlow(**self._flow(source))
        request = Request({"type": "http", "app": main.app})
        first_background = BackgroundTasks()
        second_background = BackgroundTasks()
        firewall = StatefulFirewall()
        firewall.present = False
        original_helper = main._record_alert_and_response
        first_apply: tuple[Any, ...] | None = None
        second_result: main.IngestResponse | None = None
        interleaved = False

        def interleave_after_helper(**kwargs: Any) -> tuple[Any, ...]:
            nonlocal first_apply, second_result, interleaved
            result = original_helper(**kwargs)
            if not interleaved:
                interleaved = True
                first_apply = result
                # The first request has returned from the helper but has not
                # yet scheduled its background task. Revert and then let a
                # second request commit a fresh APPLY for the same source.
                status, _ = request_json(
                    "POST", f"/quarantines/{source}/revert",
                    token=self.admin_token,
                )
                self.assertEqual(status, 200)
                second_result = main.ingest(flow, request, second_background, sensor)
            return result

        with patch.object(main, "_predict_mse", return_value=P99_9), patch.object(
            main.subprocess, "run", side_effect=firewall,
        ), patch.object(
            main, "_record_alert_and_response", side_effect=interleave_after_helper,
        ):
            first_result = main.ingest(flow, request, first_background, sensor)
            self.assertTrue(first_result.anomaly)
            self.assertIsNotNone(second_result)
            self.assertEqual(len(first_background.tasks), 1)
            self.assertEqual(len(second_background.tasks), 1)
            old_generation = first_background.tasks[0].args[-1]
            new_generation = second_background.tasks[0].args[-1]
            self.assertIsNot(old_generation, new_generation)
            self.assertIs(main._QUARANTINE_GENERATIONS[(self.site_a_id, source)],
                          new_generation)
            actions_before_stale_timer = list(firewall.actions)
            asyncio.run(main._remove_quarantine(
                self.site_a_id, source, delay=0,
                expected_event_id=first_apply[3], generation=old_generation,
            ))
            self.assertEqual(firewall.actions, actions_before_stale_timer)
        self.assertTrue(firewall.present)
        with self.session_factory() as db:
            live = db.get(ActiveQuarantine, (self.site_a_id, source))
            events = list(db.scalars(select(MitigationEvent).where(
                MitigationEvent.source_ip == source,
            )))
        self.assertIsNotNone(live)
        self.assertNotEqual(live.applied_event_id, first_apply[3])
        self.assertEqual([event.event_type for event in events],
                         ["APPLY", "MANUAL_REVERSION", "APPLY"])


class StatefulFirewall:
    """A single iptables rule with observable check/delete/restore operations."""

    def __init__(self) -> None:
        self.present = True
        self.actions: list[str] = []

    def __call__(self, command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        action = next(flag for flag in ("-C", "-D", "-I") if flag in command)
        self.actions.append(action)
        if action == "-C":
            return subprocess.CompletedProcess(
                args=command, returncode=0 if self.present else 1,
                stdout="", stderr="" if self.present else "Bad rule",
            )
        if action == "-D":
            self.present = False
        else:
            self.present = True
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")


class MemoryAuditLog:
    def __init__(self) -> None:
        self.traffic: list[dict[str, Any]] = []
        self.detections: list[dict[str, Any]] = []

    def log_traffic(self, **fields: Any) -> None:
        self.traffic.append(fields)

    def log_detection(self, **fields: Any) -> None:
        self.detections.append(fields)


if __name__ == "__main__":
    unittest.main()
