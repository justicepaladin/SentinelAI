"""Additive startup migration for per-site email settings on existing databases."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import JSON, create_engine, event, inspect, select, update
from sqlalchemy.orm import Session


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "SentinelAI-Backend"))
import database  # noqa: E402
from models import Base, MitigationEvent, Sensor, Site, SiteConfig  # noqa: E402


class EmailConfigMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine("sqlite+pysqlite:///:memory:")
        event.listen(self.engine, "connect", lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"))

    def tearDown(self) -> None:
        self.engine.dispose()

    def initialize(self) -> None:
        with patch.object(database, "engine", self.engine):
            database.create_database_tables()

    def create_legacy_config(self) -> None:
        with self.engine.begin() as connection:
            Site.__table__.create(connection)
            connection.execute(Site.__table__.insert(), {"id": 1, "slug": "legacy", "name": "Legacy site"})
            connection.exec_driver_sql(
                "CREATE TABLE site_configs ("
                "site_id INTEGER PRIMARY KEY REFERENCES sites(id), "
                "custom_mse_threshold FLOAT, "
                "active_response_enabled BOOLEAN NOT NULL DEFAULT false, "
                "informative_only_mode BOOLEAN NOT NULL DEFAULT true, "
                "known_devices JSON NOT NULL DEFAULT '[]')"
            )
            connection.exec_driver_sql(
                "INSERT INTO site_configs VALUES (1, 0.004, true, false, '[\"10.0.0.0/24\"]')"
            )

    def assert_legacy_config_preserved(self) -> None:
        with Session(self.engine) as db:
            self.assertEqual(db.get(Site, 1).name, "Legacy site")
            config = db.get(SiteConfig, 1)
            self.assertEqual(config.custom_mse_threshold, 0.004)
            self.assertTrue(config.active_response_enabled)
            self.assertFalse(config.informative_only_mode)
            self.assertEqual(config.known_devices, ["10.0.0.0/24"])

    def test_existing_rows_receive_defaults_and_schema_remains_idempotent(self) -> None:
        self.create_legacy_config()
        before = {column["name"] for column in inspect(self.engine).get_columns("site_configs")}
        self.assertNotIn("email_alerts_enabled", before)
        self.assertNotIn("alert_email_recipients", before)
        self.initialize()
        self.initialize()
        self.assert_legacy_config_preserved()
        columns = {column["name"]: column for column in inspect(self.engine).get_columns("site_configs")}
        self.assertFalse(columns["email_alerts_enabled"]["nullable"])
        self.assertFalse(columns["alert_email_recipients"]["nullable"])
        self.assertIsInstance(columns["alert_email_recipients"]["type"], JSON)
        with Session(self.engine) as db:
            config = db.get(SiteConfig, 1)
            self.assertTrue(config.email_alerts_enabled)
            self.assertEqual(config.alert_email_recipients, [])

    def test_partial_migration_preserves_disabled_setting(self) -> None:
        self.create_legacy_config()
        with self.engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE site_configs ADD COLUMN email_alerts_enabled BOOLEAN NOT NULL DEFAULT false")
        self.initialize()
        self.initialize()
        self.assert_legacy_config_preserved()
        with Session(self.engine) as db:
            config = db.get(SiteConfig, 1)
            self.assertFalse(config.email_alerts_enabled)
            self.assertEqual(config.alert_email_recipients, [])

    def test_partial_migration_preserves_existing_recipients(self) -> None:
        self.create_legacy_config()
        with self.engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE site_configs ADD COLUMN alert_email_recipients JSON NOT NULL DEFAULT '[]'")
            connection.exec_driver_sql("UPDATE site_configs SET alert_email_recipients = '[\"operator@example.org\"]'")
        self.initialize()
        self.initialize()
        self.assert_legacy_config_preserved()
        with Session(self.engine) as db:
            config = db.get(SiteConfig, 1)
            self.assertTrue(config.email_alerts_enabled)
            self.assertEqual(config.alert_email_recipients, ["operator@example.org"])

    def test_restart_preserves_custom_email_preferences(self) -> None:
        self.create_legacy_config()
        self.initialize()
        with self.engine.begin() as connection:
            connection.execute(update(SiteConfig).where(SiteConfig.site_id == 1).values(
                email_alerts_enabled=False, alert_email_recipients=["site@example.org"],
            ))
        self.initialize()
        self.assert_legacy_config_preserved()
        with Session(self.engine) as db:
            config = db.get(SiteConfig, 1)
            self.assertFalse(config.email_alerts_enabled)
            self.assertEqual(config.alert_email_recipients, ["site@example.org"])

    def test_fresh_schema_has_orm_and_server_defaults(self) -> None:
        self.initialize()
        self.initialize()
        with self.engine.begin() as connection:
            connection.execute(Site.__table__.insert(), [
                {"id": 1, "slug": "orm-default", "name": "ORM default"},
                {"id": 2, "slug": "sql-default", "name": "SQL default"},
            ])
            connection.exec_driver_sql("INSERT INTO site_configs (site_id) VALUES (2)")
        with Session(self.engine) as db:
            db.add(SiteConfig(site_id=1))
            db.commit()
            for site_id in (1, 2):
                config = db.get(SiteConfig, site_id)
                self.assertTrue(config.email_alerts_enabled)
                self.assertEqual(config.alert_email_recipients, [])

    def test_migration_preserves_existing_sensors_and_mitigation_history(self) -> None:
        self.create_legacy_config()
        Base.metadata.create_all(self.engine)
        with self.engine.begin() as connection:
            connection.execute(Sensor.__table__.insert(), {
                "id": 1, "site_id": 1, "name": "legacy-sensor", "token_hash": "a" * 64,
            })
            connection.execute(MitigationEvent.__table__.insert(), {
                "site_id": 1, "sensor_id": 1, "event_type": "APPLY", "source_ip": "192.0.2.25",
            })
            before = [dict(row) for row in connection.execute(select(MitigationEvent)).mappings()]
        self.initialize()
        self.initialize()
        self.assert_legacy_config_preserved()
        with self.engine.connect() as connection:
            after = [dict(row) for row in connection.execute(select(MitigationEvent)).mappings()]
            self.assertEqual(after, before)
        with Session(self.engine) as db:
            self.assertEqual(db.get(Sensor, 1).token_hash, "a" * 64)


if __name__ == "__main__":
    unittest.main()
