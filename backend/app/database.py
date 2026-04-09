"""
TwinGuard Database Module
=========================
SQLite database management with schema creation, migrations,
and helper functions for all CRUD operations.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Generator, Optional

from app.models import (
    Alert,
    BehavioralEvent,
    CipherSuite,
    RiskLevel,
    TrustedProfile,
    User,
    UserRole,
)


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
-- Trusted network profiles
CREATE TABLE IF NOT EXISTS trusted_networks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ssid            TEXT NOT NULL,
    known_bssids    TEXT NOT NULL DEFAULT '[]',  -- JSON array
    channel         INTEGER NOT NULL,
    cipher          TEXT NOT NULL DEFAULT 'UNKNOWN',
    baseline_rssi   REAL NOT NULL DEFAULT -60.0,
    rssi_std_dev    REAL NOT NULL DEFAULT 5.0,
    beacon_interval INTEGER NOT NULL DEFAULT 100,
    profile_hash    TEXT NOT NULL DEFAULT '',
    observation_count INTEGER NOT NULL DEFAULT 0,
    is_trusted      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

-- Scan history
CREATE TABLE IF NOT EXISTS scan_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ssid            TEXT NOT NULL,
    bssid           TEXT NOT NULL,
    rssi            REAL NOT NULL,
    channel         INTEGER NOT NULL,
    cipher          TEXT NOT NULL DEFAULT 'UNKNOWN',
    beacon_interval INTEGER NOT NULL DEFAULT 100,
    risk_score      REAL DEFAULT NULL,
    risk_level      TEXT DEFAULT NULL,
    timestamp       TEXT NOT NULL
);

-- Alerts
CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ssid            TEXT NOT NULL,
    bssid           TEXT NOT NULL,
    risk_level      TEXT NOT NULL,
    score           REAL NOT NULL,
    message         TEXT NOT NULL,
    details         TEXT NOT NULL DEFAULT '[]',  -- JSON array
    dismissed       INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

-- Behavioral events
CREATE TABLE IF NOT EXISTS behavioral_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT NOT NULL DEFAULT 'default',
    ssid            TEXT NOT NULL,
    bssid           TEXT NOT NULL,
    latitude        REAL,
    longitude       REAL,
    connected_at    TEXT NOT NULL
);

-- Users for dashboard auth
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    hashed_password TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'viewer',
    created_at      TEXT NOT NULL
);

-- User-trusted SSID overrides (suppress alerts)
CREATE TABLE IF NOT EXISTS user_trusted_ssids (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT NOT NULL,
    ssid            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    UNIQUE(user_id, ssid)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_scan_history_ssid ON scan_history(ssid);
CREATE INDEX IF NOT EXISTS idx_scan_history_bssid ON scan_history(bssid);
CREATE INDEX IF NOT EXISTS idx_scan_history_timestamp ON scan_history(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_ssid ON alerts(ssid);
CREATE INDEX IF NOT EXISTS idx_alerts_dismissed ON alerts(dismissed);
CREATE INDEX IF NOT EXISTS idx_behavioral_user ON behavioral_events(user_id);
CREATE INDEX IF NOT EXISTS idx_trusted_ssid ON trusted_networks(ssid);
"""


class Database:
    """SQLite database wrapper for TwinGuard."""

    def __init__(self, db_path: str = "data/twinguard.db"):
        self.db_path = db_path
        self._is_memory = (db_path == ":memory:")
        self._shared_conn: Optional[sqlite3.Connection] = None

        if not self._is_memory:
            dirname = os.path.dirname(db_path)
            if dirname:
                os.makedirs(dirname, exist_ok=True)
        else:
            # For :memory: databases, keep a single persistent connection
            # so the schema and data survive across calls.
            self._shared_conn = sqlite3.connect(":memory:")
            self._shared_conn.row_factory = sqlite3.Row
            self._shared_conn.execute("PRAGMA foreign_keys=ON")

        self._init_schema()

    def _init_schema(self) -> None:
        """Create tables if they don't exist."""
        with self.get_connection() as conn:
            conn.executescript(SCHEMA_SQL)

    @contextmanager
    def get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager for database connections."""
        if self._is_memory and self._shared_conn is not None:
            # Reuse the shared in-memory connection
            try:
                yield self._shared_conn
                self._shared_conn.commit()
            except Exception:
                self._shared_conn.rollback()
                raise
        else:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    # -------------------------------------------------------------------
    # Trusted Profiles
    # -------------------------------------------------------------------

    def upsert_trusted_profile(self, profile: TrustedProfile) -> TrustedProfile:
        """Insert or update a trusted network profile."""
        now = datetime.utcnow().isoformat()
        profile.updated_at = datetime.utcnow()
        profile.compute_hash()

        with self.get_connection() as conn:
            existing = conn.execute(
                "SELECT id FROM trusted_networks WHERE ssid = ?",
                (profile.ssid,)
            ).fetchone()

            if existing:
                conn.execute("""
                    UPDATE trusted_networks SET
                        known_bssids = ?, channel = ?, cipher = ?,
                        baseline_rssi = ?, rssi_std_dev = ?,
                        beacon_interval = ?, profile_hash = ?,
                        observation_count = ?, is_trusted = ?,
                        updated_at = ?
                    WHERE ssid = ?
                """, (
                    json.dumps(profile.known_bssids),
                    profile.channel, profile.cipher.value,
                    profile.baseline_rssi, profile.rssi_std_dev,
                    profile.beacon_interval, profile.profile_hash,
                    profile.observation_count, int(profile.is_trusted),
                    now, profile.ssid,
                ))
                profile.id = existing["id"]
            else:
                cursor = conn.execute("""
                    INSERT INTO trusted_networks
                        (ssid, known_bssids, channel, cipher, baseline_rssi,
                         rssi_std_dev, beacon_interval, profile_hash,
                         observation_count, is_trusted, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    profile.ssid, json.dumps(profile.known_bssids),
                    profile.channel, profile.cipher.value,
                    profile.baseline_rssi, profile.rssi_std_dev,
                    profile.beacon_interval, profile.profile_hash,
                    profile.observation_count, int(profile.is_trusted),
                    now, now,
                ))
                profile.id = cursor.lastrowid
        return profile

    def get_trusted_profile(self, ssid: str) -> Optional[TrustedProfile]:
        """Retrieve a trusted profile by SSID."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM trusted_networks WHERE ssid = ?", (ssid,)
            ).fetchone()
            if row:
                return self._row_to_profile(row)
        return None

    def get_all_trusted_profiles(self) -> list[TrustedProfile]:
        """Retrieve all trusted network profiles."""
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM trusted_networks").fetchall()
            return [self._row_to_profile(r) for r in rows]

    def delete_trusted_profile(self, ssid: str) -> bool:
        """Delete a trusted profile by SSID."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                "DELETE FROM trusted_networks WHERE ssid = ?", (ssid,)
            )
            return cursor.rowcount > 0

    def _row_to_profile(self, row: sqlite3.Row) -> TrustedProfile:
        """Convert a DB row to a TrustedProfile."""
        return TrustedProfile(
            id=row["id"],
            ssid=row["ssid"],
            known_bssids=json.loads(row["known_bssids"]),
            channel=row["channel"],
            cipher=CipherSuite(row["cipher"]),
            baseline_rssi=row["baseline_rssi"],
            rssi_std_dev=row["rssi_std_dev"],
            beacon_interval=row["beacon_interval"],
            profile_hash=row["profile_hash"],
            observation_count=row["observation_count"],
            is_trusted=bool(row["is_trusted"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    # -------------------------------------------------------------------
    # Scan History
    # -------------------------------------------------------------------

    def add_scan_record(
        self, ssid: str, bssid: str, rssi: float, channel: int,
        cipher: str, beacon_interval: int,
        risk_score: Optional[float] = None,
        risk_level: Optional[str] = None,
    ) -> int:
        """Insert a scan history record."""
        with self.get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO scan_history
                    (ssid, bssid, rssi, channel, cipher, beacon_interval,
                     risk_score, risk_level, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                ssid, bssid, rssi, channel, cipher, beacon_interval,
                risk_score, risk_level, datetime.utcnow().isoformat(),
            ))
            return cursor.lastrowid

    def get_scan_history(
        self, limit: int = 100, ssid: Optional[str] = None
    ) -> list[dict]:
        """Retrieve scan history records."""
        with self.get_connection() as conn:
            if ssid:
                rows = conn.execute(
                    "SELECT * FROM scan_history WHERE ssid = ? ORDER BY timestamp DESC LIMIT ?",
                    (ssid, limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scan_history ORDER BY timestamp DESC LIMIT ?",
                    (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def get_scan_count(self) -> int:
        """Get total number of scans."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT COUNT(*) as cnt FROM scan_history").fetchone()
            return row["cnt"] if row else 0

    # -------------------------------------------------------------------
    # Alerts
    # -------------------------------------------------------------------

    def add_alert(self, alert: Alert) -> int:
        """Insert an alert record."""
        with self.get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO alerts
                    (ssid, bssid, risk_level, score, message, details, dismissed, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.ssid, alert.bssid, alert.risk_level.value, alert.score,
                alert.message, json.dumps(alert.details),
                int(alert.dismissed), alert.created_at.isoformat(),
            ))
            return cursor.lastrowid

    def get_alerts(
        self, limit: int = 50, dismissed: Optional[bool] = None
    ) -> list[Alert]:
        """Retrieve alerts with optional dismissed filter."""
        with self.get_connection() as conn:
            if dismissed is not None:
                rows = conn.execute(
                    "SELECT * FROM alerts WHERE dismissed = ? ORDER BY created_at DESC LIMIT ?",
                    (int(dismissed), limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?",
                    (limit,)
                ).fetchall()
            return [self._row_to_alert(r) for r in rows]

    def dismiss_alert(self, alert_id: int) -> bool:
        """Mark an alert as dismissed."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                "UPDATE alerts SET dismissed = 1 WHERE id = ?", (alert_id,)
            )
            return cursor.rowcount > 0

    def get_active_alert_count(self) -> int:
        """Get count of non-dismissed alerts."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM alerts WHERE dismissed = 0"
            ).fetchone()
            return row["cnt"] if row else 0

    def _row_to_alert(self, row: sqlite3.Row) -> Alert:
        return Alert(
            id=row["id"],
            ssid=row["ssid"],
            bssid=row["bssid"],
            risk_level=RiskLevel(row["risk_level"]),
            score=row["score"],
            message=row["message"],
            details=json.loads(row["details"]),
            dismissed=bool(row["dismissed"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    # -------------------------------------------------------------------
    # Behavioral Events
    # -------------------------------------------------------------------

    def add_behavioral_event(self, event: BehavioralEvent) -> int:
        """Insert a behavioral event."""
        with self.get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO behavioral_events
                    (user_id, ssid, bssid, latitude, longitude, connected_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                event.user_id, event.ssid, event.bssid,
                event.latitude, event.longitude,
                event.connected_at.isoformat(),
            ))
            return cursor.lastrowid

    def get_behavioral_events(
        self, user_id: str = "default", limit: int = 100
    ) -> list[BehavioralEvent]:
        """Retrieve behavioral events for a user."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM behavioral_events WHERE user_id = ? ORDER BY connected_at DESC LIMIT ?",
                (user_id, limit)
            ).fetchall()
            return [
                BehavioralEvent(
                    id=r["id"], user_id=r["user_id"],
                    ssid=r["ssid"], bssid=r["bssid"],
                    latitude=r["latitude"], longitude=r["longitude"],
                    connected_at=datetime.fromisoformat(r["connected_at"]),
                )
                for r in rows
            ]

    # -------------------------------------------------------------------
    # Users
    # -------------------------------------------------------------------

    def create_user(self, user: User) -> int:
        """Create a new user."""
        with self.get_connection() as conn:
            cursor = conn.execute("""
                INSERT OR IGNORE INTO users (username, hashed_password, role, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                user.username, user.hashed_password,
                user.role.value, user.created_at.isoformat(),
            ))
            return cursor.lastrowid

    def get_user(self, username: str) -> Optional[User]:
        """Retrieve a user by username."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row:
                return User(
                    id=row["id"],
                    username=row["username"],
                    hashed_password=row["hashed_password"],
                    role=UserRole(row["role"]),
                    created_at=datetime.fromisoformat(row["created_at"]),
                )
        return None

    # -------------------------------------------------------------------
    # User Trust Overrides
    # -------------------------------------------------------------------

    def add_user_trusted_ssid(self, user_id: str, ssid: str) -> None:
        """Mark an SSID as user-trusted to suppress alerts."""
        with self.get_connection() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO user_trusted_ssids (user_id, ssid, created_at)
                VALUES (?, ?, ?)
            """, (user_id, ssid, datetime.utcnow().isoformat()))

    def is_user_trusted_ssid(self, user_id: str, ssid: str) -> bool:
        """Check if a user has marked an SSID as trusted."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM user_trusted_ssids WHERE user_id = ? AND ssid = ?",
                (user_id, ssid)
            ).fetchone()
            return row is not None

    def remove_user_trusted_ssid(self, user_id: str, ssid: str) -> bool:
        """Remove user trust override for an SSID."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                "DELETE FROM user_trusted_ssids WHERE user_id = ? AND ssid = ?",
                (user_id, ssid)
            )
            return cursor.rowcount > 0

    # -------------------------------------------------------------------
    # Export Helpers
    # -------------------------------------------------------------------

    def export_scan_history(self) -> list[dict]:
        """Export all scan history for JSON/CSV"""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_history ORDER BY timestamp DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def export_alerts(self) -> list[dict]:
        """Export all alerts for JSON/CSV."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]
