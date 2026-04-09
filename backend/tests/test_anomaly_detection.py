"""
Tests for TwinGuard Anomaly Detection Module
=============================================
"""

import sys
import os

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.models import (
    CipherSuite,
    FingerprintAnomaly,
    ScannedNetwork,
    TrustedProfile,
)
from app.database import Database
from app.fingerprint_db import FingerprintDB
from app.anomaly_detection import AnomalyDetector


def _make_db() -> Database:
    """Create an in-memory test database."""
    return Database(":memory:")


def _make_fdb(db: Database, threshold: int = 1) -> FingerprintDB:
    """Create a fingerprint DB with low threshold for testing."""
    return FingerprintDB(db=db, learning_threshold=threshold)


def _make_trusted_profile() -> TrustedProfile:
    """Create a sample trusted profile."""
    p = TrustedProfile(
        ssid="TestNet",
        known_bssids=["AA:BB:CC:DD:EE:01"],
        channel=6,
        cipher=CipherSuite.WPA2,
        baseline_rssi=-50.0,
        rssi_std_dev=5.0,
        beacon_interval=100,
        observation_count=5,
        is_trusted=True,
    )
    p.compute_hash()
    return p


def _make_network(**overrides) -> ScannedNetwork:
    """Create a scanned network with optional overrides."""
    defaults = {
        "ssid": "TestNet",
        "bssid": "AA:BB:CC:DD:EE:01",
        "rssi": -50.0,
        "channel": 6,
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    }
    defaults.update(overrides)
    return ScannedNetwork(**defaults)


class TestBSSIDMismatch:
    """Test BSSID mismatch detection."""

    def test_known_bssid_no_anomaly(self):
        """Known BSSID should produce no anomaly."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network()
        result = detector.analyze(network)

        assert result.bssid_mismatch == 0

    def test_unknown_bssid_triggers_anomaly(self):
        """Unknown BSSID should trigger +50 points."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(bssid="FF:FF:FF:FF:FF:FF")
        result = detector.analyze(network)

        assert result.bssid_mismatch == 50
        assert any("BSSID MISMATCH" in d for d in result.details)


class TestRSSIAnomaly:
    """Test RSSI anomaly detection with EMA and Z-score."""

    def test_normal_rssi_no_anomaly(self):
        """RSSI close to baseline should produce no anomaly."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(rssi=-52.0)  # Within 1.5 std devs
        result = detector.analyze(network)

        assert result.rssi_anomaly == 0

    def test_moderate_rssi_anomaly(self):
        """RSSI with Z-score 1.5-3.0 should produce +20 points."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()  # baseline=-50, std=5
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        # Z-score = |-60 - (-50)| / 5 = 2.0 → moderate anomaly
        network = _make_network(rssi=-60.0)
        result = detector.analyze(network)

        assert result.rssi_anomaly == 20

    def test_high_rssi_anomaly(self):
        """RSSI with Z-score >= 3.0 should produce +40 points."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()  # baseline=-50, std=5
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        # Z-score = |-30 - (-50)| / 5 = 4.0 → high anomaly
        network = _make_network(rssi=-30.0)
        result = detector.analyze(network)

        assert result.rssi_anomaly == 40

    def test_persistent_anomaly_bonus(self):
        """More than 3 consecutive anomalies should add +15 bonus."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb, persistent_scans=3)

        # Run 5 scans with high anomaly
        for i in range(5):
            network = _make_network(rssi=-30.0)
            result = detector.analyze(network)

        # After 4+ scans, persistent bonus should kick in
        assert result.rssi_persistent_bonus == 15


class TestEncryptionDowngrade:
    """Test encryption downgrade detection."""

    def test_same_cipher_no_anomaly(self):
        """Same cipher should produce no anomaly."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(cipher=CipherSuite.WPA2)
        result = detector.analyze(network)

        assert result.encryption_downgrade == 0

    def test_downgrade_triggers_anomaly(self):
        """Weaker cipher should trigger +40 points."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()  # WPA2
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(cipher=CipherSuite.OPEN)
        result = detector.analyze(network)

        assert result.encryption_downgrade == 40
        assert any("ENCRYPTION DOWNGRADE" in d for d in result.details)

    def test_upgrade_no_anomaly(self):
        """Stronger cipher should NOT trigger anomaly."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()  # WPA2
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(cipher=CipherSuite.WPA3)
        result = detector.analyze(network)

        assert result.encryption_downgrade == 0


class TestChannelMismatch:
    """Test channel mismatch detection."""

    def test_same_channel_no_anomaly(self):
        """Same channel should produce no anomaly."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(channel=6)
        result = detector.analyze(network)

        assert result.channel_mismatch == 0

    def test_different_channel_triggers_anomaly(self):
        """Different channel should trigger +15 points."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()  # channel=6
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(channel=11)
        result = detector.analyze(network)

        assert result.channel_mismatch == 15
        assert any("CHANNEL MISMATCH" in d for d in result.details)


class TestCombinedAnomalies:
    """Test combined anomaly scenarios — Evil Twin simulation."""

    def test_evil_twin_full_score(self):
        """Evil Twin with all anomalies should produce a high total score."""
        db = _make_db()
        fdb = _make_fdb(db)
        profile = _make_trusted_profile()
        fdb.add_trusted_profile(profile)

        detector = AnomalyDetector(fingerprint_db=fdb)

        # Evil Twin: unknown BSSID + wrong channel + weak crypto + strong signal
        evil_twin = _make_network(
            bssid="EV:IL:TW:IN:00:01",
            rssi=-25.0,       # Very strong (Z-score > 3.0)
            channel=1,        # Different channel
            cipher=CipherSuite.OPEN,  # Downgraded
        )
        result = detector.analyze(evil_twin)

        assert result.bssid_mismatch == 50
        assert result.rssi_anomaly == 40
        assert result.encryption_downgrade == 40
        assert result.channel_mismatch == 15
        assert result.total == 145  # 50+40+40+15

    def test_untrusted_network_skipped(self):
        """Networks without a trusted profile should not be flagged."""
        db = _make_db()
        fdb = _make_fdb(db)

        detector = AnomalyDetector(fingerprint_db=fdb)
        network = _make_network(ssid="UnknownNet")
        result = detector.analyze(network)

        assert result.total == 0
